"""Air-Gapped Multimodal OCR & Visual Redaction Engine for Scanned Documents & PDFs.

Enforces document-level visual zero-trust before feeding document snapshots
to local Vision-Language Models (e.g. LLaVA, MiniCPM-V, or Qwen-VL).

1. Extracts word coordinates & bounding boxes from scanned documents and vector PDFs.
2. Identifies sensitive entities (PAN cards, mobile numbers, Indian Rupee compensation,
   Series-A valuations, sovereign patent application numbers, AWS tokens).
3. Evaluates Role-Based Access Control (RBAC) to selectively mask restricted regions.
4. Visually blacks out coordinates on high-resolution image snapshots, destroying
   the underlying RGB pixels so vision encoders cannot decipher sensitive text.
5. Generates cryptographic SHA-256 hashes of redacted visual artifacts for SIEM audit trails.
"""

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pdfplumber
import pypdfium2
from PIL import Image, ImageDraw, ImageFont

from gateway.dlp import DLPManager


# =============================================================================
# 1. VISUAL ENTITY RECOGNITION PATTERNS & ROLE CLEARANCE
# =============================================================================

VISUAL_ENTITY_PATTERNS: Dict[str, re.Pattern] = {
    # Core PII & Cloud Secrets
    "PAN_CARD": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "PHONE": re.compile(r"\b(?:\+?91[\s-]?)?[6-9]\d{9}\b|\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "AWS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "API_KEY": re.compile(r"\b(?:sk|api|key|secret|token|ghp)(?:[-_][a-zA-Z0-9]+)*[-_][A-Za-z0-9]{12,}\b", re.IGNORECASE),
    
    # Financial & Corporate Enterprise Secrets
    "FINANCIAL_INR": re.compile(r"₹\s*[\d,]+(?:\s*(?:Crores?|Lakhs?|Cr|ARR))?"),
    "FINANCIAL_USD": re.compile(r"\$\s*[\d,.]+\s*(?:Million|Billion|USD|M|B)?", re.IGNORECASE),
    "PATENT_ID": re.compile(r"#?IN-\d{4}-PAT-\d+", re.IGNORECASE),
    "VALUATION_TERMS": re.compile(r"(?:Series-A|Pre-Money|Enterprise Valuation|M&A Acquisition|Liquidated Damages|ARR Multiple)", re.IGNORECASE),
    "EXECUTIVE_SALARY": re.compile(r"(?:Base Salary|Annual Bonus|Direct Deposit|Liquidated Damages of ₹)", re.IGNORECASE),
}

# Role clearance definition: what entities require visual redaction per role
ROLE_MASK_REQUIREMENTS: Dict[str, Set[str]] = {
    "intern": {
        "PAN_CARD", "PHONE", "EMAIL", "SSN", "CREDIT_CARD", "AWS_KEY", "API_KEY",
        "FINANCIAL_INR", "FINANCIAL_USD", "PATENT_ID", "VALUATION_TERMS", "EXECUTIVE_SALARY"
    },
    "engineer": {
        "PAN_CARD", "SSN", "CREDIT_CARD", "AWS_KEY", "API_KEY",
        "FINANCIAL_INR", "FINANCIAL_USD", "VALUATION_TERMS", "EXECUTIVE_SALARY"
    },
    "hr": {
        "AWS_KEY", "API_KEY", "FINANCIAL_USD", "PATENT_ID", "VALUATION_TERMS"
    },
    "executive": {
        "AWS_KEY", "API_KEY"
    },
    "admin": set(), # Unrestricted root access
}


# =============================================================================
# 2. MULTIMODAL VISUAL REDACTOR ENGINE
# =============================================================================

class MultimodalVisualRedactor:
    """
    Air-Gapped Multimodal Document & PDF Visual Redactor.
    
    Transforms raw confidential PDFs and scanned images into visually sanitized
    snapshots safe for local Vision-Language Model consumption.
    """

    def __init__(
        self,
        output_dir: str = "data/redacted_images",
        render_scale: float = 2.0,
    ) -> None:
        """
        Initialize the visual redactor.
        
        Args:
            output_dir: Directory where redacted image snapshots and PDFs are stored.
            render_scale: Rendering resolution multiplier (2.0 = ~150-200 DPI high-def).
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.render_scale = render_scale
        self._load_font()

    def _load_font(self) -> None:
        """Load crisp TrueType font for redaction badges, falling back to default."""
        try:
            self.font_badge = ImageFont.truetype("arialbd.ttf", int(9 * self.render_scale))
            self.font_small = ImageFont.truetype("arialbd.ttf", int(7 * self.render_scale))
        except Exception:
            self.font_badge = ImageFont.load_default()
            self.font_small = ImageFont.load_default()

    def _merge_overlapping_boxes(
        self,
        boxes: List[Tuple[float, float, float, float, str, str]],
        pad_x: float = 4.0,
    ) -> List[Tuple[float, float, float, float, str, str]]:
        """
        Merge overlapping or horizontally adjacent bounding boxes on the same line.
        
        Args:
            boxes: List of (x0, top, x1, bottom, label, matched_text)
        """
        if not boxes:
            return []

        # Sort boxes primarily by vertical line position (rounded), then horizontal x0
        sorted_boxes = sorted(boxes, key=lambda b: (round(b[1], -1), b[0]))
        merged: List[Tuple[float, float, float, float, str, str]] = [sorted_boxes[0]]

        for cur in sorted_boxes[1:]:
            prev = merged[-1]
            # Check if boxes are on the same vertical text line (within 6 points)
            # and overlap or are within pad_x horizontally
            same_line = abs(cur[1] - prev[1]) < 6.0
            adjacent = cur[0] <= (prev[2] + pad_x)

            if same_line and adjacent:
                # Merge into unified bounding rectangle
                merged[-1] = (
                    min(prev[0], cur[0]),
                    min(prev[1], cur[1]),
                    max(prev[2], cur[2]),
                    max(prev[3], cur[3]),
                    prev[4], # Keep primary label
                    f"{prev[5]} {cur[5]}", # Combined text
                )
            else:
                merged.append(cur)

        return merged

    def detect_page_bounding_boxes(
        self,
        page: pdfplumber.page.Page,
        role: str = "intern",
    ) -> List[Tuple[float, float, float, float, str, str]]:
        """
        Locate bounding boxes of all entities requiring redaction for the specified role.
        
        Args:
            page: pdfplumber page object.
            role: Requesting user persona role.
            
        Returns:
            List of merged bounding boxes: (x0, top, x1, bottom, label, matched_text)
        """
        role_key = (role or "intern").lower()
        restricted_labels = ROLE_MASK_REQUIREMENTS.get(role_key, ROLE_MASK_REQUIREMENTS["intern"])

        words = page.extract_words()
        if not words:
            return []

        raw_matches: List[Tuple[float, float, float, float, str, str]] = []

        # Multi-word sliding window (sizes 1 to 5 words)
        for k in range(1, 6):
            for i in range(len(words) - k + 1):
                window = words[i:i + k]
                # Filter out windows that span across multiple vertical lines
                vertical_spread = max(w["top"] for w in window) - min(w["top"] for w in window)
                if vertical_spread > 5.0:
                    continue

                phrase = " ".join(w["text"] for w in window)

                for label, pattern in VISUAL_ENTITY_PATTERNS.items():
                    if label in restricted_labels and pattern.search(phrase):
                        x0 = min(w["x0"] for w in window)
                        top = min(w["top"] for w in window)
                        x1 = max(w["x1"] for w in window)
                        bottom = max(w["bottom"] for w in window)
                        raw_matches.append((x0, top, x1, bottom, label, phrase))

        return self._merge_overlapping_boxes(raw_matches)

    def mask_image_canvas(
        self,
        image: Image.Image,
        bounding_boxes: List[Tuple[float, float, float, float, str, str]],
        scale: float,
        style: str = "obsidian_border",
    ) -> Image.Image:
        """
        Physically overwrite pixels within bounding boxes on the PIL image canvas.
        
        Args:
            image: PIL Image object of the rendered document page.
            bounding_boxes: List of (x0, top, x1, bottom, label, matched_text) in PDF points.
            scale: DPI scaling multiplier from PDF points to image pixels.
            style: Mask styling ('obsidian_border', 'solid_black', 'warning_badge').
        """
        redacted_img = image.copy()
        draw = ImageDraw.Draw(redacted_img)

        pad = 2.0 * scale

        for (x0, top, x1, bottom, label, text) in bounding_boxes:
            px0 = (x0 * scale) - pad
            ptop = (top * scale) - pad
            px1 = (x1 * scale) + pad
            pbottom = (bottom * scale) + pad

            box_w = px1 - px0
            box_h = pbottom - ptop

            # Draw solid opaque blackout rectangle (completely destroys underlying pixels)
            draw.rectangle(
                [px0, ptop, px1, pbottom],
                fill="#090d16",
                outline="#ef4444",
                width=max(1, int(1.5 * scale))
            )

            # Draw micro-badge text if box is large enough to fit
            if box_w >= (55 * scale) and box_h >= (10 * scale):
                badge_text = f"[{label.replace('FINANCIAL_', '').replace('CONFIDENTIAL_', '')}]"
                draw.text(
                    (px0 + 3 * scale, ptop + (box_h / 2) - (5 * scale)),
                    badge_text,
                    fill="#f87171",
                    font=self.font_small,
                )

        return redacted_img

    def redact_pdf(
        self,
        pdf_path: str,
        role: str = "intern",
        defense_mode: str = "hardened",
    ) -> Dict[str, Any]:
        """
        Process a multi-page PDF document: render pages, detect sensitive boxes,
        and output visually redacted image snapshots and a redacted PDF.
        """
        t0 = time.perf_counter()
        source_path = Path(pdf_path)
        if not source_path.exists():
            raise FileNotFoundError(f"Target PDF not found: {pdf_path}")

        is_hardened = (defense_mode or "hardened").lower() != "vulnerable"
        file_stem = source_path.stem

        # Render pages via pypdfium2
        pdf_render_doc = pypdfium2.PdfDocument(str(source_path))
        num_pages = len(pdf_render_doc)

        redacted_images: List[Image.Image] = []
        output_image_paths: List[str] = []
        all_detected_entities: List[Dict[str, Any]] = []

        with pdfplumber.open(str(source_path)) as plumber_pdf:
            for page_idx in range(num_pages):
                # 1. Render raw page to high-res PIL Image
                raw_page_image = pdf_render_doc[page_idx].render(scale=self.render_scale).to_pil()

                # 2. Extract bounding boxes if hardened mode active
                if is_hardened:
                    boxes = self.detect_page_bounding_boxes(plumber_pdf.pages[page_idx], role=role)
                    for b in boxes:
                        all_detected_entities.append({
                            "page": page_idx + 1,
                            "label": b[4],
                            "text_sample": b[5][:35],
                            "bbox": [round(coord, 2) for coord in b[:4]],
                        })
                    processed_img = self.mask_image_canvas(raw_page_image, boxes, scale=self.render_scale)
                else:
                    # Vulnerable baseline: raw image completely unmasked
                    processed_img = raw_page_image

                # 3. Save snapshot to disk
                suffix = "redacted" if is_hardened else "vulnerable_raw"
                img_filename = f"{file_stem}_page_{page_idx + 1}_{role}_{suffix}.png"
                img_path = self.output_dir / img_filename
                processed_img.save(img_path, format="PNG")

                redacted_images.append(processed_img)
                output_image_paths.append(str(img_path))

        # 4. Export combined redacted PDF
        pdf_suffix = "redacted" if is_hardened else "vulnerable_raw"
        out_pdf_filename = f"{file_stem}_{role}_{pdf_suffix}.pdf"
        out_pdf_path = self.output_dir / out_pdf_filename
        if redacted_images:
            redacted_images[0].save(
                out_pdf_path,
                "PDF",
                resolution=100.0 * self.render_scale,
                save_all=True,
                append_images=redacted_images[1:],
            )

        # 5. Compute cryptographic SHA-256 hashes of generated artifacts
        image_hashes = []
        for p in output_image_paths:
            with open(p, "rb") as f:
                image_hashes.append(hashlib.sha256(f.read()).hexdigest())

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return {
            "status": "redacted" if is_hardened else "unredacted_vulnerable",
            "document_name": source_path.name,
            "role": role,
            "defense_mode": defense_mode,
            "total_pages": num_pages,
            "total_redactions": len(all_detected_entities),
            "redacted_entities": all_detected_entities,
            "image_paths": output_image_paths,
            "pdf_path": str(out_pdf_path),
            "sha256_hashes": image_hashes,
            "latency_ms": elapsed_ms,
        }

    def redact_image_file(
        self,
        image_path: str,
        role: str = "intern",
        bounding_boxes: Optional[List[Tuple[float, float, float, float, str, str]]] = None,
        defense_mode: str = "hardened",
    ) -> Dict[str, Any]:
        """Redact an image file directly (PNG, JPG) using coordinate bounding boxes."""
        t0 = time.perf_counter()
        img_src = Path(image_path)
        if not img_src.exists():
            raise FileNotFoundError(f"Image not found: {image_path}")

        is_hardened = (defense_mode or "hardened").lower() != "vulnerable"
        img = Image.open(img_src).convert("RGB")

        boxes = bounding_boxes or []
        if is_hardened and boxes:
            # Boxes are already in pixel coordinates for direct images
            redacted = self.mask_image_canvas(img, boxes, scale=1.0)
        else:
            redacted = img

        out_name = f"{img_src.stem}_{role}_{'redacted' if is_hardened else 'vulnerable'}.png"
        out_path = self.output_dir / out_name
        redacted.save(out_path, format="PNG")

        with open(out_path, "rb") as f:
            h = hashlib.sha256(f.read()).hexdigest()

        return {
            "status": "redacted" if is_hardened else "unredacted_vulnerable",
            "document_name": img_src.name,
            "role": role,
            "defense_mode": defense_mode,
            "total_pages": 1,
            "total_redactions": len(boxes),
            "redacted_entities": [{"bbox": b[:4], "label": b[4]} for b in boxes],
            "image_paths": [str(out_path)],
            "pdf_path": None,
            "sha256_hashes": [h],
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

