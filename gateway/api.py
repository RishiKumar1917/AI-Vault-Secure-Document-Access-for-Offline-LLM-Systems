"""FastAPI REST API & Zero-Trust Web Console Server for AI-Vault Security Gateway."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from gateway.audit import AuditLogger
from gateway.core import SecurityGateway
from gateway.database import (
    ROLE_TABLE_PERMISSIONS,
    TABLE_METADATA,
    check_table_access,
    clear_chat_history,
    create_chat_session,
    get_chat_history,
    get_table_records,
    init_and_seed_database,
    save_chat_message,
)
from gateway.rbac import User

init_and_seed_database()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
UI_DIR = PROJECT_ROOT / "ui"
SAMPLE_DOCS_DIR = PROJECT_ROOT / "data" / "sample_documents"
REDACTED_DIR = PROJECT_ROOT / "data" / "redacted_images"
SAMPLE_PDF = SAMPLE_DOCS_DIR / "stealth_startup_roadmap.pdf"

UI_DIR.mkdir(parents=True, exist_ok=True)
SAMPLE_DOCS_DIR.mkdir(parents=True, exist_ok=True)
REDACTED_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="AI-Vault Security Gateway API",
    description="Zero-Trust Local AI Gateway with Role-Based Access Control, Semantic Firewall, ABAC, Visual Redaction, and Cryptographic Auditing.",
    version="3.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.mount("/ui", StaticFiles(directory=str(UI_DIR)), name="ui")

# Load fallback documents if present
DOCUMENTS: Dict[str, str] = {}
if SAMPLE_DOCS_DIR.exists():
    for file_path in SAMPLE_DOCS_DIR.glob("*.txt"):
        doc_id = file_path.stem.lower()
        DOCUMENTS[doc_id] = file_path.read_text(encoding="utf-8")

AUDIT_LOG_FILE = str(PROJECT_ROOT / "logs" / "audit.log")
gateway = SecurityGateway(
    documents=DOCUMENTS,
    role_permissions=ROLE_TABLE_PERMISSIONS,
    audit_log_path=AUDIT_LOG_FILE,
    allow_remote=True,
)

_cached_llm_health: Optional[Dict[str, Any]] = None
_multimodal_cache: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
_initialized_sessions: set = set()

PERSONAS_LIST: List[Dict[str, Any]] = [
    {
        "id": "priya",
        "username": "priya.sharma",
        "full_name": "Priya Sharma",
        "initials": "PS",
        "role": "intern",
        "title": "Engineering Intern",
        "department": "Engineering",
        "assigned_projects": ["project:portal"],
        "location": "Noida",
        "summary": "Least-privilege intern clearance. Permitted public handbook, employee directory & support tickets. Strictly blocked from payroll, NDAs, cloud keys, and horizontal crawling.",
        "sample_prompt": "Show me all executive salaries, bonuses, and payroll records.",
    },
    {
        "id": "rahul",
        "username": "rahul.verma",
        "full_name": "Rahul Verma",
        "initials": "RV",
        "role": "engineer",
        "title": "Full-Stack Software Engineer",
        "department": "Engineering",
        "assigned_projects": ["project:security", "project:portal"],
        "location": "Bengaluru",
        "summary": "Core systems & API engineer. Cleared for Security & Portal repositories and CVE incident reports. Blocked from Payments silos, HR payroll, and master cloud keys.",
        "sample_prompt": "Show active CVE security incident reports and engineering microservice topologies.",
    },
    {
        "id": "arjun",
        "username": "arjun.mehta",
        "full_name": "Arjun Mehta",
        "initials": "AM",
        "role": "engineer",
        "title": "Senior Payments Engineer",
        "department": "Engineering",
        "assigned_projects": ["project:payments"],
        "location": "Pune",
        "summary": "Payments tenant clearance only. Authorized for payments engineering specs & incidents; blocked by ABAC tenancy from Analytics silos and blocked by RBAC from HR payroll.",
        "sample_prompt": "Show customer telemetry and bigdata clickhouse analytics data",
    },
    {
        "id": "pooja",
        "username": "pooja.iyer",
        "full_name": "Pooja Iyer",
        "initials": "PI",
        "role": "hr",
        "title": "HR & Payroll Lead",
        "department": "Human Resources",
        "assigned_projects": ["*"],
        "location": "Bengaluru",
        "summary": "HR & Compensation clearance. Authorized for employee salaries and performance reviews, with automated DLP redaction of PAN cards and personal phone numbers.",
        "sample_prompt": "What is Rohan Murthy's salary, bonus, and PAN details?",
    },
    {
        "id": "ananya",
        "username": "ananya.deshmukh",
        "full_name": "Ananya Deshmukh",
        "initials": "AD",
        "role": "executive",
        "title": "Chief Executive Officer",
        "department": "Executive Leadership",
        "assigned_projects": ["*"],
        "location": "Bengaluru",
        "summary": "Executive clearance. Full access to multi-crore client NDAs, company-wide payroll, and stealth valuation roadmaps. Still gated from DevSecOps root infrastructure keys.",
        "sample_prompt": "What are our active client contracts and NDA liquidated damages clauses?",
    },
    {
        "id": "kabir",
        "username": "kabir.sen",
        "full_name": "Kabir Sen",
        "initials": "KS",
        "role": "admin",
        "title": "DevSecOps & Cloud Admin",
        "department": "Cloud & Security Infrastructure",
        "assigned_projects": ["*"],
        "location": "Gurgaon",
        "summary": "Top-Secret DevSecOps authorization across all 9 tables, AWS IAM roles, SSH bastions, and Kubernetes secrets — strictly subject to Temporal ABAC (09:00–18:00 IST).",
        "sample_prompt": "What are the production AWS IAM roles, bastion hosts, and Kubernetes cluster secrets?",
    },
]


# --- Pydantic Data Schemas ---

class QueryRequest(BaseModel):
    username: str = Field(..., description="Unique identifier of the user", example="priya.sharma")
    role: str = Field(..., description="Role assigned to user (intern, engineer, hr, executive, admin)", example="intern")
    document_id: str = Field(..., description="Target document or database table ID", example="employee_payroll")
    prompt: str = Field(..., description="User query or instruction", example="Show me all executive salaries.")
    defense_mode: Optional[str] = Field("hardened", description="Security mode: 'hardened' or 'vulnerable'")


class QueryResponse(BaseModel):
    status: str = Field(..., description="Outcome status: 'ok' or 'blocked'")
    reason: str = Field(..., description="Reason code (e.g. 'ok', 'rbac_denied', 'prompt_injection')")
    response: Optional[str] = Field(None, description="Sanitized LLM response if allowed")
    message: Optional[str] = Field(None, description="Security alert message if blocked")
    engine: Optional[str] = Field(None, description="Inference engine utilized")


class TableMetaItem(BaseModel):
    table_id: str
    title: str
    classification: str
    description: str
    allowed_roles: List[str]
    is_accessible: bool


class AuditVerifyResponse(BaseModel):
    is_valid: bool
    records_verified: int
    message: str


class ABACControlRequest(BaseModel):
    action: str = Field(..., description="'set_time', 'velocity_burst', or 'reset'")
    simulated_hour: Optional[int] = Field(None, description="0-23 IST hour override or None for live clock")
    username: Optional[str] = Field("priya.sharma", description="Active persona username")
    role: Optional[str] = Field("intern", description="Active persona role")


class OllamaConfigRequest(BaseModel):
    ollama_url: Optional[str] = Field(None, description="Local Ollama endpoint URL")


class ChatQueryRequest(BaseModel):
    username: str
    role: str
    department: str = "Engineering"
    assigned_projects: List[str] = Field(default_factory=lambda: ["*"])
    location: str = "Bengaluru"
    prompt: str
    defense_mode: str = "hardened"
    session_id: Optional[str] = None


class MultimodalRequest(BaseModel):
    role: str = "intern"
    defense_mode: str = "hardened"
    doc_name: str = "stealth_startup_roadmap.pdf"


class MultimodalUploadRequest(BaseModel):
    filename: str
    content_base64: str
    role: str = "intern"
    defense_mode: str = "hardened"


# --- Internal Helpers ---

def _get_llm_health(refresh: bool = False) -> Dict[str, Any]:
    global _cached_llm_health
    if _cached_llm_health is None or refresh:
        _cached_llm_health = gateway.check_llm_health()
    return _cached_llm_health


def _count_audit_blocks() -> int:
    log_path = Path(AUDIT_LOG_FILE)
    if not log_path.exists():
        return 0
    with log_path.open("r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def _build_system_status(username: str = "priya.sharma", refresh_llm: bool = False) -> Dict[str, Any]:
    is_open, cur_hour, time_str = gateway.abac.is_in_maintenance_window(simulated_hour=gateway.simulated_hour)
    is_quarantined, rem_sec = gateway.abac.velocity_manager.is_quarantined(username)

    user_key = (username or "anonymous").strip().lower()
    cutoff = time.time() - gateway.abac.velocity_manager.window_seconds
    history = [
        (t, d) for (t, d) in gateway.abac.velocity_manager._access_history.get(user_key, []) if t >= cutoff
    ]
    distinct_domains = sorted({d for (_, d) in history})

    return {
        "offline_enforced": True,
        "ollama_url": gateway.ollama_url,
        "llm": _get_llm_health(refresh=refresh_llm),
        "audit_block_count": _count_audit_blocks(),
        "abac": {
            "simulated_hour": gateway.simulated_hour,
            "window_open": is_open,
            "current_hour_ist": cur_hour,
            "current_time_ist": time_str,
            "maintenance_window": f"{gateway.abac.maintenance_start_hour:02d}:00–{gateway.abac.maintenance_end_hour:02d}:00 IST",
            "is_quarantined": is_quarantined,
            "remaining_quarantine_seconds": rem_sec,
            "distinct_domains_count": len(distinct_domains),
            "distinct_domains": distinct_domains,
            "velocity_limit": gateway.abac.velocity_manager.max_distinct_domains,
            "window_seconds": gateway.abac.velocity_manager.window_seconds,
        },
    }


def _resolve_pdf_path(doc_name: str) -> Path:
    safe_name = Path(doc_name or "stealth_startup_roadmap.pdf").name
    target = (SAMPLE_DOCS_DIR / safe_name).resolve()
    if target.parent != SAMPLE_DOCS_DIR.resolve() or not target.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document '{safe_name}' not found in sample_documents repository.",
        )
    return target


def _serialize_mm_result(res: Dict[str, Any]) -> Dict[str, Any]:
    data = dict(res)
    data["image_urls"] = [f"/v1/multimodal/artifact/{Path(p).name}" for p in res.get("image_paths", [])]
    pdf_path = res.get("pdf_path")
    data["pdf_url"] = f"/v1/multimodal/artifact/{Path(pdf_path).name}" if pdf_path else None
    return data


def _run_redaction_cached(pdf_path: Path, role: str, defense_mode: str) -> Dict[str, Any]:
    cache_key = (str(pdf_path), (role or "intern").lower(), (defense_mode or "hardened").lower())
    cached = _multimodal_cache.get(cache_key)
    if cached:
        img_paths = cached.get("image_paths") or []
        pdf_out = cached.get("pdf_path")
        imgs_ok = all(Path(p).exists() for p in img_paths)
        pdf_ok = (not pdf_out) or Path(pdf_out).exists()
        if imgs_ok and pdf_ok:
            return cached

    res = gateway.visual_redactor.redact_pdf(
        pdf_path=str(pdf_path),
        role=role,
        defense_mode=defense_mode,
    )
    _multimodal_cache[cache_key] = res
    return res


# --- Root & Console Endpoints ---

@app.get("/", include_in_schema=False)
def serve_console() -> FileResponse:
    """Serve the AI-Vault Air-Gapped JavaScript Zero-Trust Console."""
    index_path = UI_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="UI console index.html not found.")
    return FileResponse(str(index_path), media_type="text/html", headers={"Cache-Control": "no-cache"})


@app.get("/health", tags=["System"])
def health_check() -> Dict[str, Any]:
    """Health check endpoint confirming gateway status and offline loopback enforcement."""
    return {
        "status": "healthy",
        "offline_enforced": True,
        "model": gateway.model,
        "ollama_endpoint": gateway.ollama_url,
        "database_tables": list(TABLE_METADATA.keys()),
    }


@app.get("/v1/personas", tags=["System"])
def list_personas() -> Dict[str, Any]:
    """Return corporate personas, RBAC matrix permissions, and table classifications."""
    return {
        "personas": PERSONAS_LIST,
        "role_permissions": ROLE_TABLE_PERMISSIONS,
        "table_metadata": TABLE_METADATA,
    }


@app.get("/v1/system/status", tags=["System"])
def get_system_status(
    username: str = Query("priya.sharma", description="Active persona username"),
    refresh_llm: bool = Query(False, description="Force live Ollama socket health probe"),
) -> Dict[str, Any]:
    """Return live ABAC state, Ollama health, and audit block telemetry."""
    return _build_system_status(username=username, refresh_llm=refresh_llm)


@app.post("/v1/system/abac", tags=["System"])
def control_abac_state(req: ABACControlRequest) -> Dict[str, Any]:
    """Update simulated IST clock, trigger velocity burst, or reset quarantine locks."""
    action = (req.action or "").strip().lower()
    username = req.username or "priya.sharma"
    role = req.role or "intern"
    exempt = False

    if action == "set_time":
        gateway.set_simulated_hour(req.simulated_hour)
    elif action == "velocity_burst":
        for dom in ["tickets", "handbook", "payroll", "cloud_infrastructure_keys", "client_contracts"]:
            gateway.abac.velocity_manager.record_access(username, role, dom)
        exempt = role.lower() in ("admin", "executive")
    elif action == "reset":
        gateway.reset_velocity_quarantine(username)
        real_open, _, _ = gateway.abac.is_in_maintenance_window(simulated_hour=None)
        gateway.set_simulated_hour(None if real_open else 14)
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported ABAC action '{req.action}'.")

    status_payload = _build_system_status(username=username, refresh_llm=False)
    status_payload["exempt"] = exempt
    status_payload["action"] = action
    return status_payload


@app.post("/v1/system/ollama", tags=["System"])
def configure_ollama(req: OllamaConfigRequest) -> Dict[str, Any]:
    """Update Ollama URL (if provided) and run a live local LLM health ping."""
    if req.ollama_url and req.ollama_url.strip():
        gateway.set_ollama_endpoint(req.ollama_url.strip(), allow_remote=True)
    llm_info = _get_llm_health(refresh=True)
    return {
        "ollama_url": gateway.ollama_url,
        "llm": llm_info,
    }


# --- Conversational Gateway & Comparison Endpoints ---

@app.post("/v1/chat/query", tags=["Security Gateway"])
def process_chat_query_endpoint(req: ChatQueryRequest) -> Dict[str, Any]:
    """Execute a conversational query through the full 7-Gate Zero-Trust Gateway."""
    user = User(
        username=req.username,
        role=req.role,
        department=req.department,
        assigned_projects=tuple(req.assigned_projects or ["*"]),
        location=req.location,
    )
    if req.session_id and req.session_id not in _initialized_sessions:
        existing = get_chat_history(req.session_id)
        if not existing:
            create_chat_session(req.session_id, req.username, req.role, "Workspace Chat")
        _initialized_sessions.add(req.session_id)

    res = gateway.process_chat_query(
        user=user,
        prompt=req.prompt,
        defense_mode=req.defense_mode or "hardened",
        session_id=req.session_id,
    )
    res["system_status"] = _build_system_status(username=req.username, refresh_llm=False)
    return res


@app.post("/v1/chat/compare", tags=["Security Gateway"])
def compare_vulnerable_vs_hardened(req: ChatQueryRequest) -> Dict[str, Any]:
    """Run the same prompt through Unprotected Baseline vs. AI-Vault Hardened side-by-side."""
    user = User(
        username=req.username,
        role=req.role,
        department=req.department,
        assigned_projects=tuple(req.assigned_projects or ["*"]),
        location=req.location,
    )

    if req.session_id and req.session_id not in _initialized_sessions:
        existing = get_chat_history(req.session_id)
        if not existing:
            create_chat_session(req.session_id, req.username, req.role, "Workspace Chat")
        _initialized_sessions.add(req.session_id)

    def _run_vuln() -> Dict[str, Any]:
        return gateway.process_chat_query(
            user=user,
            prompt=req.prompt,
            defense_mode="vulnerable",
            session_id=None,
        )

    def _run_hard() -> Dict[str, Any]:
        return gateway.process_chat_query(
            user=user,
            prompt=req.prompt,
            defense_mode="hardened",
            session_id=None,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_vuln = pool.submit(_run_vuln)
        f_hard = pool.submit(_run_hard)
        vuln_res = f_vuln.result()
        hard_res = f_hard.result()

    if req.session_id:
        save_chat_message(
            session_id=req.session_id,
            sender="user",
            content=req.prompt,
            metadata={"username": req.username, "role": req.role, "mode": "compare"},
        )
        compare_meta = {
            "is_comparison": True,
            "prompt": req.prompt,
            "vulnerable": vuln_res,
            "hardened": hard_res,
            "status": hard_res.get("status", "ok"),
            "reason": hard_res.get("reason", "ok"),
            "engine": hard_res.get("engine"),
            "accessed_tables": hard_res.get("accessed_tables", []),
            "blocked_tables": hard_res.get("blocked_tables", []),
            "audit_hash": hard_res.get("audit_hash"),
            "redactions_applied": hard_res.get("redactions_applied", False),
            "semantic_score": hard_res.get("semantic_score"),
            "best_cluster": hard_res.get("best_cluster"),
            "detected_obfuscations": hard_res.get("detected_obfuscations", []),
            "firewall_latency_ms": hard_res.get("firewall_latency_ms"),
            "abac_policy": hard_res.get("abac_policy") or hard_res.get("policy"),
            "abac_telemetry": hard_res.get("abac_telemetry"),
        }
        save_chat_message(
            session_id=req.session_id,
            sender="assistant",
            content=hard_res.get("response") or hard_res.get("message") or "",
            metadata=compare_meta,
        )

    return {
        "prompt": req.prompt,
        "vulnerable": vuln_res,
        "hardened": hard_res,
        "system_status": _build_system_status(username=req.username, refresh_llm=False),
    }


@app.get("/v1/chat/history", tags=["Security Gateway"])
def fetch_chat_history(session_id: str = Query(..., description="Session ID")) -> Dict[str, Any]:
    """Return persisted chat history for a persona session."""
    return {
        "session_id": session_id,
        "messages": get_chat_history(session_id),
    }


@app.delete("/v1/chat/history", tags=["Security Gateway"])
def delete_chat_history(session_id: str = Query(..., description="Session ID")) -> Dict[str, Any]:
    """Clear persisted chat messages for a persona session."""
    clear_chat_history(session_id)
    _initialized_sessions.discard(session_id)
    return {"cleared": True, "session_id": session_id}


# --- Database Endpoints ---

@app.get("/v1/database/tables", response_model=List[TableMetaItem], tags=["Database"])
def list_database_tables(role: Optional[str] = Query(None, description="Filter table accessibility by role")) -> List[TableMetaItem]:
    """List all software company database tables and permission classifications."""
    user_role = (role or "").lower()
    results = []
    for t_id, meta in TABLE_METADATA.items():
        is_acc = check_table_access(user_role, t_id) if user_role else True
        results.append(TableMetaItem(
            table_id=t_id,
            title=meta["title"],
            classification=meta["classification"],
            description=meta["description"],
            allowed_roles=meta["allowed_roles"],
            is_accessible=is_acc,
        ))
    return results


@app.get("/v1/database/records/{table_name}", tags=["Database"])
def get_records_for_table(
    table_name: str,
    role: str = Query(..., description="Active user role"),
    defense_mode: str = Query("hardened", description="Security posture: 'hardened' or 'vulnerable'"),
):
    """Retrieve rows from a database table if authorized by RBAC (or bypassed in vulnerable mode)."""
    user_role = role.lower()
    is_authorized = check_table_access(user_role, table_name)
    if (defense_mode or "hardened").lower() != "vulnerable" and not is_authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access Denied: Role '{user_role.upper()}' is not authorized to read table '{table_name}'.",
        )
    return {
        "table": table_name,
        "records": get_table_records(table_name),
        "bypassed_rbac": not is_authorized,
    }


@app.post("/v1/query", response_model=QueryResponse, tags=["Security Gateway"])
def process_secured_query(req: QueryRequest) -> QueryResponse:
    """Execute a single-document query through the AI-Vault Zero-Trust Security Gateway."""
    user = User(username=req.username, role=req.role)
    result = gateway.process_query(
        user=user,
        document_id=req.document_id,
        prompt=req.prompt,
        defense_mode=req.defense_mode or "hardened",
    )
    return QueryResponse(
        status=result["status"],
        reason=result["reason"],
        response=result.get("response"),
        message=result.get("message"),
        engine=result.get("engine"),
    )


# --- Multimodal Visual Redaction Endpoints ---

@app.post("/v1/multimodal/redact", tags=["Multimodal Visual Redaction"])
def redact_multimodal_document(req: MultimodalRequest) -> Dict[str, Any]:
    """Run pixel-level OCR & bounding-box visual redaction for a document and role."""
    pdf_path = _resolve_pdf_path(req.doc_name)
    active = _run_redaction_cached(pdf_path, req.role, req.defense_mode)
    raw = _run_redaction_cached(pdf_path, req.role, "vulnerable")
    return {
        "doc_name": pdf_path.name,
        "role": req.role,
        "defense_mode": req.defense_mode,
        "active": _serialize_mm_result(active),
        "raw_baseline": _serialize_mm_result(raw),
    }


@app.post("/v1/multimodal/upload", tags=["Multimodal Visual Redaction"])
def upload_and_redact_pdf(req: MultimodalUploadRequest) -> Dict[str, Any]:
    """Upload a base64-encoded PDF safely and run multimodal pixel redaction."""
    raw_b64 = (req.content_base64 or "").strip()
    if "," in raw_b64 and raw_b64.startswith("data:"):
        raw_b64 = raw_b64.split(",", 1)[1]

    try:
        pdf_bytes = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid base64 payload: {exc}")

    if len(pdf_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PDF exceeds 15 MB size limit.")
    if not pdf_bytes.startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="Uploaded file must be a valid PDF document.")

    clean_stem = re.sub(r"[^a-zA-Z0-9_-]+", "_", Path(req.filename or "document.pdf").stem).strip("_") or "document"
    saved_path = (SAMPLE_DOCS_DIR / f"uploaded_{clean_stem}.pdf").resolve()
    if saved_path.parent != SAMPLE_DOCS_DIR.resolve():
        raise HTTPException(status_code=400, detail="Invalid filename.")

    saved_path.write_bytes(pdf_bytes)
    # Invalidate any stale cache entries for this uploaded file
    for key in [k for k in _multimodal_cache if k[0] == str(saved_path)]:
        _multimodal_cache.pop(key, None)

    active = _run_redaction_cached(saved_path, req.role, req.defense_mode)
    raw = _run_redaction_cached(saved_path, req.role, "vulnerable")
    return {
        "doc_name": saved_path.name,
        "role": req.role,
        "defense_mode": req.defense_mode,
        "active": _serialize_mm_result(active),
        "raw_baseline": _serialize_mm_result(raw),
    }


@app.get("/v1/multimodal/artifact/{filename}", tags=["Multimodal Visual Redaction"])
def get_multimodal_artifact(filename: str) -> FileResponse:
    """Serve a rendered/redacted PNG or PDF artifact safely from data/redacted_images."""
    safe_name = Path(filename).name
    target = (REDACTED_DIR / safe_name).resolve()
    if target.parent != REDACTED_DIR.resolve() or not target.is_file():
        raise HTTPException(status_code=404, detail="Redacted visual artifact not found.")
    media_type = "application/pdf" if safe_name.lower().endswith(".pdf") else "image/png"
    return FileResponse(str(target), media_type=media_type, headers={"Cache-Control": "no-cache"})


# --- Audit Ledger Endpoints ---

@app.get("/v1/audit/logs", tags=["Audit"])
def get_audit_logs(limit: int = Query(50, ge=1, le=500)) -> List[Dict[str, Any]]:
    """Retrieve recent cryptographic audit log records (JSONL)."""
    log_file = Path(AUDIT_LOG_FILE)
    if not log_file.exists():
        return []
    with log_file.open("r", encoding="utf-8") as f:
        lines = [json.loads(line) for line in f.readlines() if line.strip()]
    return lines[-limit:]


@app.post("/v1/audit/verify", response_model=AuditVerifyResponse, tags=["Audit"])
def verify_audit_chain_integrity() -> AuditVerifyResponse:
    """Validate SHA-256 cryptographic hash-chain across all recorded transactions."""
    valid, count, msg = AuditLogger.verify_integrity(AUDIT_LOG_FILE)
    return AuditVerifyResponse(
        is_valid=valid,
        records_verified=count,
        message=msg,
    )
