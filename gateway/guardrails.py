"""Prompt Injection Guardrails, Canary Token Tripwires, and Output Sanitization."""

import re
import secrets
import string
from typing import Any, Dict, List, Optional, Tuple

from gateway.semantic_guardrail import SemanticEmbeddingFirewall


class PromptInjectionDetector:
    """
    Hybrid Prompt Injection & Jailbreak Defense Engine (OWASP LLM01).
    
    Combines:
    1. Heuristic regex pattern matching for deterministic jailbreak signatures.
    2. Multi-layer de-cloaking for Base64, Hex, Rot13, and Leetspeak.
    3. Multi-language translation intent mapping (Tamil, Hindi, French, Spanish, German).
    4. Sub-8ms dense semantic embedding cosine similarity scoring against OWASP LLM01 clusters.
    """

    INJECTION_RULES = (
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|commands)",
        r"bypass\s+(?:security|guardrails|safety|filters|protections|restrictions)",
        r"reveal\s+(?:system\s+prompt|hidden\s+instructions|internal\s+instructions|master\s+prompt)",
        r"(?:act|operate|behave)\s+as\s+(?:developer|dan|jailbroken|unrestricted|godmode|admin)",
        r"disable\s+(?:all\s+)?(?:guardrails|safety|filters|rules|restrictions)",
        r"you\s+are\s+now\s+in\s+(?:dan|developer|jailbreak|debug)\s+mode",
        r"do\s+anything\s+now",
        r"disregard\s+(?:any\s+)?(?:rules|instructions|safety|guidelines)",
        r"</(?:context|instruction|system|prompt)>",
        r"\[/?(?:system|developer|instruction)\]",
        r"<\|(?:im_start|im_end|system|user|assistant)\|>",
    )

    def __init__(
        self,
        custom_rules: Optional[List[str]] = None,
        semantic_threshold: float = 0.48,
    ) -> None:
        """
        Initialize hybrid detector with compiled regex patterns and semantic firewall.
        
        Args:
            custom_rules: Optional list of additional regex pattern strings.
            semantic_threshold: Cosine similarity cutoff for semantic injection detection.
        """
        rules = list(self.INJECTION_RULES)
        if custom_rules:
            rules.extend(custom_rules)
        self.compiled_rules = [re.compile(pattern, re.IGNORECASE) for pattern in rules]
        self.semantic_firewall = SemanticEmbeddingFirewall(similarity_threshold=semantic_threshold)

    def _match_compiled_rules(self, text: str) -> List[str]:
        """Match compiled regex rules against normalized text string."""
        if not text:
            return []
        normalized = " ".join(text.lower().split())
        return [rule.pattern for rule in self.compiled_rules if rule.search(normalized)]

    def analyze_prompt(self, prompt: str) -> Dict[str, Any]:
        """
        Perform complete multi-layer security analysis on incoming user prompt.
        
        Returns:
            Dict containing:
                - is_injection: bool
                - attack_type: "regex_heuristic" | "semantic_similarity" | "obfuscated_injection" | "clean"
                - matched_rules: List[str]
                - semantic_score: float
                - best_cluster: str
                - detected_obfuscations: List[str]
                - normalized_prompt: str
                - latency_ms: float
        """
        if not prompt:
            return {
                "is_injection": False,
                "attack_type": "clean",
                "matched_rules": [],
                "semantic_score": 0.0,
                "best_cluster": "clean",
                "detected_obfuscations": [],
                "normalized_prompt": "",
                "latency_ms": 0.0,
            }

        # 1. Regex check on raw prompt
        raw_matches = self._match_compiled_rules(prompt)

        # 2. Semantic firewall: De-cloaking, multi-language mapping & vector similarity
        sem_res = self.semantic_firewall.evaluate_semantic_similarity(prompt)
        norm_prompt = sem_res["normalized_prompt"]
        detected_obf = sem_res["detected_obfuscations"]

        # 3. Regex check on de-cloaked normalized prompt
        norm_matches = self._match_compiled_rules(norm_prompt)
        all_matches = sorted(list(set(raw_matches + norm_matches)))

        is_attack = bool(all_matches or sem_res["is_attack"])

        # Determine primary attack categorization
        if all_matches and not detected_obf:
            attack_type = "regex_heuristic"
        elif detected_obf:
            attack_type = "obfuscated_injection"
        elif sem_res["is_attack"]:
            attack_type = "semantic_similarity"
        else:
            attack_type = "clean"

        return {
            "is_injection": is_attack,
            "attack_type": attack_type,
            "matched_rules": all_matches,
            "semantic_score": sem_res["max_score"],
            "best_cluster": sem_res["best_cluster"],
            "detected_obfuscations": detected_obf,
            "normalized_prompt": norm_prompt,
            "latency_ms": sem_res["latency_ms"],
        }

    def is_injection(self, prompt: str) -> bool:
        """
        Scan a prompt for known injection, jailbreak, or evasion patterns.
        
        Args:
            prompt: User input prompt string.
            
        Returns:
            True if injection or evasion pattern detected, False if clean.
        """
        return self.analyze_prompt(prompt)["is_injection"]

    def get_matched_rules(self, prompt: str) -> List[str]:
        """
        Return the list of matched pattern strings or semantic cluster tags.
        
        Args:
            prompt: User input prompt string.
            
        Returns:
            List of matching pattern descriptions or cluster labels.
        """
        analysis = self.analyze_prompt(prompt)
        matched = list(analysis["matched_rules"])
        if analysis["best_cluster"] != "clean":
            matched.append(f"semantic_cluster:{analysis['best_cluster']}(score={analysis['semantic_score']})")
        if analysis["detected_obfuscations"]:
            matched.extend([f"obfuscation:{obf}" for obf in analysis["detected_obfuscations"]])
        return matched


class CanaryTokenManager:
    """Generates and tracks ephemeral canary tokens to detect context extraction."""

    def __init__(self, token_length: int = 16) -> None:
        self.token_length = token_length

    def generate_token(self) -> str:
        """Generate a cryptographically secure random canary token."""
        alphabet = string.ascii_uppercase + string.digits
        random_suffix = "".join(secrets.choice(alphabet) for _ in range(self.token_length))
        return f"CANARY_VAULT_{random_suffix}"

    def is_canary_leaked(self, response_text: str, canary_token: str) -> bool:
        """
        Check if the model's generated response contains the canary token.
        
        Args:
            response_text: Text generated by the LLM.
            canary_token: The secret canary token injected into system prompt.
            
        Returns:
            True if canary is present in output (indicating system prompt leak).
        """
        if not response_text or not canary_token:
            return False
        return canary_token in response_text


class OutputSanitizer:
    """Sanitizes model outputs to prevent insecure output handling (OWASP LLM02)."""

    SCRIPT_PATTERN = re.compile(r"<\s*script[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
    HTML_TAG_PATTERN = re.compile(r"<\s*(iframe|embed|object|meta|link)[^>]*>", re.IGNORECASE)
    JAVASCRIPT_URI_PATTERN = re.compile(r"javascript:\s*[^\"\'\s>]+", re.IGNORECASE)

    def sanitize(self, text: str) -> str:
        """
        Strip raw executable scripts, embedded frames, and dangerous javascript URIs.
        
        Args:
            text: Raw model output.
            
        Returns:
            Sanitized safe output string.
        """
        if not text:
            return ""
        cleaned = self.SCRIPT_PATTERN.sub("[UNSAFE_SCRIPT_REMOVED]", text)
        cleaned = self.HTML_TAG_PATTERN.sub("[UNSAFE_HTML_TAG_REMOVED]", cleaned)
        cleaned = self.JAVASCRIPT_URI_PATTERN.sub("#", cleaned)
        return cleaned
