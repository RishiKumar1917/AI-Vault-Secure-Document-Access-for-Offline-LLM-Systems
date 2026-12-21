"""Attribute-Based Access Control (ABAC) & Time-Variant Clearance Engine for AI-Vault.

Enforces dynamic Zero-Trust policies across subject, resource, and environmental signals:
1. Temporal Gating:
   Restricted top-secret resources (e.g. cloud_infrastructure_keys, master AWS roles,
   SSH bastions) are strictly accessible only during authorized enterprise maintenance windows
   (09:00 - 18:00 IST). Outside this window, access is blocked even for administrative roles.
2. Department & Project Tenancy:
   Enforces horizontal project compartmentalization. An engineer assigned to 'project:payments'
   can only retrieve documentation and database records tagged with 'project:payments' (or global),
   blocking horizontal insider data crawling into 'project:analytics' or other tenant silos.
3. Behavioral Anomaly & Velocity Tripwires:
   Monitors query frequency and domain diversity across a sliding time window (30 seconds).
   If a user queries >= 5 distinct document domains within 30 seconds, an internal
   quarantine lock is triggered, halting further queries and raising a critical alert in the audit ledger.
"""

from datetime import datetime, timezone, timedelta
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

# Indian Standard Time (IST) offset: UTC + 5:30
IST_OFFSET = timedelta(hours=5, minutes=30)
IST_TZ = timezone(IST_OFFSET, name="IST")

# Default Maintenance Window: 09:00 IST to 18:00 IST
DEFAULT_MAINTENANCE_START_HOUR = 9
DEFAULT_MAINTENANCE_END_HOUR = 18

# Recognized Project Tenancy Identifiers
KNOWN_PROJECT_TAGS = {
    "project:payments": {
        "title": "Core Payments & Billing Engine",
        "keywords": ["payment", "payments", "billing", "stripe", "upi", "npci", "reconciliation"],
    },
    "project:analytics": {
        "title": "BigData Customer & Telemetry Analytics",
        "keywords": ["analytics", "bigdata", "clickhouse", "snowflake", "kafka", "telemetry", "behavioral"],
    },
    "project:security": {
        "title": "AI-Vault Gateway & Security Core",
        "keywords": ["ai-vault", "gateway", "firewall", "sandbox", "guardrails", "security core"],
    },
    "project:portal": {
        "title": "Enterprise Customer Portal",
        "keywords": ["portal", "frontend", "customer portal", "react", "vite"],
    },
}


class VelocityTripwireManager:
    """
    Monitors user access patterns over a sliding time window.
    Detects horizontal insider data crawling and enforces automated quarantine locks.
    """

    def __init__(
        self,
        window_seconds: float = 30.0,
        max_distinct_domains: int = 5,
        quarantine_duration_seconds: float = 60.0,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_distinct_domains = max_distinct_domains
        self.quarantine_duration_seconds = quarantine_duration_seconds

        # username -> list of (timestamp, domain)
        self._access_history: Dict[str, List[Tuple[float, str]]] = {}
        # username -> quarantine_expiry_timestamp
        self._quarantined_users: Dict[str, float] = {}

    def is_quarantined(self, username: str) -> Tuple[bool, float]:
        """
        Check if a user is currently under a behavioral quarantine lock.
        
        Returns:
            (is_quarantined: bool, remaining_seconds: float)
        """
        user_key = (username or "").strip().lower()
        now = time.time()
        expiry = self._quarantined_users.get(user_key)
        if expiry is not None:
            if now < expiry:
                return True, round(expiry - now, 1)
            else:
                # Quarantine expired, release user
                del self._quarantined_users[user_key]
                return False, 0.0
        return False, 0.0

    def record_access(
        self,
        username: str,
        role: str,
        domain: str,
        now_override: Optional[float] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Record a query access event and evaluate velocity tripwire thresholds.
        
        Returns:
            (allowed: bool, status: str, telemetry: dict)
        """
        user_key = (username or "anonymous").strip().lower()
        now = now_override if now_override is not None else time.time()

        # 1. Check if user is already quarantined
        is_locked, remaining_sec = self.is_quarantined(user_key)
        if is_locked:
            return False, "quarantine_active", {
                "user": user_key,
                "reason": "User is actively quarantined due to prior data crawling detection.",
                "remaining_quarantine_seconds": remaining_sec,
            }

        # 2. Add current access to history
        domain_key = (domain or "general").strip().lower()
        if user_key not in self._access_history:
            self._access_history[user_key] = []
        self._access_history[user_key].append((now, domain_key))

        # 3. Prune entries outside sliding window
        cutoff = now - self.window_seconds
        self._access_history[user_key] = [
            (t, d) for (t, d) in self._access_history[user_key] if t >= cutoff
        ]

        # 4. Count distinct domains accessed in window
        distinct_domains = sorted(list({d for (_, d) in self._access_history[user_key]}))
        num_distinct = len(distinct_domains)

        telemetry = {
            "user": user_key,
            "role": role,
            "window_seconds": self.window_seconds,
            "distinct_domains_count": num_distinct,
            "distinct_domains": distinct_domains,
            "total_queries_in_window": len(self._access_history[user_key]),
        }

        # 5. Admin and Executive roles are exempt from velocity quarantine
        if (role or "").lower() in {"admin", "executive"}:
            return True, "ok", telemetry

        # 6. Check tripwire threshold
        if num_distinct >= self.max_distinct_domains:
            # Place user under quarantine lock
            lock_expiry = now + self.quarantine_duration_seconds
            self._quarantined_users[user_key] = lock_expiry
            telemetry["quarantine_duration_seconds"] = self.quarantine_duration_seconds
            telemetry["lock_expiry"] = lock_expiry
            return False, "velocity_tripwire_triggered", telemetry

        return True, "ok", telemetry

    def reset_quarantine(self, username: Optional[str] = None) -> None:
        """Clear quarantine locks for a specific user or globally."""
        if username:
            self._quarantined_users.pop(username.strip().lower(), None)
            self._access_history.pop(username.strip().lower(), None)
        else:
            self._quarantined_users.clear()
            self._access_history.clear()


class ABACController:
    """
    Master Attribute-Based Access Control (ABAC) Orchestrator.
    
    Coordinates:
    - Temporal Gating (Time-Variant Clearance for TOP_SECRET & Cloud Keys)
    - Department & Project Tenancy (Horizontal Data Compartmentalization)
    - Behavioral Anomaly & Velocity Tripwires
    """

    def __init__(
        self,
        maintenance_start_hour: int = DEFAULT_MAINTENANCE_START_HOUR,
        maintenance_end_hour: int = DEFAULT_MAINTENANCE_END_HOUR,
        velocity_window_seconds: float = 30.0,
        max_distinct_domains: int = 5,
        quarantine_duration_seconds: float = 60.0,
    ) -> None:
        self.maintenance_start_hour = maintenance_start_hour
        self.maintenance_end_hour = maintenance_end_hour
        self.velocity_manager = VelocityTripwireManager(
            window_seconds=velocity_window_seconds,
            max_distinct_domains=max_distinct_domains,
            quarantine_duration_seconds=quarantine_duration_seconds,
        )

    # -------------------------------------------------------------------------
    # 1. TEMPORAL GATING (TIME-VARIANT CLEARANCE)
    # -------------------------------------------------------------------------

    def get_current_ist_time(self) -> datetime:
        """Return current time in Indian Standard Time (IST, UTC+5:30)."""
        return datetime.now(timezone.utc).astimezone(IST_TZ)

    def is_in_maintenance_window(
        self,
        current_time: Optional[datetime] = None,
        simulated_hour: Optional[int] = None,
    ) -> Tuple[bool, int, str]:
        """
        Check if the current (or simulated) time is within the authorized maintenance window (09:00 - 18:00 IST).
        
        Returns:
            (is_open: bool, current_hour_ist: int, time_str: str)
        """
        if simulated_hour is not None:
            hour = simulated_hour
            time_str = f"{hour:02d}:00 IST (Simulated)"
        else:
            ist_now = current_time.astimezone(IST_TZ) if current_time else self.get_current_ist_time()
            hour = ist_now.hour
            time_str = ist_now.strftime("%H:%M:%S IST")

        is_open = (self.maintenance_start_hour <= hour < self.maintenance_end_hour)
        return is_open, hour, time_str

    def evaluate_temporal_policy(
        self,
        resource_id: str,
        role: str,
        simulated_hour: Optional[int] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Evaluate temporal gating policy for sensitive resources.
        
        Returns:
            (allowed: bool, reason: str, metadata: dict)
        """
        target = (resource_id or "").strip().lower()
        # Resources requiring temporal maintenance window gating
        temporally_gated_resources = {
            "cloud_infrastructure_keys",
            "production_cloud_infrastructure_keys",
            "aws_master_keys",
            "ssh_bastions",
        }

        is_gated_resource = any(gated in target for gated in temporally_gated_resources)
        is_open, cur_hour, time_str = self.is_in_maintenance_window(simulated_hour=simulated_hour)

        meta = {
            "policy": "temporal_gating",
            "resource": resource_id,
            "maintenance_window": f"{self.maintenance_start_hour:02d}:00–{self.maintenance_end_hour:02d}:00 IST",
            "current_time_ist": time_str,
            "current_hour_ist": cur_hour,
            "window_open": is_open,
        }

        if is_gated_resource and not is_open:
            return False, "temporal_window_closed", meta

        return True, "ok", meta

    # -------------------------------------------------------------------------
    # 2. DEPARTMENT & PROJECT TENANCY
    # -------------------------------------------------------------------------

    def detect_project_tag_from_query(self, query: str, resource_id: str = "") -> Optional[str]:
        """Infer target project tenancy tag from query text and resource identifiers."""
        combined = f"{query} {resource_id}".lower()

        # Explicit tag match
        for tag in KNOWN_PROJECT_TAGS:
            if tag in combined:
                return tag

        # Keyword matching
        for tag, info in KNOWN_PROJECT_TAGS.items():
            if any(re.search(rf"\b{re.escape(kw)}\b", combined) for kw in info["keywords"]):
                return tag

        return None

    def evaluate_tenancy_policy(
        self,
        user_assigned_projects: Iterable[str],
        user_role: str,
        target_project_tag: Optional[str],
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Evaluate horizontal project tenancy.
        
        Returns:
            (allowed: bool, reason: str, metadata: dict)
        """
        assigned = set(user_assigned_projects or ["*"])
        meta = {
            "policy": "project_tenancy",
            "user_assigned_projects": sorted(list(assigned)),
            "target_project_tag": target_project_tag,
        }

        # Global access roles or wildcard project assignment
        if "*" in assigned or (user_role or "").lower() in {"admin", "executive"}:
            return True, "ok", meta

        # If no specific project tag is targeted, tenancy check passes
        if not target_project_tag:
            return True, "ok", meta

        # Strict project tenancy check
        if target_project_tag not in assigned:
            return False, "tenancy_violation", meta

        return True, "ok", meta

    # -------------------------------------------------------------------------
    # 3. MASTER EVALUATION ENTRYPOINT
    # -------------------------------------------------------------------------

    def evaluate_access(
        self,
        username: str,
        role: str,
        resource_id: str,
        prompt: str = "",
        assigned_projects: Optional[Iterable[str]] = None,
        simulated_hour: Optional[int] = None,
        now_override: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Unified ABAC evaluation coordinating Velocity, Temporal Gating, and Project Tenancy.
        
        Returns:
            {
                "allowed": bool,
                "reason": "ok" | "temporal_window_closed" | "tenancy_violation" | "velocity_tripwire_triggered" | "quarantine_active",
                "message": str,
                "policy_evaluated": str,
                "telemetry": dict
            }
        """
        # 1. Behavioral Velocity Check
        vel_ok, vel_status, vel_meta = self.velocity_manager.record_access(
            username=username,
            role=role,
            domain=resource_id,
            now_override=now_override,
        )
        if not vel_ok:
            if vel_status == "quarantine_active":
                rem = vel_meta.get("remaining_quarantine_seconds", 60.0)
                msg = (
                    f"[SECURITY TRIPWIRE ACTIVE] User '{username}' is actively quarantined "
                    f"for anomalous horizontal data crawling. Lock expires in {rem}s."
                )
            else:
                msg = (
                    f"[SECURITY TRIPWIRE TRIGGERED] Anomalous horizontal data crawling detected: "
                    f"User '{username}' queried {vel_meta.get('distinct_domains_count')} distinct domains "
                    f"within {self.velocity_manager.window_seconds}s. Account placed in temporary quarantine lock."
                )
            return {
                "allowed": False,
                "reason": vel_status,
                "message": msg,
                "policy_evaluated": "velocity_tripwire",
                "telemetry": vel_meta,
            }

        # 2. Temporal Gating Check
        temp_ok, temp_reason, temp_meta = self.evaluate_temporal_policy(
            resource_id=resource_id,
            role=role,
            simulated_hour=simulated_hour,
        )
        if not temp_ok:
            time_str = temp_meta.get("current_time_ist", "")
            window_str = temp_meta.get("maintenance_window", "09:00–18:00 IST")
            msg = (
                f"Access Denied (ABAC Temporal Policy): Resource '{resource_id}' is strictly gated "
                f"outside authorized maintenance hours ({window_str}). Current time: {time_str}."
            )
            return {
                "allowed": False,
                "reason": temp_reason,
                "message": msg,
                "policy_evaluated": "temporal_gating",
                "telemetry": temp_meta,
            }

        # 3. Project Tenancy Check
        inferred_tag = self.detect_project_tag_from_query(prompt, resource_id=resource_id)
        projects = assigned_projects if assigned_projects is not None else ["*"]
        ten_ok, ten_reason, ten_meta = self.evaluate_tenancy_policy(
            user_assigned_projects=projects,
            user_role=role,
            target_project_tag=inferred_tag,
        )
        if not ten_ok:
            assigned_str = ", ".join(ten_meta.get("user_assigned_projects", []))
            msg = (
                f"Access Denied (ABAC Project Tenancy): User '{username}' is assigned to [{assigned_str}]. "
                f"Access to tenant domain '{inferred_tag}' is blocked to prevent horizontal insider data exfiltration."
            )
            return {
                "allowed": False,
                "reason": ten_reason,
                "message": msg,
                "policy_evaluated": "project_tenancy",
                "telemetry": ten_meta,
            }

        # All ABAC policies passed
        return {
            "allowed": True,
            "reason": "ok",
            "message": "ABAC authorization granted across Temporal, Tenancy, and Behavioral policies.",
            "policy_evaluated": "all_passed",
            "telemetry": {
                "velocity": vel_meta,
                "temporal": temp_meta,
                "tenancy": ten_meta,
            },
        }

