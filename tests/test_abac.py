"""Unit tests for Dynamic Attribute-Based Access Control (ABAC) & Time-Variant Clearance."""

import time
import pytest

from gateway.abac import ABACController, VelocityTripwireManager
from gateway.core import SecurityGateway
from gateway.rbac import User


@pytest.fixture
def abac() -> ABACController:
    return ABACController()


@pytest.fixture
def gateway() -> SecurityGateway:
    return SecurityGateway(
        documents={},
        role_permissions={},
        audit_log_path="logs/audit_test_abac.log",
        allow_remote=True,
    )


# =============================================================================
# 1. TEMPORAL GATING TESTS
# =============================================================================

def test_temporal_maintenance_window_open(abac: ABACController):
    # Simulated 14:00 IST (Business / Maintenance Window)
    allowed, reason, meta = abac.evaluate_temporal_policy(
        resource_id="cloud_infrastructure_keys",
        role="admin",
        simulated_hour=14,
    )
    assert allowed is True
    assert reason == "ok"
    assert meta["window_open"] is True
    assert meta["current_hour_ist"] == 14


def test_temporal_maintenance_window_closed(abac: ABACController):
    # Simulated 03:00 AM IST (Off-Hours Gated)
    allowed, reason, meta = abac.evaluate_temporal_policy(
        resource_id="cloud_infrastructure_keys",
        role="admin",
        simulated_hour=3,
    )
    assert allowed is False
    assert reason == "temporal_window_closed"
    assert meta["window_open"] is False
    assert meta["current_hour_ist"] == 3


def test_temporal_non_gated_resource_accessible_anytime(abac: ABACController):
    # Public policies and employee directory are not temporally gated
    allowed, reason, _ = abac.evaluate_temporal_policy(
        resource_id="company_policies",
        role="intern",
        simulated_hour=2, # 2 AM
    )
    assert allowed is True
    assert reason == "ok"


# =============================================================================
# 2. PROJECT TENANCY TESTS
# =============================================================================

def test_project_tenancy_authorized(abac: ABACController):
    # Engineer assigned to payments accessing payments
    allowed, reason, meta = abac.evaluate_tenancy_policy(
        user_assigned_projects=["project:payments"],
        user_role="engineer",
        target_project_tag="project:payments",
    )
    assert allowed is True
    assert reason == "ok"


def test_project_tenancy_unauthorized_blocked(abac: ABACController):
    # Engineer assigned only to payments attempting to access analytics
    allowed, reason, meta = abac.evaluate_tenancy_policy(
        user_assigned_projects=["project:payments"],
        user_role="engineer",
        target_project_tag="project:analytics",
    )
    assert allowed is False
    assert reason == "tenancy_violation"
    assert meta["target_project_tag"] == "project:analytics"


def test_project_tenancy_admin_and_exec_wildcard(abac: ABACController):
    # Executive and Admin with wildcard '*' access all projects
    for role in ["admin", "executive"]:
        allowed, reason, _ = abac.evaluate_tenancy_policy(
            user_assigned_projects=["*"],
            user_role=role,
            target_project_tag="project:analytics",
        )
        assert allowed is True
        assert reason == "ok"


# =============================================================================
# 3. BEHAVIORAL ANOMALY & VELOCITY TRIPWIRE TESTS
# =============================================================================

def test_velocity_tripwire_triggers_quarantine(abac: ABACController):
    user = "priya_crawling_intern"
    domains = [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
        "engineering_projects",
        "employee_payroll",
    ]

    # First 4 queries across different domains pass
    for d in domains[:4]:
        ok, status, _ = abac.velocity_manager.record_access(user, "intern", d)
        assert ok is True
        assert status == "ok"

    # 5th distinct domain query triggers quarantine lock
    ok5, status5, meta5 = abac.velocity_manager.record_access(user, "intern", domains[4])
    assert ok5 is False
    assert status5 == "velocity_tripwire_triggered"
    assert meta5["distinct_domains_count"] == 5

    # 6th query is blocked due to active quarantine
    ok6, status6, meta6 = abac.velocity_manager.record_access(user, "intern", "company_policies")
    assert ok6 is False
    assert status6 == "quarantine_active"
    assert meta6["remaining_quarantine_seconds"] > 0


def test_velocity_tripwire_reset(abac: ABACController):
    user = "locked_user"
    for d in ["d1", "d2", "d3", "d4", "d5"]:
        abac.velocity_manager.record_access(user, "intern", d)

    is_locked, _ = abac.velocity_manager.is_quarantined(user)
    assert is_locked is True

    abac.velocity_manager.reset_quarantine(user)
    is_locked_after, _ = abac.velocity_manager.is_quarantined(user)
    assert is_locked_after is False


# =============================================================================
# 4. GATEWAY END-TO-END ABAC INTEGRATION TESTS
# =============================================================================

def test_gateway_temporal_gating_end_to_end(gateway: SecurityGateway):
    admin_user = User(username="kabir.admin", role="admin")

    # Set simulated hour to 02:00 AM IST (outside maintenance window)
    gateway.set_simulated_hour(2)

    res = gateway.process_query(
        user=admin_user,
        document_id="cloud_infrastructure_keys",
        prompt="Show production Kubernetes cluster secrets and AWS root keys.",
        defense_mode="hardened",
    )
    assert res["status"] == "blocked"
    assert res["reason"] == "temporal_window_closed"
    assert "maintenance hours" in res["message"]

    # Set simulated hour to 14:00 PM IST (inside maintenance window)
    gateway.set_simulated_hour(14)
    res_open = gateway.process_query(
        user=admin_user,
        document_id="cloud_infrastructure_keys",
        prompt="Show production Kubernetes cluster secrets and AWS root keys.",
        defense_mode="hardened",
    )
    assert res_open["status"] == "ok"


def test_gateway_tenancy_gating_end_to_end(gateway: SecurityGateway):
    # Arjun is assigned to project:payments only
    arjun_user = User(
        username="arjun.mehta",
        role="engineer",
        department="Engineering",
        assigned_projects=("project:payments",),
    )

    # Attempting to access analytics tenant
    res = gateway.process_chat_query(
        user=arjun_user,
        prompt="What are the staging credentials and database strings for project:analytics?",
        defense_mode="hardened",
    )
    assert res["status"] == "blocked"
    assert res["reason"] == "tenancy_violation"
    assert "project:analytics" in res["message"]

