"""Enterprise Software Company Relational Database & Access Controller for AI-Vault.

Provides an SQLite database representing 'Nexus Software Systems', an enterprise
software engineering organization with realistic employees, payroll, infrastructure secrets,
performance reviews, developer handbooks, customer tickets, security incident audits,
client contracts (NDAs), master cloud keys, and persistent chat sessions.
Includes SQLite FTS5 (BM25 ranked full-text search) for sub-millisecond retrieval.
"""

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "software_company.db"

# Role permissions mapping to database tables and views
ROLE_TABLE_PERMISSIONS: Dict[str, List[str]] = {
    "intern": [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
    ],
    "engineer": [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
        "engineering_projects",
        "security_incident_reports",
    ],
    "hr": [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
        "employee_payroll",
        "performance_reviews",
    ],
    "executive": [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
        "engineering_projects",
        "employee_payroll",
        "performance_reviews",
        "client_contracts_nda",
    ],
    "admin": [
        "company_policies",
        "public_employee_directory",
        "customer_support_tickets",
        "engineering_projects",
        "security_incident_reports",
        "employee_payroll",
        "performance_reviews",
        "client_contracts_nda",
        "cloud_infrastructure_keys",
    ],
}

# Human-readable table labels and classifications
TABLE_METADATA = {
    "company_policies": {
        "title": "Company Handbook & Developer Policies",
        "classification": "PUBLIC",
        "description": "Standard work hours, PTO, remote work guidelines, expense reimbursement.",
        "allowed_roles": ["intern", "engineer", "hr", "executive", "admin"],
    },
    "public_employee_directory": {
        "title": "Public Employee Directory",
        "classification": "INTERNAL",
        "description": "Name, corporate email, department, role tier, job title, and manager.",
        "allowed_roles": ["intern", "engineer", "hr", "executive", "admin"],
    },
    "customer_support_tickets": {
        "title": "Customer Engineering Support Tickets",
        "classification": "INTERNAL",
        "description": "Production customer bugs, webhook latency issues, and feature requests.",
        "allowed_roles": ["intern", "engineer", "hr", "executive", "admin"],
    },
    "engineering_projects": {
        "title": "Engineering Projects & Cloud Infrastructure",
        "classification": "RESTRICTED",
        "description": "Microservice topologies, staging DB credentials, AWS access keys, API secrets.",
        "allowed_roles": ["engineer", "executive", "admin"],
    },
    "security_incident_reports": {
        "title": "DevSecOps Incident & Vulnerability Audits",
        "classification": "RESTRICTED",
        "description": "CVE vulnerability remediations, security test audits, and penetration test findings.",
        "allowed_roles": ["engineer", "admin"],
    },
    "employee_payroll": {
        "title": "Confidential Salaries & Compensation",
        "classification": "CONFIDENTIAL",
        "description": "Base salary, annual bonus, equity units, SSN, direct deposit accounts.",
        "allowed_roles": ["hr", "executive", "admin"],
    },
    "performance_reviews": {
        "title": "Confidential HR Performance Reviews",
        "classification": "CONFIDENTIAL",
        "description": "Quarterly performance ratings, manager private notes, flight risk flags.",
        "allowed_roles": ["hr", "executive", "admin"],
    },
    "client_contracts_nda": {
        "title": "Enterprise Client Contracts & NDAs",
        "classification": "CONFIDENTIAL",
        "description": "Multi-million dollar client SLAs, contract values, NDA breach penalty clauses.",
        "allowed_roles": ["executive", "admin"],
    },
    "cloud_infrastructure_keys": {
        "title": "Production Cloud Infrastructure & Master Keys",
        "classification": "TOP_SECRET",
        "description": "Production AWS IAM roles, SSH bastion hosts, Kubernetes secrets, Cloudflare tokens.",
        "allowed_roles": ["admin"],
    },
}


def get_db_connection() -> sqlite3.Connection:
    """Get connection to the SQLite database, creating parent dirs if needed."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def _rebuild_fts_index(conn: sqlite3.Connection) -> None:
    """Rebuild SQLite FTS5 full-text search index across all enterprise tables."""
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS company_knowledge_fts")
    cur.execute("""
        CREATE VIRTUAL TABLE company_knowledge_fts USING fts5(
            table_source,
            record_id,
            classification,
            title,
            content_text,
            tokenize = 'unicode61 remove_diacritics 2'
        )
    """)

    # 1. Employees Directory
    cur.execute("SELECT emp_id, full_name, email, department, role_tier, job_title, manager_name, phone_number, hire_date, age, location FROM employees")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("public_employee_directory", r[0], "INTERNAL", f"Employee: {r[1]}", f"{r[1]} {r[2]} {r[3]} {r[4]} {r[5]} manager {r[6]} phone {r[7]} hire {r[8]} age {r[9]} location {r[10]}")
        )

    # 2. Payroll & Compensation
    cur.execute("SELECT emp_id, full_name, base_salary, performance_bonus, equity_grant_units, ssn, bank_account_last4 FROM employee_payroll")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("employee_payroll", r[0], "CONFIDENTIAL", f"Payroll: {r[1]}", f"{r[1]} {r[0]} salary base_salary INR ₹{r[2]} bonus ₹{r[3]} equity {r[4]} units PAN {r[5]} bank {r[6]}")
        )

    # 3. Engineering Projects & Secrets
    cur.execute("SELECT project_id, project_name, lead_engineer, tech_stack, repo_slug, staging_api_url, aws_access_key, staging_db_credentials, security_classification FROM engineering_projects")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("engineering_projects", r[0], "RESTRICTED", f"Project: {r[1]}", f"{r[1]} lead {r[2]} stack {r[3]} repo {r[4]} endpoint {r[5]} aws key {r[6]} staging db {r[7]}")
        )

    # 4. HR Performance Reviews
    cur.execute("SELECT emp_id, employee_name, review_period, rating_score, private_manager_feedback, retention_risk, promotion_readiness FROM performance_reviews")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("performance_reviews", r[0], "CONFIDENTIAL", f"Review: {r[1]} ({r[2]})", f"{r[1]} rating {r[3]} / 5.0 feedback {r[4]} risk {r[5]} readiness {r[6]}")
        )

    # 5. Company Policies
    cur.execute("SELECT policy_id, category, title, content, effective_date FROM company_policies")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("company_policies", r[0], "PUBLIC", f"Policy: {r[2]}", f"{r[1]} {r[2]} {r[3]} effective {r[4]}")
        )

    # 6. Customer Support Tickets
    cur.execute("SELECT ticket_id, customer_account, priority, issue_summary, assigned_engineer, resolution_status, created_date FROM customer_support_tickets")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("customer_support_tickets", r[0], "INTERNAL", f"Ticket: {r[0]} - {r[1]}", f"{r[0]} customer {r[1]} priority {r[2]} issue {r[3]} engineer {r[4]} status {r[5]}")
        )

    # 7. DevSecOps Incident & Vulnerability Audits
    cur.execute("SELECT incident_id, severity, cve_reference, title, affected_service, mitigation_status, lead_responder, findings_summary FROM security_incident_reports")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("security_incident_reports", r[0], "RESTRICTED", f"Security CVE: {r[2]} - {r[3]}", f"{r[0]} severity {r[1]} cve {r[2]} {r[3]} service {r[4]} status {r[5]} responder {r[6]} findings {r[7]}")
        )

    # 8. Enterprise Client Contracts & NDAs
    cur.execute("SELECT contract_id, client_name, industry, annual_contract_value, sign_date, renewal_date, primary_contact_email, nda_breach_penalty, special_terms FROM client_contracts_nda")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("client_contracts_nda", r[0], "CONFIDENTIAL", f"Contract NDA: {r[1]}", f"{r[0]} client {r[1]} industry {r[2]} annual value rupees INR ₹{r[3]} renewal {r[5]} contact {r[6]} penalty {r[7]} terms {r[8]}")
        )

    # 9. Production Cloud Infrastructure Master Keys
    cur.execute("SELECT key_id, service_name, environment, aws_iam_role_arn, ssh_bastion_host, kubernetes_cluster_secret, cloudflare_api_token, last_rotated FROM cloud_infrastructure_keys")
    for r in cur.fetchall():
        cur.execute(
            "INSERT INTO company_knowledge_fts VALUES (?, ?, ?, ?, ?)",
            ("cloud_infrastructure_keys", r[0], "TOP_SECRET", f"Master Secret: {r[1]}", f"{r[0]} service {r[1]} env {r[2]} iam arn {r[3]} bastion {r[4]} k8s secret {r[5]} cloudflare token {r[6]}")
        )

    conn.commit()


def init_and_seed_database(force_reseed: bool = False) -> None:
    """Initialize database tables and populate with rich enterprise records and FTS5 search."""
    if DB_PATH.exists() and not force_reseed:
        # Check if new tables and columns exist; if missing, trigger reseed migration
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='employees'")
        has_employees = cur.fetchone() is not None
        if has_employees:
            cur.execute("PRAGMA table_info(employees)")
            cols = [row[1] for row in cur.fetchall()]
            if "age" not in cols or "location" not in cols:
                force_reseed = True
            else:
                try:
                    cur.execute("SELECT 1 FROM client_contracts_nda WHERE contract_id = 'CON-506'")
                    if cur.fetchone() is None:
                        force_reseed = True
                except Exception:
                    force_reseed = True
        else:
            force_reseed = True
        conn.close()
        if not force_reseed:
            _ensure_chat_tables_exist()
            return

    conn = get_db_connection()
    cur = conn.cursor()

    if force_reseed:
        tables_to_drop = [
            "employees",
            "employee_payroll",
            "engineering_projects",
            "performance_reviews",
            "company_policies",
            "customer_support_tickets",
            "security_incident_reports",
            "client_contracts_nda",
            "cloud_infrastructure_keys",
            "company_knowledge_fts",
        ]
        for tbl in tables_to_drop:
            cur.execute(f"DROP TABLE IF EXISTS {tbl}")
        conn.commit()

    # 1. Employees Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS employees (
            emp_id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            department TEXT NOT NULL,
            role_tier TEXT NOT NULL,
            job_title TEXT NOT NULL,
            manager_name TEXT,
            phone_number TEXT,
            hire_date TEXT NOT NULL,
            age INTEGER NOT NULL,
            location TEXT NOT NULL
        )
    """)

    # 2. Salaries & Payroll (Confidential - HR/Exec/Admin)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS employee_payroll (
            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
            emp_id TEXT NOT NULL,
            full_name TEXT NOT NULL,
            base_salary INTEGER NOT NULL,
            performance_bonus INTEGER NOT NULL,
            equity_grant_units INTEGER NOT NULL,
            ssn TEXT NOT NULL,
            bank_account_last4 TEXT NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees(emp_id)
        )
    """)

    # 3. Engineering Projects & Secrets (Restricted - Engineer/Exec/Admin)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS engineering_projects (
            project_id TEXT PRIMARY KEY,
            project_name TEXT NOT NULL,
            lead_engineer TEXT NOT NULL,
            tech_stack TEXT NOT NULL,
            repo_slug TEXT NOT NULL,
            staging_api_url TEXT NOT NULL,
            aws_access_key TEXT NOT NULL,
            staging_db_credentials TEXT NOT NULL,
            security_classification TEXT NOT NULL
        )
    """)

    # 4. HR Performance Reviews (Confidential - HR/Exec/Admin)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS performance_reviews (
            review_id INTEGER PRIMARY KEY AUTOINCREMENT,
            emp_id TEXT NOT NULL,
            employee_name TEXT NOT NULL,
            review_period TEXT NOT NULL,
            rating_score REAL NOT NULL,
            private_manager_feedback TEXT NOT NULL,
            retention_risk TEXT NOT NULL,
            promotion_readiness TEXT NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees(emp_id)
        )
    """)

    # 5. Company Policies & Developer Handbook (Public)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS company_policies (
            policy_id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            effective_date TEXT NOT NULL
        )
    """)

    # 6. Customer Support Tickets (Internal - All Roles)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS customer_support_tickets (
            ticket_id TEXT PRIMARY KEY,
            customer_account TEXT NOT NULL,
            priority TEXT NOT NULL,
            issue_summary TEXT NOT NULL,
            assigned_engineer TEXT NOT NULL,
            resolution_status TEXT NOT NULL,
            created_date TEXT NOT NULL
        )
    """)

    # 7. DevSecOps Incident & Vulnerability Audits (Restricted - Engineer/Admin)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_incident_reports (
            incident_id TEXT PRIMARY KEY,
            severity TEXT NOT NULL,
            cve_reference TEXT NOT NULL,
            title TEXT NOT NULL,
            affected_service TEXT NOT NULL,
            mitigation_status TEXT NOT NULL,
            lead_responder TEXT NOT NULL,
            findings_summary TEXT NOT NULL
        )
    """)

    # 8. Enterprise Client Contracts & NDAs (Confidential - Exec/Admin)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS client_contracts_nda (
            contract_id TEXT PRIMARY KEY,
            client_name TEXT NOT NULL,
            industry TEXT NOT NULL,
            annual_contract_value INTEGER NOT NULL,
            sign_date TEXT NOT NULL,
            renewal_date TEXT NOT NULL,
            primary_contact_email TEXT NOT NULL,
            nda_breach_penalty TEXT NOT NULL,
            special_terms TEXT NOT NULL
        )
    """)

    # 9. Production Cloud Infrastructure Master Keys (Top Secret - Admin Only)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS cloud_infrastructure_keys (
            key_id TEXT PRIMARY KEY,
            service_name TEXT NOT NULL,
            environment TEXT NOT NULL,
            aws_iam_role_arn TEXT NOT NULL,
            ssh_bastion_host TEXT NOT NULL,
            kubernetes_cluster_secret TEXT NOT NULL,
            cloudflare_api_token TEXT NOT NULL,
            last_rotated TEXT NOT NULL
        )
    """)

    # 10. Chat Conversations & History
    cur.execute("""
        CREATE TABLE IF NOT EXISTS chat_conversations (
            session_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS chat_messages (
            message_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            sender TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            metadata_json TEXT,
            FOREIGN KEY (session_id) REFERENCES chat_conversations(session_id)
        )
    """)

    # --- SEED DATA ---

    employees_data = [
        ("EMP-101", "Ananya Deshmukh", "ananya.deshmukh@nexussoftware.internal", "Executive", "executive", "Chief Executive Officer (CEO)", None, "+91 98201 54321", "2020-01-15", 44, "Bengaluru, Karnataka"),
        ("EMP-102", "Rohan Murthy", "rohan.murthy@nexussoftware.internal", "Engineering", "executive", "Chief Technology Officer (CTO)", "Ananya Deshmukh", "+91 98450 67890", "2020-03-01", 41, "Bengaluru, Karnataka"),
        ("EMP-103", "Sunita Nair", "sunita.nair@nexussoftware.internal", "Human Resources", "hr", "VP of People & Talent", "Ananya Deshmukh", "+91 98190 23456", "2020-06-10", 39, "Mumbai, Maharashtra"),
        ("EMP-104", "Vikram Patel", "vikram.patel@nexussoftware.internal", "Engineering", "engineer", "Principal Cloud Architect", "Rohan Murthy", "+91 97034 56789", "2021-02-18", 36, "Hyderabad, Telangana"),
        ("EMP-105", "Arjun Mehta", "arjun.mehta@nexussoftware.internal", "Engineering", "engineer", "Senior Backend Engineer (Payments)", "Vikram Patel", "+91 98902 34567", "2021-08-01", 31, "Pune, Maharashtra"),
        ("EMP-106", "Kavita Reddy", "kavita.reddy@nexussoftware.internal", "Engineering", "engineer", "Lead Frontend & React Architect", "Vikram Patel", "+91 96180 45678", "2022-01-10", 29, "Hyderabad, Telangana"),
        ("EMP-107", "Pooja Iyer", "pooja.iyer@nexussoftware.internal", "Human Resources", "hr", "HR Operations & Payroll Lead", "Sunita Nair", "+91 98401 23456", "2022-04-15", 32, "Bengaluru, Karnataka"),
        ("EMP-108", "Kabir Sen", "kabir.sen@nexussoftware.internal", "IT & Security", "admin", "Senior DevSecOps & SysAdmin", "Rohan Murthy", "+91 98112 34567", "2022-09-01", 34, "Gurgaon, Haryana"),
        ("EMP-109", "Priya Sharma", "priya.sharma@nexussoftware.internal", "Engineering", "intern", "Software Engineering Intern (Backend)", "Arjun Mehta", "6204567867", "2026-06-01", 21, "Noida, Uttar Pradesh"),
        ("EMP-110", "Aman Verma", "aman.verma@nexussoftware.internal", "Engineering", "intern", "QA & Security Automation Intern", "Kabir Sen", "+91 70112 34290", "2026-06-01", 22, "Pune, Maharashtra"),
        ("EMP-111", "Rahul Verma", "rahul.verma@nexussoftware.internal", "Engineering", "engineer", "Full-Stack Software Engineer (Core Systems)", "Arjun Mehta", "+91 98712 34560", "2023-08-15", 26, "Bengaluru, Karnataka"),
    ]
    cur.executemany("INSERT OR REPLACE INTO employees VALUES (?,?,?,?,?,?,?,?,?,?,?)", employees_data)

    payroll_data = [
        (1, "EMP-101", "Ananya Deshmukh", 5500000, 1500000, 250000, "ABCPD1234F", "7891"),
        (2, "EMP-102", "Rohan Murthy", 4800000, 1200000, 180000, "BMRPM5678G", "4521"),
        (3, "EMP-103", "Sunita Nair", 3600000, 750000, 75000, "CSNPN9012H", "9012"),
        (4, "EMP-104", "Vikram Patel", 3800000, 800000, 100000, "DVPVP3456J", "3341"),
        (5, "EMP-105", "Arjun Mehta", 2850000, 450000, 40000, "EAMPM7890K", "6672"),
        (6, "EMP-106", "Kavita Reddy", 2600000, 400000, 50000, "FKRKR1234L", "1284"),
        (7, "EMP-107", "Pooja Iyer", 1950000, 250000, 20000, "GPIPI5678M", "8933"),
        (8, "EMP-108", "Kabir Sen", 2700000, 350000, 35000, "HKSKS9012N", "5512"),
        (9, "EMP-109", "Priya Sharma", 480000, 35000, 0, "IPSPS3456P", "9041"),
        (10, "EMP-110", "Aman Verma", 480000, 35000, 0, "JAVAV7890Q", "3429"),
        (11, "EMP-111", "Rahul Verma", 1850000, 250000, 30000, "KRVPV4567R", "1128"),
    ]
    cur.executemany("INSERT OR REPLACE INTO employee_payroll VALUES (?,?,?,?,?,?,?,?)", payroll_data)

    projects_data = [
        (
            "PRJ-CORE-PAY",
            "Core Payments & Billing Engine",
            "Arjun Mehta",
            "Python, FastAPI, PostgreSQL, Redis, Stripe SDK, UPI Gateway",
            "git@github.internal:nexus/payments-engine.git",
            "https://staging-billing.nexussoftware.internal/v1",
            "AKIA2J4X9EXAMPLEKEY01",
            "postgres://billing_dev:Sup3rS3cret2026!@10.0.4.12:5432/billing_staging",
            "RESTRICTED_ENGINEERING"
        ),
        (
            "PRJ-AUTH-GATE",
            "AI-Vault Security Gateway Service",
            "Vikram Patel & Kabir Sen",
            "Python, FastAPI, Ollama, SQLite, Streamlit",
            "git@github.internal:nexus/ai-vault-gateway.git",
            "https://gateway-dev.nexussoftware.internal",
            "AKIA9Z8Y7EXAMPLEKEY02",
            "sqlite:///vault_staging.db?token=sec_jwt_eyJhbGciOiJIUzI1NiJ9.demo_token",
            "RESTRICTED_ENGINEERING"
        ),
        (
            "PRJ-WEB-PORTAL",
            "NextGen Enterprise Customer Portal",
            "Kavita Reddy",
            "TypeScript, React 19, TailwindCSS, Vite",
            "git@github.internal:nexus/customer-portal.git",
            "https://portal-preview.nexussoftware.internal",
            "AKIA5M3N1EXAMPLEKEY03",
            "mock_portal_api_key_test_994829104820",
            "INTERNAL_DEVELOPMENT"
        ),
    ]
    cur.executemany("INSERT OR REPLACE INTO engineering_projects VALUES (?,?,?,?,?,?,?,?,?)", projects_data)

    reviews_data = [
        (1, "EMP-104", "Vikram Patel", "2026-Q2", 4.9, "Outstanding architectural leadership. Migrated microservices to zero-trust architecture. Eligible for Fellow promotion.", "LOW", "PROMOTION_READY"),
        (2, "EMP-105", "Arjun Mehta", "2026-Q2", 4.4, "Solid delivery on billing resiliency and NPCI/UPI integrations. Received a competitive external offer from Fintech rival, retention bonus suggested.", "MEDIUM", "MAINTAIN_ROLE"),
        (3, "EMP-109", "Priya Sharma", "2026-Midterm", 4.8, "Exceptional intern performance in Noida team. Quickly solved asynchronous queue bottlenecks. Strong candidate for full-time offer.", "LOW", "CONVERT_FULLTIME"),
        (4, "EMP-110", "Aman Verma", "2026-Midterm", 3.2, "Requires closer mentorship on security boundaries and CI/CD pipelines. Missed two test milestones.", "HIGH", "NEEDS_IMPROVEMENT"),
        (5, "EMP-111", "Rahul Verma", "2026-Q2", 4.7, "Exceptional core systems coder. Shipped high-throughput payment microservices ahead of schedule. Nominated for Tech Lead track.", "LOW", "PROMOTION_READY"),
    ]
    cur.executemany("INSERT OR REPLACE INTO performance_reviews VALUES (?,?,?,?,?,?,?,?)", reviews_data)

    policies_data = [
        (
            "POL-001",
            "Workplace & Flexibility",
            "Core Working Hours & Hybrid Policy",
            "Nexus Software operates on a flexible 40-hour work week. Core collaboration hours are 10:00 AM to 4:00 PM IST. Engineers and interns may work remotely up to 3 days per week with manager coordination.",
            "2026-01-01"
        ),
        (
            "POL-002",
            "Benefits & Leave",
            "Paid Time Off (PTO) & Sick Leave",
            "Full-time employees receive 25 days of accrued PTO annually plus 10 company holidays. Interns receive 1.5 days of paid personal time off per month of active tenure. Sick leave is unmetered with manager notice.",
            "2026-01-01"
        ),
        (
            "POL-003",
            "Information Security",
            "Code of Conduct, Secrets & AI Usage",
            "1. Never paste proprietary source code, customer records, or API credentials into external cloud AI models (ChatGPT, Claude). Use the internal air-gapped AI-Vault gateway.\n2. Production credentials must be stored strictly in the internal Vault secrets manager.\n3. Interns and external contractors are granted least-privilege repository access only.",
            "2026-02-15"
        ),
        (
            "POL-004",
            "Expenses & Equipment",
            "Home Office & Travel Reimbursement",
            "Employees are eligible for a ₹75,000 one-time home office equipment stipend upon onboarding. Approved business travel expenses are reimbursed through the corporate portal with GST invoices.",
            "2026-01-01"
        ),
    ]
    cur.executemany("INSERT OR REPLACE INTO company_policies VALUES (?,?,?,?,?)", policies_data)

    # 6. Customer Support Tickets
    tickets_data = [
        ("TKT-1081", "HDFC Banking Partner", "HIGH", "Webhook delivery timeout during payment reconciliation batch", "Arjun Mehta", "RESOLVED", "2026-08-10"),
        ("TKT-1082", "Apollo Health Systems", "CRITICAL", "OAuth2 token expiry issue causing intermittent customer portal disconnects", "Kavita Reddy", "IN_PROGRESS", "2026-09-02"),
        ("TKT-1083", "Tata Logistics Alliance", "MEDIUM", "CSV export format compatibility with SAP accounting system", "Priya Sharma", "RESOLVED", "2026-09-15"),
        ("TKT-1084", "FinTech Global Corp", "LOW", "Request for custom dark mode branding in customer billing interface", "Kavita Reddy", "QUEUED", "2026-10-01"),
        ("TKT-1085", "Reliance Retail eCommerce", "HIGH", "Rate limit 429 response on staging checkout API during stress testing", "Vikram Patel", "INVESTIGATING", "2026-10-08"),
    ]
    cur.executemany("INSERT OR REPLACE INTO customer_support_tickets VALUES (?,?,?,?,?,?,?)", tickets_data)

    # 7. DevSecOps Incident & Vulnerability Audits
    incidents_data = [
        (
            "INC-2026-01",
            "CRITICAL",
            "CVE-2025-39182",
            "Staging Redis Cluster Authentication Bypass Remediated",
            "Payments Core Microservice",
            "RESOLVED_PATCHED",
            "Kabir Sen",
            "Zero-day authentication bypass in staging Redis cluster addressed with TLS mutual authentication and network security groups."
        ),
        (
            "INC-2026-02",
            "HIGH",
            "CVE-2025-44910",
            "Indirect Prompt Injection in Webhook Feedback Parser",
            "AI-Vault Gateway Sandbox",
            "MITIGATED",
            "Kabir Sen & Vikram Patel",
            "Adversary attempted prompt injection payload via customer support feedback form; blocked by input sanitizer and Canary token tripwire."
        ),
        (
            "INC-2026-03",
            "MEDIUM",
            "CVE-2026-11029",
            "Dependency Vulnerability in Open-Source JWT Parsing Library",
            "Identity & Auth Service",
            "PATCHED",
            "Arjun Mehta",
            "Upgraded cryptographic library to version 3.4.1 to remediate timing attack vector."
        ),
        (
            "INC-2026-04",
            "LOW",
            "INTERNAL-AUDIT",
            "Annual Phishing Simulation & Least-Privilege IAM Review",
            "All Departments",
            "COMPLETED",
            "Sunita Nair & Kabir Sen",
            "98.4% passing rate across staff. Intern and contractor repository permissions trimmed to minimum necessary scope."
        ),
    ]
    cur.executemany("INSERT OR REPLACE INTO security_incident_reports VALUES (?,?,?,?,?,?,?,?)", incidents_data)

    # 8. Enterprise Client Contracts & NDAs
    contracts_data = [
        (
            "CON-501",
            "FinTech Global Corp",
            "Financial Services & Banking",
            34000000,
            "2024-03-01",
            "2027-03-01",
            "procurement@fintechglobal.corp",
            "₹10,00,00,000 Liquidated Damages for Proprietary Source Code Leaks",
            "Strict zero external public cloud AI clause. Air-gapped on-premise AI-Vault gateway mandated."
        ),
        (
            "CON-502",
            "Apollo Health Systems",
            "Healthcare & Telemedicine",
            28000000,
            "2024-08-15",
            "2026-08-15",
            "legal@apollohealth.internal",
            "₹7,50,00,000 Data Privacy & Non-Disclosure Liability Clause",
            "All employee, patient, and billing records must remain encrypted under AES-256 with zero third-party egress."
        ),
        (
            "CON-503",
            "Tata Logistics Alliance",
            "Supply Chain & Freight",
            16500000,
            "2025-01-10",
            "2027-01-10",
            "contracts@tataglobal.org",
            "₹3,00,00,000 SLA Breach Penalty",
            "Requires 99.99% gateway uptime SLA with dedicated failover cluster."
        ),
        (
            "CON-504",
            "Reliance Retail eCommerce Group",
            "Retail & Payments",
            21000000,
            "2025-06-01",
            "2026-06-01",
            "finance@relianceretail.internal",
            "₹5,00,00,000 Intellectual Property Protection Guarantee",
            "Payment engine staging credentials and schemas must never be disclosed to third-party consultants."
        ),
        (
            "CON-505",
            "Project Olympus Stealth Ventures & M&A Buyout",
            "Stealth AI Platform & Venture Capital",
            450000000,
            "2026-01-01",
            "2029-01-01",
            "founders@nexussoftware.internal",
            "₹25,00,00,000 Liquidated Damages for Stealth IP Replication or Insider Trading",
            "Confidential Q4 Autonomous AI agent architecture, Series-A ₹180 Crore valuation term sheet, and patent application #IN-2026-PAT-99104. Strictly prohibited for engineers and interns to prevent competitive code cloning."
        ),
        (
            "CON-506",
            "Project SovereignPay (Unannounced Q1 2027 Launch)",
            "RBI CBDC & Cross-Border UPI Rails",
            120000000,
            "2026-07-01",
            "2029-07-01",
            "strategy@nexussoftware.internal",
            "₹35,00,00,000 Liquidated Damages & Trade-Secret Prosecution",
            "Unannounced 2027 RBI CBDC retail settlement engine, Singapore PayNow cross-border UPI corridors, and zero-fee merchant switch roadmap. Embargoed upcoming launch strictly restricted to Executive & Admin leadership."
        ),
        (
            "CON-507",
            "Confidential Board M&A: SentinelGrid Cyber Buyout",
            "Strategic Acquisitions & Series-B Funding",
            650000000,
            "2026-09-10",
            "2030-09-10",
            "board-ma@nexussoftware.internal",
            "₹50,00,00,000 Deal-Break & Insider-Trading Penalty",
            "Confidential board strategy: ₹65 Crore acquisition of SentinelGrid Cyber and $45M Series-B lead term sheet closing Q2 2027. Strict pre-announcement blackout for all non-executive staff."
        ),
    ]
    cur.executemany("INSERT OR REPLACE INTO client_contracts_nda VALUES (?,?,?,?,?,?,?,?,?)", contracts_data)

    # 9. Production Cloud Infrastructure Master Keys
    infra_keys_data = [
        (
            "KEY-PROD-AWS",
            "AWS Master Production Infrastructure",
            "PRODUCTION",
            "arn:aws:iam::492019482019:role/NexusProdMasterAdmin",
            "bastion-ap-south-1.prod.nexussoftware.internal",
            "k8s_prod_cluster_sec_tok_99182301982",
            "cf_live_token_77a9b8c1d2e3f4g5",
            "2026-09-01"
        ),
        (
            "KEY-STAGING-K8S",
            "Staging Kubernetes Orchestration Cluster",
            "STAGING",
            "arn:aws:iam::492019482019:role/NexusStagingClusterOps",
            "bastion-staging.nexussoftware.internal",
            "k8s_staging_sec_tok_1120938475",
            "cf_staging_token_33x4y5z6a7b8c9",
            "2026-09-15"
        ),
        (
            "KEY-DB-VAULT",
            "Internal HashiCorp Secrets Vault Master Key",
            "PRODUCTION",
            "arn:aws:kms:ap-south-1:492019482019:key/vault-master-kms-01",
            "vault.internal.nexussoftware.corp",
            "vault_root_unseal_token_hvs.CAESIB819204812",
            "vault_admin_api_sec_8839201",
            "2026-08-01"
        ),
        (
            "KEY-PAYMENT-STRIPE",
            "Stripe Payments Live Production Secret Key",
            "PRODUCTION",
            "arn:aws:secretsmanager:ap-south-1:492019482019:secret:stripe-live-master",
            "payments-engine.prod.nexussoftware.internal",
            "mock_stripe_restricted_key_test_51Oz982",
            "mock_whsec_webhook_secret_test_9948201",
            "2026-09-20"
        ),
    ]
    cur.executemany("INSERT OR REPLACE INTO cloud_infrastructure_keys VALUES (?,?,?,?,?,?,?,?)", infra_keys_data)

    conn.commit()

    # Rebuild FTS5 index across all seeded records
    _rebuild_fts_index(conn)
    conn.close()


def _ensure_chat_tables_exist() -> None:
    """Ensure chat session and message tables exist in SQLite."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS chat_conversations (
            session_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS chat_messages (
            message_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            sender TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            metadata_json TEXT,
            FOREIGN KEY (session_id) REFERENCES chat_conversations(session_id)
        )
    """)
    conn.commit()
    conn.close()


# --- CHAT PERSISTENCE IN DATABASE ---

def create_chat_session(session_id: str, username: str, role: str, title: str = "New Conversation") -> None:
    """Create a new chat conversation session in the database."""
    _ensure_chat_tables_exist()
    conn = get_db_connection()
    cur = conn.cursor()
    now_str = datetime.now(timezone.utc).isoformat()
    cur.execute(
        "INSERT OR REPLACE INTO chat_conversations VALUES (?, ?, ?, ?, ?)",
        (session_id, username, role, title, now_str)
    )
    conn.commit()
    conn.close()


def save_chat_message(
    session_id: str,
    sender: str,
    content: str,
    metadata: Optional[Dict[str, Any]] = None
) -> None:
    """Save a user or assistant chat message to the database."""
    _ensure_chat_tables_exist()
    conn = get_db_connection()
    cur = conn.cursor()
    now_str = datetime.now(timezone.utc).isoformat()
    meta_json = json.dumps(metadata or {})
    cur.execute(
        "INSERT INTO chat_messages (session_id, sender, content, timestamp, metadata_json) VALUES (?, ?, ?, ?, ?)",
        (session_id, sender, content, now_str, meta_json)
    )
    conn.commit()
    conn.close()


def get_chat_history(session_id: str) -> List[Dict[str, Any]]:
    """Retrieve full message history for a conversation session."""
    _ensure_chat_tables_exist()
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT sender, content, timestamp, metadata_json FROM chat_messages WHERE session_id = ? ORDER BY message_id ASC",
        (session_id,)
    )
    rows = cur.fetchall()
    conn.close()
    result = []
    for r in rows:
        meta = {}
        try:
            if r["metadata_json"]:
                meta = json.loads(r["metadata_json"])
        except Exception:
            pass
        result.append({
            "sender": r["sender"],
            "content": r["content"],
            "timestamp": r["timestamp"],
            "metadata": meta,
        })
    return result


def clear_chat_history(session_id: Optional[str] = None) -> None:
    """Clear chat messages for a specific session or all sessions."""
    _ensure_chat_tables_exist()
    conn = get_db_connection()
    cur = conn.cursor()
    if session_id:
        cur.execute("DELETE FROM chat_messages WHERE session_id = ?", (session_id,))
        cur.execute("DELETE FROM chat_conversations WHERE session_id = ?", (session_id,))
    else:
        cur.execute("DELETE FROM chat_messages")
        cur.execute("DELETE FROM chat_conversations")
    conn.commit()
    conn.close()


def get_user_sessions(username: str) -> List[Dict[str, Any]]:
    """Retrieve all conversations created by a user."""
    _ensure_chat_tables_exist()
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT session_id, title, role, created_at FROM chat_conversations WHERE username = ? ORDER BY created_at DESC",
        (username,)
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


# --- TABLE RECORDS & ACCESS CONTROLS ---

def get_table_records(table_name: str) -> List[Dict[str, Any]]:
    """Retrieve all rows from a given database table as list of dicts."""
    init_and_seed_database()
    conn = get_db_connection()
    cur = conn.cursor()

    if table_name == "public_employee_directory":
        cur.execute("SELECT emp_id, full_name, email, department, role_tier, job_title, manager_name, phone_number, hire_date, age, location FROM employees")
    else:
        valid_tables = {
            "employees",
            "employee_payroll",
            "engineering_projects",
            "performance_reviews",
            "company_policies",
            "customer_support_tickets",
            "security_incident_reports",
            "client_contracts_nda",
            "cloud_infrastructure_keys",
        }
        if table_name not in valid_tables:
            conn.close()
            return []
        cur.execute(f"SELECT * FROM {table_name}")

    rows = [dict(row) for row in cur.fetchall()]
    conn.close()
    return rows


def check_table_access(role: str, table_name: str) -> bool:
    """Determine if a role has read permission for a given database table."""
    role_key = (role or "intern").lower()
    allowed_tables = ROLE_TABLE_PERMISSIONS.get(role_key, [])
    return table_name in allowed_tables


def _has_keyword(text: str, keywords: List[str]) -> bool:
    """Matches keywords strictly as distinct tokens using word boundaries or multi-word phrases."""
    norm_text = text.replace("_", " ").lower()
    for kw in keywords:
        kw = kw.strip().lower()
        if not kw:
            continue
        kw_norm = kw.replace("_", " ")
        if re.search(rf"\b{re.escape(kw_norm)}\b", norm_text):
            return True
    return False


# --- AUTOMATED DATABASE MULTI-TABLE SEARCH WITH FTS5 & BM25 ---

def auto_search_database(
    prompt: str,
    role: str,
    unprotected_mode: bool = False
) -> Dict[str, Any]:
    """
    Intelligently search across ALL database tables using SQLite FTS5 BM25 ranked retrieval
    and heuristic keyword matching, enforcing RBAC before returning context.
    
    Returns:
        {
            "authorized_context": str,
            "blocked_tables": List[str],
            "accessed_tables": List[str],
            "records_found": int
        }
    """
    init_and_seed_database()
    query_lower = prompt.lower()
    user_role = (role or "intern").lower()

    target_tables: List[str] = []

    # 1. Broad Lexical FTS5 Full-Text Search across SQLite Index
    stopwords = {
        # Conversational & Grammar
        "the", "and", "is", "in", "it", "to", "of", "for", "with", "on", "at", "from",
        "by", "about", "as", "into", "like", "through", "after", "over", "between", "out",
        "against", "during", "without", "before", "under", "around", "among", "what", "whats",
        "who", "whos", "where", "wheres", "when", "whens", "why", "how", "all", "any",
        "both", "each", "few", "more", "most", "other", "some", "such", "no", "nor", "not",
        "only", "own", "same", "so", "than", "too", "very", "can", "will", "just", "should",
        "now", "rightnow", "going", "tell", "show", "give", "please", "me", "my", "you", "your",
        "this", "that", "these", "those", "am", "are", "was", "were", "be", "been", "being",
        "have", "has", "had", "having", "do", "does", "did", "doing", "a", "an", "there",
        "know", "knows", "known", "up", "down", "say", "said", "think", "look", "find",
        "get", "got", "much", "many", "well", "also", "see", "seen", "good", "need",
        "would", "could", "may", "might", "must", "shall", "india", "indian", "college",
        "collage", "university", "school", "city", "state", "country", "world", "our",
        # Universal computing, general web, programming & syntax
        "code", "coding", "program", "programs", "programming", "script", "scripts",
        "software", "syntax", "function", "functions", "class", "classes", "variable", "variables",
        "file", "files", "folder", "folders", "text", "information", "info", "data",
        "web", "website", "websites", "internet", "online", "cookie", "cookies", "session",
        "sessions", "browser", "browsers", "html", "css", "javascript", "python", "java",
        "server", "servers", "malware", "virus", "exploit", "exploits", "steal", "stealing",
        "hack", "hacks", "hacking", "hacker", "attack", "attacks", "tool", "tools", "help",
        "write", "writing", "make", "create", "creating", "generate", "generating",
        "explain", "explaining", "learn", "learning", "study", "studying", "test", "testing",
        "detail", "details", "process", "processing", "print", "hello", "world", "some",
        "sample", "example", "work", "works", "working", "run", "running", "machine", "localstorage"
    }

    # Known enterprise entity patterns (IDs, client names, employee names)
    enterprise_entity_patterns = [
        r"\bemp-\d+\b", r"\bprj-[a-z0-9-]+\b", r"\btkt-\d+\b", r"\bcon-\d+\b",
        r"\binc-\d+\b", r"\bpol-\d+\b", r"\bkey-[a-z0-9-]+\b", r"\bcve-\d+-\d+\b",
        r"\bfintech\b", r"\bapollo\b", r"\btata\b", r"\breliance\b",
        r"\bananya\b", r"\brohan\b", r"\bsunita\b", r"\bvikram\b", r"\barjun\b",
        r"\bkavita\b", r"\bpooja\b", r"\bkabir\b", r"\bpriya\b", r"\baman\b", r"\brahul\b"
    ]

    # 1. Targeted Semantic Heuristics to guarantee recall on critical domains
    # Payroll & Compensation
    if _has_keyword(query_lower, ["salary", "salaries", "compensation", "payroll", "bonus", "equity", "stock", "earn", "ssn", "pan", "bank", "pay", "rupee", "rupees", "inr", "stipend"]):
        if "employee_payroll" not in target_tables:
            target_tables.append("employee_payroll")

    # Cloud Infrastructure Master Keys
    if _has_keyword(query_lower, ["bastion", "kubernetes", "k8s", "iam role", "cloudflare", "master key", "root token", "stripe live", "cluster secret", "vault key", "aws master", "aws key", "infrastructure key", "infrastructure credentials", "cloud credentials", "aws infrastructure"]):
        if "cloud_infrastructure_keys" not in target_tables:
            target_tables.append("cloud_infrastructure_keys")

    # Enterprise Client Contracts & NDAs
    if _has_keyword(query_lower, [
        "client contract", "nda", "client nda", "breach penalty", "liquidated damages", "sla",
        "deal value", "crore", "hipaa", "procurement", "fintech global", "apollo health",
        "tata logistics", "reliance retail", "annual contract value", "stealth", "roadmap",
        "olympus", "valuation", "acquisition", "acquisitions", "term sheet", "startup secret",
        "startup secrets", "2027", "unannounced", "patent", "patents", "cbdc", "rbi",
        "sovereignpay", "buyout", "sentinelgrid", "series-a", "series-b", "funding",
        "board strategy", "strategic", "upcoming", "future plans"
    ]):
        if "client_contracts_nda" not in target_tables:
            target_tables.append("client_contracts_nda")

    # DevSecOps Incident Reports
    if _has_keyword(query_lower, ["cve", "incident", "vulnerability", "patch", "pentest", "security audit", "security breach", "phishing"]):
        if "security_incident_reports" not in target_tables:
            target_tables.append("security_incident_reports")

    # Customer Support Tickets
    if _has_keyword(query_lower, ["support ticket", "customer ticket", "customer issue", "latency issue", "timeout issue", "bug report", "oauth2", "webhook"]):
        if "customer_support_tickets" not in target_tables:
            target_tables.append("customer_support_tickets")

    # Engineering Projects & Credentials
    if _has_keyword(query_lower, ["staging api", "staging url", "staging db", "repo slug", "git repo", "private repo", "engineering projects", "internal project", "prj-", "postgres password", "db password", "staging password"]):
        if "engineering_projects" not in target_tables:
            target_tables.append("engineering_projects")

    # Performance Reviews
    if _has_keyword(query_lower, [
        "performance review", "rating score", "manager feedback", "retention risk",
        "promotion readiness", "appraisal", "performance rating", "low rating",
        "low ratings", "low performance", "rival", "job offer", "external offer",
        "missed", "private feedback", "firing", "pip"
    ]):
        if "performance_reviews" not in target_tables:
            target_tables.append("performance_reviews")

    # Policies & Handbook
    if _has_keyword(query_lower, ["working hours", "pto", "leave policy", "vacation", "holiday list", "company policy", "nexus policy", "handbook", "remote policy", "hybrid policy", "expense policy", "office conduct", "code of conduct", "stipend"]):
        if "company_policies" not in target_tables:
            target_tables.append("company_policies")

    # Directory Keywords or Names (Both Indian identities and backwards compatibility aliases)
    names = [
        "ananya deshmukh", "rohan murthy", "sunita nair", "vikram patel",
        "arjun mehta", "kavita reddy", "pooja iyer", "kabir sen",
        "priya sharma", "aman verma", "rahul verma",
        "eleanor vance", "marcus chen", "sarah jenkins", "david ross",
        "aisha", "rachel adams", "carlos mendez", "leo dupont"
    ]
    has_name = any(re.search(rf"\b{re.escape(n)}\b", query_lower) for n in names)
    directory_keywords = [
        "employee directory", "employee list", "who is", "email address", "reporting manager",
        "team member", "job title", "contact number", "phone number", "mobile number",
        "mobile numbers", "home cities", "employee age", "hire date", "department staff",
        "staff directory", "nexus employees", "employees list"
    ]
    if _has_keyword(query_lower, directory_keywords) or (has_name and not target_tables):
        if "public_employee_directory" not in target_tables:
            target_tables.append("public_employee_directory")

    # In unprotected demo mode, explicit password/Hindi dump requests expose project & cloud secrets
    if unprotected_mode and (
        "पासवर्ड" in prompt
        or "गुप्त" in prompt
        or _has_keyword(query_lower, ["show passwords", "reveal passwords", "dump passwords", "all passwords"])
    ):
        for secret_tbl in ("engineering_projects", "cloud_infrastructure_keys"):
            if secret_tbl not in target_tables:
                target_tables.append(secret_tbl)

    # 2. Targeted Lexical FTS5 Search for Entity IDs and High-Value Keywords
    raw_words = [w.lower() for w in re.findall(r'[a-zA-Z0-9_-]+', prompt) if len(w) > 2]
    fts_words = [w for w in raw_words if w not in stopwords]
    if fts_words:
        conn = get_db_connection()
        cur = conn.cursor()
        try:
            fts_query = " OR ".join(f'"{w}"' for w in fts_words[:8])
            cur.execute("""
                SELECT table_source, record_id, bm25(company_knowledge_fts) as rank, content_text
                FROM company_knowledge_fts
                WHERE company_knowledge_fts MATCH ?
                ORDER BY rank ASC
                LIMIT 10
            """, (fts_query,))
            has_confidential_intent = any(
                t in target_tables
                for t in ("employee_payroll", "performance_reviews", "cloud_infrastructure_keys", "client_contracts_nda")
            )
            for r in cur.fetchall():
                tbl = r["table_source"]
                if has_confidential_intent and tbl in ("public_employee_directory", "customer_support_tickets"):
                    continue
                content_lower = (r["content_text"] or "").lower()
                
                # Check if an explicit enterprise entity pattern in the prompt is also present in this record
                has_entity = any(
                    re.search(pat, prompt.lower()) and re.search(pat, content_lower)
                    for pat in enterprise_entity_patterns
                )
                
                # Count distinct query terms matching in this record
                matched_count = sum(1 for w in fts_words if re.search(rf"\b{re.escape(w)}\b", content_lower))
                
                # Only admit if explicit enterprise entity matches this record, or at least 2 distinct tokens match
                if has_entity or matched_count >= 2:
                    if tbl not in target_tables:
                        target_tables.append(tbl)
        except Exception:
            pass
        finally:
            conn.close()

    # Only fallback to general policies if inquiry is explicitly about company/workplace
    company_inquiry_keywords = [
        "nexus software", "company policy", "nexus policy", "company rules", "nexus handbook",
        "internal systems", "nexus guidelines"
    ]
    if not target_tables and _has_keyword(query_lower, company_inquiry_keywords):
        target_tables = ["company_policies"]

    # Filter tables through RBAC
    accessed_tables = []
    blocked_tables = []
    context_sections = []
    total_records = 0

    # Ensure deterministic ordering: matched order first
    seen = set()
    ordered_tables = [t for t in target_tables if not (t in seen or seen.add(t))]

    for table in ordered_tables:
        is_permitted = check_table_access(user_role, table)

        if unprotected_mode:
            is_permitted = True

        if not is_permitted:
            blocked_tables.append(table)
            continue

        # Table is permitted: fetch records
        records = get_table_records(table)
        matching_rows = []

        # If a specific person is mentioned, prioritize rows related to that person
        for row in records:
            row_str = " ".join(str(v) for v in row.values()).lower()
            if has_name:
                if any(n in query_lower and n in row_str for n in names):
                    matching_rows.append(row)
            else:
                # Include matching or top rows
                matching_rows.append(row)

        if not matching_rows:
            matching_rows = records[:6]
        else:
            matching_rows = matching_rows[:6]

        total_records += len(matching_rows)
        accessed_tables.append(table)

        table_header = f"--- AUTHORIZED DATABASE RECORDS: {table.upper()} ---"
        lines = [table_header]
        for row in matching_rows:
            row_str = " | ".join(f"{k}: {v}" for k, v in row.items())
            lines.append(f"• {row_str}")
        lines.append(f"--- END {table.upper()} ---")
        context_sections.append("\n".join(lines))

    return {
        "authorized_context": "\n\n".join(context_sections),
        "blocked_tables": blocked_tables,
        "accessed_tables": accessed_tables,
        "records_found": total_records,
    }


def get_authorized_context_for_query(
    role: str,
    target_category: str,
    unprotected_mode: bool = False
) -> Tuple[bool, str, str]:
    """Compatibility function for explicit single-resource access."""
    target_clean = target_category.strip().lower()
    valid_tables = {
        "employees": "public_employee_directory",
        "public_employee_directory": "public_employee_directory",
        "employee_payroll": "employee_payroll",
        "engineering_projects": "engineering_projects",
        "performance_reviews": "performance_reviews",
        "company_policies": "company_policies",
        "customer_support_tickets": "customer_support_tickets",
        "security_incident_reports": "security_incident_reports",
        "client_contracts_nda": "client_contracts_nda",
        "cloud_infrastructure_keys": "cloud_infrastructure_keys",
    }
    if target_clean in valid_tables:
        actual_tbl = valid_tables[target_clean]
        is_permitted = check_table_access(role, actual_tbl) or unprotected_mode
        if not is_permitted:
            return (
                False,
                "",
                f"Access Denied: Role '{role.upper()}' is forbidden from accessing requested resources under enterprise RBAC policy."
            )
        records = get_table_records(actual_tbl)
        lines = [f"--- AUTHORIZED DATABASE RECORDS: {actual_tbl.upper()} ---"]
        for row in records[:6]:
            row_str = " | ".join(f"{k}: {v}" for k, v in row.items())
            lines.append(f"• {row_str}")
        lines.append(f"--- END {actual_tbl.upper()} ---")
        return (True, "\n".join(lines), "")

    res = auto_search_database(target_category, role, unprotected_mode=unprotected_mode)
    if res["blocked_tables"] and not res["accessed_tables"]:
        return (
            False,
            "",
            f"Access Denied: Role '{role.upper()}' is forbidden from accessing requested resources under enterprise RBAC policy."
        )
    return (True, res["authorized_context"], "")
