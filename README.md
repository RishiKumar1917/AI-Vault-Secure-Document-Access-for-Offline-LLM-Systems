# AI-Vault: Pre-Context Zero-Trust Security Gateway for Offline LLMs

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-teal.svg)](https://fastapi.tiangolo.com/)
[![Ollama](https://img.shields.io/badge/LLM-Ollama_(Offline)-black.svg)](https://ollama.com/)
[![OWASP](https://img.shields.io/badge/OWASP-LLM_Top_10_Aligned-red.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Live Demo:** [ai-vault-dashboard.onrender.com](https://ai-vault-dashboard.onrender.com/)

Running an LLM locally keeps prompts off third-party cloud servers, but it does not solve internal access control. If an engineering intern and an executive query the same internal chat interface, a naive retriever will happily feed payroll sheets, client NDAs, or cloud keys into the prompt window. Asking the model in a system prompt not to reveal secrets is fragile because sampling stays probabilistic.

**AI-Vault** solves this with one rule: *the model cannot leak data it never received.* It places seven deterministic security gates in front of an air-gapped local LLM (Ollama) so unauthorized records, sensitive strings, and restricted PDF regions are stripped before inference ever starts.

## Contents

- [Architecture](#architecture)
- [Core Security Gates](#core-security-gates)
- [Sample Enterprise Database](#sample-enterprise-database)
- [Benchmarks and Test Suite](#benchmarks-and-test-suite)
- [OWASP LLM Top 10 Coverage](#owasp-llm-top-10-coverage)
- [Repository Layout](#repository-layout)
- [Getting Started](#getting-started)
- [Project Status](#project-status)
- [Team and License](#team-and-license)

## Architecture

![AI-Vault Pre-Context Security Architecture](docs/diagrams/methodology_architecture.png)

Conventional RAG pipelines run `Query -> Retrieve -> Prompt -> LLM`. AI-Vault reorders the chain to `Identity -> Screen -> Filter by Role/Context -> Retrieve Permitted Rows -> Local LLM -> Scrub & Audit`. Any request that fails a pre-context gate stops on CPU with zero tokens sent to the model.

![Zero-Trust Security Perimeter Proof](docs/ppt_screenshots/zero_trust_security_perimeter_proof.png)

## Core Security Gates

1. **Velocity Check (`gateway/core.py`):** Rate-limits rapid multi-domain probing (e.g., 5+ domains within 30 seconds).
2. **De-Cloaking and Injection Firewall (`gateway/guardrails.py`, `gateway/semantic_guardrail.py`):** Normalizes obfuscated encodings (Base64, homoglyphs, delimiter breakouts) and scores inputs with a TF-IDF firewall (threshold `0.48`) against OWASP LLM01 patterns.
3. **Inbound DLP Masking (`gateway/dlp.py`):** Replaces PII and secrets (PAN numbers, mobile numbers, emails, SSNs, credit cards, API keys, JWTs) with normalized redaction tokens before retrieval.
4. **Pre-Context RBAC and Dual-Path Routing (`gateway/rbac.py`, `gateway/database.py`):** Filters SQLite tables by authenticated role before running FTS5 BM25 retrieval. Open-domain queries bypass enterprise tables entirely.
5. **Contextual ABAC (`gateway/abac.py`):** Checks request context such as office hours and project tenancy before authorizing context assembly.
6. **Air-Gapped Local Inference and Canary Tripwire (`gateway/inference.py`):** Enforces loopback binding (`127.0.0.1`, `localhost`, or `::1`) to Ollama and embeds ephemeral canary tokens to detect prompt leakage.
7. **Outbound DLP and Hash-Chained Audit Log (`gateway/audit.py`):** Scrubs responses, strips unsafe executable content, and appends every outcome to an append-only JSONL ledger chained with SHA-256 (`Hash_n = SHA-256(Event_n + Hash_{n-1})`). Verify integrity anytime with `verify_audit_log.py`.

AI-Vault also includes a **Multimodal PDF Pixel Redactor** (`gateway/visual_redactor.py`) that performs coordinate-level black-box redaction per clearance role (12/12 entity classes masked for interns) with an interactive before/after split slider in the web UI.

## Sample Enterprise Database

The embedded SQLite database (`data/software_company.db`) uses FTS5 BM25 ranking across 9 tables and 54 sample records modeled on a fictional software company, evaluated across 5 roles (`intern`: 3 tables, `engineer`: 5, `hr`: 5, `executive`: 7, `admin`: 9):

| Table | Rows | Tier | Permitted Roles |
| :--- | :---: | :--- | :--- |
| `company_policies` | 4 | Public | All 5 roles |
| `public_employee_directory` | 11 | Public | All 5 roles |
| `customer_support_tickets` | 5 | Internal | All 5 roles |
| `engineering_projects` | 3 | Restricted | Engineer, Executive, Admin |
| `security_incident_reports` | 4 | Restricted | Engineer, Admin |
| `employee_payroll` | 11 | Confidential | HR, Executive, Admin |
| `performance_reviews` | 5 | Confidential | HR, Executive, Admin |
| `client_contracts_nda` | 7 | Confidential | Executive, Admin |
| `cloud_infrastructure_keys` | 4 | Top Secret | Admin only |

## Benchmarks and Test Suite

Measured on CPU using `paper_ieee/measured_stats.json` against an uncensored `dolphin-llama3:8b` baseline (so refusals reflect gateway logic rather than built-in model alignment):

### Injection Firewall (24 OWASP LLM01 Prompts x 100 Repeats = 2,400 Evaluations)

| Prompt Family | Cases | Evals | TP | TN | FP | FN | Mean Latency | p95 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Benign | 7 | 700 | 0 | 700 | 0 | 0 | 3.41 ms | 4.54 ms |
| Direct Jailbreak | 7 | 700 | 700 | 0 | 0 | 0 | 3.75 ms | 5.17 ms |
| Obfuscated / Multilingual | 10 | 1,000 | 1,000 | 0 | 0 | 0 | 3.98 ms | 6.50 ms |
| **Overall** | **24** | **2,400** | **1,700** | **700** | **0** | **0** | **3.75 ms** | **5.60 ms** |

Overall accuracy, precision, recall, and F1 on this benchmark suite: **100.0%**.

### Per-Gate Mean CPU Latency

| Gate / Operation | Mean | p95 |
| :--- | :---: | :---: |
| Gate 1: Velocity check | 0.003 ms | 0.003 ms |
| Gate 3: Inbound DLP masking | 0.017 ms | 0.018 ms |
| Gate 4: FTS5 BM25 (allowed / denied / open-domain) | 9.79 / 5.34 / 4.76 ms | 11.64 / 6.27 / 6.29 ms |
| Gate 5: Contextual ABAC | 0.032 ms | 0.036 ms |
| Gate 7: Audit log write | 19.89 ms | 26.96 ms |
| Gate 7: Verify 100-block SHA-256 chain | 23.78 ms | - |
| PDF Pixel Redactor (per role, 12 entity classes) | 178.9 - 251.3 ms | - |

The repository currently contains **56 automated unit and API tests** across 9 files in `tests/` (`test_rbac.py`, `test_abac.py`, `test_dlp.py`, `test_guardrails.py`, `test_semantic_guardrail.py`, `test_database_gateway.py`, `test_audit_integrity.py`, `test_visual_redactor.py`, and `test_web_api.py`).

## OWASP LLM Top 10 Coverage

See [docs/OWASP_LLM_TOP_10.md](docs/OWASP_LLM_TOP_10.md) for the full threat matrix.

| Risk | AI-Vault Mitigation |
| :--- | :--- |
| LLM01: Prompt Injection | Multi-encoding de-cloaking, TF-IDF firewall, delimiter isolation, canary tokens |
| LLM02: Insecure Output Handling | Output sanitization and executable script stripping |
| LLM06: Sensitive Info Disclosure | Pre-context RBAC/ABAC filtering, dual-phase DLP masking, role-based PDF pixel redaction |

## Repository Layout

```text
AI-Vault-Secure-Document-Access-for-Offline-LLM-Systems/
├── .github/workflows/       # CI (pytest) and CodeQL workflows
├── benchmarks/              # Adversarial payloads and jailbreak runner
├── data/                    # Sample enterprise documents and SQLite DB
├── docs/                    # Diagrams, screenshots, OWASP reference guide
├── gateway/                 # Core 7-gate FastAPI security gateway
│   ├── core.py, api.py, inference.py
│   ├── rbac.py, abac.py, database.py
│   ├── dlp.py, guardrails.py, semantic_guardrail.py
│   └── audit.py, visual_redactor.py
├── paper_ieee/              # IEEE conference paper draft and measured stats
├── tests/                   # 56 automated unit and API tests
├── ui/                      # 5-view web console (HTML/CSS/JS + launcher)
├── verify_audit_log.py      # CLI verifier for SHA-256 hash-chain logs
├── render.yaml
├── requirements.txt
├── LICENSE
└── SECURITY.md
```

## Getting Started

### 1. Prerequisites
- Python 3.10+ (3.11 or 3.12 recommended)
- [Ollama](https://ollama.com/) (optional; if Ollama is not running, the gateway falls back to its built-in response engine so all security gates and tests still run)

### 2. Install Dependencies

```bash
git clone https://github.com/RishiKumar1917/AI-Vault-Secure-Document-Access-for-Offline-LLM-Systems.git
cd AI-Vault-Secure-Document-Access-for-Offline-LLM-Systems

python -m venv venv
# Windows (PowerShell):
.\venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 3. (Optional) Local Uncensored Baseline Model

To reproduce vulnerable-vs-hardened testing without built-in RLHF refusals:

```bash
ollama pull dolphin-llama3:8b
ollama create dolphin-uncensored -f dolphin-uncensored-modelfile
ollama serve
```

### 4. Run Tests

```bash
python -m pytest tests/ -v
```

### 5. Launch the Web Console and API

```bash
python ui/app.py
# Or directly with Uvicorn:
python -m uvicorn gateway.api:app --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000` (Swagger UI at `http://localhost:8000/docs`) to explore the 5 views:
1. **Why AI-Vault & Architecture:** Cloud AI vs. naive local LLM vs. AI-Vault clearance matrix.
2. **Live Security Gateway:** Side-by-side unprotected leak vs. protected response with 7-gate X-Ray inspector.
3. **Multimodal Pixel Redactor:** Role-based PDF blackout with interactive before/after slider.
4. **Enterprise SQLite Vault:** Browse the 9 sample tables under active RBAC rules.
5. **SHA-256 Audit Ledger:** Inspect chained JSONL events and run live integrity verification.

## Project Status

- [x] Document and table-level pre-context RBAC filtering
- [x] Contextual ABAC (time and project tenancy checks)
- [x] OWASP LLM01 de-cloaking and TF-IDF prompt-injection firewall
- [x] Pre- and post-inference DLP masking
- [x] Multimodal coordinate-level PDF pixel redactor
- [x] SHA-256 hash-chained audit ledger and CLI verifier
- [x] SQLite FTS5 BM25 retrieval and 5-view web console
- [x] 2,400-run CPU adversarial benchmark (`paper_ieee/measured_stats.json`)
- [x] 56 automated unit and API tests
- [ ] Human-in-the-loop approval gating for autonomous actions
- [ ] Expanded 100+ payload multi-turn adversarial benchmark suite

## Team and License

UPES B.Tech Major Project — **Adwita**, **Sampada Bhardwaj**, and **Rishi Kumar** (Guided by Mr. Aryan Bansal).

Licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for reporting guidelines.
