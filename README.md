# GCP CSPM Scanner

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22c55e)
![CIS](https://img.shields.io/badge/CIS-GCP%20Benchmark%20v2.0-F97316)
![GCP](https://img.shields.io/badge/google-cloud-4285F4?logo=google-cloud&logoColor=white)

A Python-based **Cloud Security Posture Management (CSPM)** tool for Google Cloud Platform. Scans GCP projects for misconfigurations, maps every finding to the **CIS GCP Foundations Benchmark v2.0**, and outputs structured JSON reports consumable by any SIEM or dashboard.

---

## Architecture

<img width="1254" height="1254" alt="image" src="https://github.com/user-attachments/assets/10449f4d-5ee3-44d7-aefe-438893caada0" />


---

## What it catches

| Finding | Severity | CIS Control |
|---|---|---|
| IAM grants `allUsers` (internet-public) | 🔴 CRITICAL | `CIS-GCP-5.1` |
| IAM grants `allAuthenticatedUsers` | 🟠 HIGH | `CIS-GCP-5.1` |
| Legacy ACL grants public read/write | 🟠 HIGH | `CIS-GCP-5.2` |
| Uniform Bucket-Level Access disabled | 🟡 MEDIUM | `CIS-GCP-5.2` |
| Public Access Prevention not enforced | 🟡 MEDIUM | `CIS-GCP-5.3` |
| Object versioning disabled | 🔵 LOW | `CIS-GCP-5.4` |
| Bucket access logging disabled | 🔵 LOW | `CIS-GCP-5.5` |

---

## How it works

### Scanner workflow

| Step | Action | Detail |
|---|---|---|
| 1 | **Authenticate** | Service account credentials via `GOOGLE_APPLICATION_CREDENTIALS` |
| 2 | **Enumerate buckets** | `storage.Client.list_buckets()` → all buckets in project |
| 3 | **Read IAM policy** | `bucket.get_iam_policy()` → check bindings for `allUsers` / `allAuthenticatedUsers` |
| 4 | **Read UBLA state** | `bucket.iam_configuration.uniform_bucket_level_access_enabled` |
| 5 | **Read PAP state** | `bucket.iam_configuration.public_access_prevention` → expect `"enforced"` |
| 6 | **Read legacy ACLs** | `bucket.default_object_acl` → only checked when UBLA is OFF |
| 7 | **Score severity** | Each check maps to `CRITICAL / HIGH / MEDIUM / LOW` via `FINDING_META` table |
| 8 | **Generate findings** | Dataclass per finding: id, CIS control, description, remediation, resource URL |
| 9 | **Output** | `findings.json` + colour-coded terminal report grouped by severity |

### Detection logic — public bucket

The decision tree the finding engine runs for every bucket's IAM policy:


<img width="1254" height="1254" alt="image" src="https://github.com/user-attachments/assets/b57bfbab-b09e-4df6-8cdd-b3643a8bfeb4" />



> The same pattern repeats independently for UBLA, PAP, legacy ACLs, versioning, and logging — each check is isolated, so a single bucket can produce multiple findings.

---

## Screenshots

> Add your own screenshots to `docs/screenshots/` after running the misconfig lab.

| Terminal scan output | JSON findings file |
|---|---|
| Findings grouped by severity with colour coding, CIS control IDs, and remediation commands | Structured report with severity counts, finding details, and resource URLs |
| `docs/screenshots/terminal-output.png` | `docs/screenshots/json-output.png` |

| GCP console — before | GCP console — after |
|---|---|
| Public bucket with `allUsers` IAM binding visible | Same bucket post-remediation, scanner reports clean |
| `docs/screenshots/gcp-bucket-public.png` | `docs/screenshots/gcp-bucket-fixed.png` |

---

## Project structure


<img width="1254" height="1254" alt="image" src="https://github.com/user-attachments/assets/2b822129-0bdd-48de-a15a-0ad62e3f4d64" />


---

## Quickstart

### 1. Prerequisites

- Python 3.11+
- A GCP project (free tier works fine)
- A service account with read-only security roles
- `gcloud` CLI installed and configured

### 2. Install

```bash
git clone https://github.com/YOUR_USERNAME/gcp-cspm-scanner.git
cd gcp-cspm-scanner
pip install -r requirements.txt
```

### 3. Authenticate

```bash
# Create the service account
gcloud iam service-accounts create cspm-scanner \
  --display-name="CSPM Scanner (read-only)"

# Assign read-only security roles
gcloud projects add-iam-policy-binding YOUR_PROJECT_ID \
  --member="serviceAccount:cspm-scanner@YOUR_PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/iam.securityReviewer"

gcloud projects add-iam-policy-binding YOUR_PROJECT_ID \
  --member="serviceAccount:cspm-scanner@YOUR_PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"

# Download key and authenticate
gcloud iam service-accounts keys create key.json \
  --iam-account=cspm-scanner@YOUR_PROJECT_ID.iam.gserviceaccount.com

export GOOGLE_APPLICATION_CREDENTIALS="$(pwd)/key.json"
```

> ⚠️ **Never commit `key.json` to git.** It's in `.gitignore`. In CI/CD, use Workload Identity Federation instead of a key file.

### 4. Run

```bash
# Basic scan — prints findings to terminal
python scanners/gcp_storage_scanner.py --project YOUR_PROJECT_ID

# Save structured JSON output
python scanners/gcp_storage_scanner.py --project YOUR_PROJECT_ID --output findings.json

# Only report HIGH and CRITICAL
python scanners/gcp_storage_scanner.py --project YOUR_PROJECT_ID --min-severity HIGH
```

---

## Setting up the misconfig lab

The `lab/` directory contains Terraform that deliberately creates misconfigured GCP resources so you have real findings to scan against.

> ⚠️ **Never run this against a production project.**

```bash
cd lab/
terraform init
terraform apply -var="project_id=YOUR_PROJECT_ID"

# Run the scanner against it
python scanners/gcp_storage_scanner.py --project YOUR_PROJECT_ID --output findings.json

# Clean up when done
terraform destroy -var="project_id=YOUR_PROJECT_ID"
```

The lab creates:

- A Cloud Storage bucket with `allUsers` IAM binding → CRITICAL finding
- A bucket with Uniform Bucket-Level Access disabled → MEDIUM finding
- A bucket with no versioning or logging → two LOW findings

---

## CI/CD integration

The scanner exits with code `1` if any CRITICAL or HIGH findings are detected, making it work as a pipeline gate:

```yaml
# .github/workflows/cspm-scan.yml
name: CSPM Security Scan

on:
  schedule:
    - cron: '0 6 * * *'   # Daily at 06:00 UTC
  push:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Install dependencies
        run: pip install -r requirements.txt
      - name: Authenticate to GCP
        uses: google-github-actions/auth@v2
        with:
          credentials_json: ${{ secrets.GCP_SA_KEY }}
      - name: Run CSPM scan
        run: |
          python scanners/gcp_storage_scanner.py \
            --project ${{ secrets.GCP_PROJECT_ID }} \
            --output findings.json \
            --min-severity HIGH
      - name: Upload findings
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cspm-findings
          path: findings.json
```

---

## JSON output schema

```json
{
  "scan_metadata": {
    "project_id": "my-gcp-project-123",
    "scanner": "gcs-public-bucket-scanner v1.0",
    "scanned_at": "2025-06-27T10:42:00+00:00",
    "total_findings": 5,
    "severity_counts": {
      "CRITICAL": 1, "HIGH": 1, "MEDIUM": 2, "LOW": 1
    }
  },
  "findings": [{
    "finding_id": "PUBLIC_IAM_ALL_USERS::my-public-bucket",
    "bucket_name": "my-public-bucket",
    "project_id": "my-gcp-project-123",
    "severity":    "CRITICAL",
    "cis_control": "CIS-GCP-5.1",
    "title":       "Bucket IAM grants public access via 'allUsers'",
    "description": "The role 'roles/storage.objectViewer' is bound to 'allUsers'...",
    "remediation": "gcloud storage buckets remove-iam-policy-binding ...",
    "resource_url": "https://console.cloud.google.com/storage/browser/my-public-bucket",
    "detected_at": "2025-06-27T10:42:01+00:00",
    "extra": {
      "role": "roles/storage.objectViewer",
      "principal": "allUsers"
    }
  }]
}
```

---

## Why GCP?

GCP has security primitives that don't exist in AWS, making it a distinct and underrepresented target for CSPM tooling:

- **Three-layer storage access control** — IAM policy, Uniform Bucket-Level Access, and legacy per-object ACLs can conflict with each other, creating exposure that's easy to miss with a single-layer check.
- **Persistent service account keys** — GCP service accounts generate downloadable JSON keys with no built-in expiry. Keys older than 90 days are a common critical finding in real environments.
- **Public Access Prevention** — A GCP-native org policy control that hard-blocks public grants at the infrastructure level, independent of IAM. Most tools don't check whether it's actually enforced.
- **Default Compute service account** — GCP auto-assigns `roles/editor` to the default Compute Engine service account, one of the most common privilege escalation paths in GCP pentests.

---

## Known limitations

- Scans Cloud Storage only — IAM, VPC, and Cloud SQL scanners in progress
- Single project scope — no organisation-level sweep
- Read-only — detects misconfigurations but does not remediate them
- No multi-project comparison or cross-project risk scoring
- Confirms exposure policy, not actual data contents

---

## Roadmap

- [x] Cloud Storage public bucket scanner (7 CIS checks)
- [ ] IAM + service account scanner
- [ ] VPC firewall rule scanner
- [ ] Cloud SQL exposure scanner
- [ ] Risk dashboard with finding history
- [ ] Slack / email alerting on new criticals
- [ ] Scheduled scans via Cloud Run + Cloud Scheduler

---

## AI-Integrated Platform (v2.0 — `feat/ai-platform-v2`)

This repository is evolving from a deterministic CLI scanner into a full **AI-Integrated GCP-CSPM Platform**:

- **Deterministic detection stays the source of truth** (`scanners/gcp_storage_scanner.py` + `rules/`). The LLM never decides whether a resource is secure or modifies severity/status.
- **Normalization & Risk Engine** (`core/normalizer.py`, `core/risk_engine.py`, `core/scan_diff.py`): converts v1 JSON findings into deduplicated v2 records, reconciles official **CIS GCP v2.0/v3.0 (`5.1`, `5.2`)** vs **Extended GCP Best Practices (`GCP-GCS-BP-PAP`, `GCP-GCS-BP-VERSIONING`, `GCP-GCS-BP-LOGGING`)**, computes deterministic 0–100 risk scores, and prevents partial-scan false resolution.
- **Guardrailed AI Layer** (`ai/`): uses the official **`google-genai`** SDK (`gemini-helium` default, `gemini-embedding-2` at 768 dims) with secret redaction (`ai/redactor.py`), XML untrusted-data fencing (`ai/prompt_templates.py`), strict `gcloud` command allowlist validation (`ai/response_validator.py`), evidence-hash caching, and mandatory human approval (zero auto-execution on GCP). When no `GEMINI_API_KEY` is configured, it runs in honest `offline_fallback` mode clearly labelled in the API and UI.
- **Hybrid SQL + pgvector RAG** (`rag/`): deterministic intent routing sends exact counts, filters, and scan-history diffs to SQL, compliance/doc questions to `pgvector` (with pure-Python cosine fallback on SQLite), and blocks prompt-injection attempts.
- **FastAPI + PostgreSQL (`pgvector`) + React Dashboard** (`backend/`, `database/`, `frontend/`): longitudinal `7 → 3 → 0` posture tracking, split-pane **Verified Scanner Evidence vs AI Analysis**, human remediation queue, compliance crosswalk, scan diffing, Markdown/JSON report exports, and immutable audit logs.
- **Least-Privilege Scanner Role Tip:** Prefer `roles/iam.securityReviewer` + `roles/storage.legacyBucketReader` (metadata-only, no object read) over `roles/storage.objectViewer`, and **Workload Identity Federation** in `.github/workflows/cspm-scan.yml` over static `key.json` files.

### Quickstart (Docker Compose — PostgreSQL + `pgvector`)

```bash
cp .env.example .env
# Optional: set AI_PROVIDER=gemini and GEMINI_API_KEY=... in .env
docker compose up --build
```

Open `http://localhost:5173` (API docs at `http://localhost:8000/docs`).

### Local Dev Quickstart (SQLite, No Postgres Required)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v && ruff check scanners core database rag ai backend tests
uvicorn backend.main:app --reload --port 8000
# In another shell:
cd frontend && npm install && npm run dev
```

### Merging Your Local v1 Baseline Files

If your original `scanners/gcp_storage_scanner.py` and `lab/main.tf` live on your workstation (`C:\Users\Himanshu\Desktop\gcp-cspm-scanner`), keep your exact scanner file as long as it outputs the v1 JSON schema above (and expose `scan_project(project_id)` for live API scans). Merge `lab/logging_bucket.tf` alongside `lab/main.tf` to resolve the remaining 3 logging findings, run `terraform plan` to reconcile state, and import your real JSON reports via `POST /api/v1/scans/import` or the dashboard **Import v1 JSON** modal.

> Sample fixtures in `tests/fixtures/` (`scan_before_7_findings.json`, `scan_after_3_logging.json`, `scan_clean_0_findings.json`) are synthetic samples matching the reported `7 → 3 → 0` counts for offline demos and tests.

---

## References

- [CIS GCP Foundations Benchmark v2.0](https://www.cisecurity.org/benchmark/google_cloud_computing_platform)
- [google-cloud-storage Python SDK](https://cloud.google.com/python/docs/reference/storage/latest)
- [Google Gen AI Python SDK (`google-genai`)](https://googleapis.github.io/python-genai/)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)

---

MIT License

