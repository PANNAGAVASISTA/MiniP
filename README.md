# CyberGuard AI: Phase 1 MVP (Weeks 1–3)

**An Evidence-Driven Autonomous Cybersecurity Investigation and Digital Forensics Framework**

React (Vite + Tailwind) · FastAPI · SQLite (SQLAlchemy)

This build covers the Week 1–3 scope: architecture, the SQLite schema, the REST API, role-based access control, and a working UI for every module. **All log data is real**: about 423,000 security events from the public Loghub datasets (see *Datasets* below). The ML/AI engines (Isolation Forest, NetworkX correlation, Gemini RAG) are still **mocked** with deterministic logic. The *System Blueprint* tab shows exactly which parts are mocked.

---

## Run it

### Option A: one click (Windows)
Double-click **`start.bat`**. It installs dependencies on the first run, then opens two terminals (API + UI) and launches http://localhost:5173.

### Option B: manual
```bash
# Terminal 1: backend
cd backend
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000 --reload

# Terminal 2: frontend
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

### Option C: single process (good for demos)
```bash
cd frontend && npm run build
cd ../backend && .venv\Scripts\python -m uvicorn app.main:app --port 8000
```
Open http://127.0.0.1:8000. FastAPI serves the built UI. Interactive API docs are at http://127.0.0.1:8000/docs.

On first start the backend creates `backend/cyberguard.db` and imports the real datasets (about 15 seconds).
**To reset**, stop the server and delete `backend/cyberguard.db` and `backend/evidence_store/`. They are rebuilt from the datasets on the next start.

---

## Datasets (real, public)

**Source:** Loghub, *A Large Collection of System Log Datasets for AI-driven Log Analytics*, curated by LOGPAI.
Zenodo record https://zenodo.org/records/8196385 (GitHub: https://github.com/logpai/loghub). Licence **CC-BY-4.0**.

| Dataset | What it is | Files |
|---|---|---|
| **OpenSSH** (417,381 events) | 28 days of `sshd` logs from an Internet-facing university lab server: real brute-force campaigns, invalid-user enumeration, reverse-DNS break-in warnings, legitimate logins | `backend/datasets/raw/loghub_openssh/SSH.tar.gz` (original download)<br>`backend/datasets/raw/loghub_openssh/SSH.log` (raw, 655,146 lines)<br>`backend/datasets/processed/openssh_auth_events.csv` (converted) |
| **Linux** (5,765 events) | Syslog from a public Linux server: `sshd` PAM authentication failures and inbound FTP connections | `backend/datasets/raw/loghub_linux/Linux.tar.gz`<br>`backend/datasets/raw/loghub_linux/Linux.log`<br>`backend/datasets/processed/linux_server_events.csv` |
| **Upload sample** (64 events) | A real OpenSSH window (2015-12-20 16:30–18:00) held back from the initial import. It contains the dataset's only R-01 hit | `backend/datasets/processed/openssh_upload_sample_2015-12-20.csv` |

**Conversion:** `backend/tools/convert_loghub.py` maps raw syslog lines to the app's CSV schema (`timestamp, source_ip, destination_ip, username, event_type, status, source_line`). `source_line` is the line number in the raw log, so every event in the UI can be traced back to the original file.
- `message repeated N times` lines are expanded into N events.
- PAM and session bookkeeping lines that duplicate an `sshd` event are skipped.
- Linux auth failures logged with only a DNS hostname (1,515 of them) are skipped, because there is no IP to attribute them to.
- Syslog has no year, so the converter assigns 2015/2016 (SSH) and 2005/2006 (Linux). The ordering of events is exact.

Re-run the conversion with:
```bash
cd backend && .venv\Scripts\python -I tools/convert_loghub.py datasets/raw datasets/processed
```

**What detection finds in the real data:**
- **Rule R-02** (20+ failed attempts from one IP in 10 minutes) flags 147 attacking IPs. The largest, `59.63.188.30`, made 100,676 failed attempts against `root`.
- **Rule R-01** (5+ failures for an account within 30 minutes, then a success) fires once: account `curi` from `123.255.103.142` at 2015-12-20 17:26:55. That event is in the upload sample, so it appears live during the demo.
- About 92% of events are flagged. That is accurate for this server, which was under constant automated attack. Only 182 of its logins succeeded.

---

## Demo accounts (one-click buttons on the login screen)

| Role | Username | Password | Modules |
|---|---|---|---|
| Administrator | `admin` | `CyberGuard@123` | Everything + User & Role Management |
| Security Analyst | `analyst` | `CyberGuard@123` | Dashboard, Log Ingestion, Threat Detection, Timeline |
| Forensics Investigator | `investigator` | `CyberGuard@123` | Dashboard, Evidence Vault, Timeline |
| IT Manager | `manager` | `CyberGuard@123` | Dashboard, Investigation Reports, AI Assistant |

All roles can open the System Blueprint. RBAC is enforced in two places: the React router (hidden nav + 403 page) and every FastAPI route (`require_roles` → HTTP 403).

---

## Suggested 5-minute HOD demo script

1. **Login screen**: show the four roles. Click **Security Analyst**.
2. **Dashboard**: KPIs, activity chart, severity distribution, recent alerts.
3. **Log Ingestion**: scroll to *Real datasets in use* to show where the data comes from. Click **Download Sample Security Log CSV (real Loghub excerpt)**, then drag it back in. Click **Parse & Ingest** and *Rule R-01 triggered* appears: account `curi` had 5 failed logins, then a successful one. A Critical investigation opens and the evidence is preserved automatically. Uploading the same file again is rejected (matched by SHA-256).
4. **Threat Detection**: real flagged events with R-02 campaign alerts, anomaly scores and the raw log line numbers. Click an IP.
5. **Incident Timeline**: pick `curi` (tagged R-01) to see the failure streak followed by the success, plus the other IPs that account normally logs in from. Or pick `59.63.188.30` to see the largest campaign.
6. Sign out → **Forensics Investigator** → **Evidence Vault**: the original Loghub archives and raw-log extracts with their SHA-256 hashes. On the item marked *demo item*, click **Verify** (green match), then **Simulate Tamper**, then **Verify** again (red mismatch with the changed characters highlighted). Click **Restore Original** to reset.
7. Sign out → **IT Manager** → **AI Assistant**: ask *"Summarise the brute-force attack"* or *"Investigate 59.63.188.30"*. Answers cite log IDs, raw line numbers and SHA-256 hashes.
8. **Investigation Reports**: preview a campaign case and click **Export Investigation Report (PDF)**.
9. **System Blueprint**: architecture layers, live ER schema, REST endpoint catalogue, RBAC matrix, roadmap.

---

## Project structure
```
backend/
  app/
    main.py        REST API (auth, users, dashboard, logs, events, timeline, evidence, investigations, assistant, blueprint)
    models.py      SQLAlchemy schema: users, log_files, security_events, evidence_vault, investigations
    detection.py   CSV validation/parsing, Rule R-01 brute force, mocked Isolation Forest scorer
    assistant.py   Mock RAG: real SQLite retrieval + templated answers with citations
    security.py    PBKDF2 password hashing, HMAC-signed bearer tokens, role guards
    seed.py        Imports the real datasets, builds evidence from archives/raw extracts, derives cases from detections
    datasets.py    Dataset registry: provenance, paths, held-out upload sample
  datasets/        raw/ (original Loghub downloads) and processed/ (converted CSVs)
  tools/convert_loghub.py   Raw syslog -> CyberGuard CSV converter
    database.py    Engine/session, paths
  requirements.txt
frontend/
  src/pages/       Login, Dashboard, LogIngestion, ThreatDetection, Timeline, EvidenceVault, Assistant, Reports, UsersAdmin, Blueprint
  src/components/  Layout (sidebar/topbar), UI kit, toasts
  src/roles.js     Navigation + RBAC map
```

## What is real and what is mocked in Phase 1
| Component | Status |
|---|---|
| Auth, RBAC, SQLite schema, CSV validation & parsing | Implemented |
| Rule R-01 (≥5 failed logins in 30 min → success), Rule R-02 (≥20 failures / IP / 10 min) | Implemented |
| SHA-256 hashing, verification and tamper detection | Implemented (real `hashlib.sha256` on files on disk) |
| PDF report export | Implemented (client-side jsPDF) |
| Isolation Forest anomaly score | Mocked: deterministic feature-weighted score (burst rate, per-IP failure volume, invalid-user and recon indicators, success after failure, rarity, off-hours) |
| Incident correlation | Partial: SQL pivot on IP/user and through successful logins. A NetworkX graph comes in a later phase |
| Gemini RAG assistant | Mocked generator over **real** retrieval from SQLite |
| Evaluation metrics (Acc/P/R/F1/FPR) | Placeholder until the model is trained |

### CSV format for log upload
Required columns: `timestamp, source_ip, username, event_type, status` (optional: `destination_ip`).
`status` accepts SUCCESS/FAILED (also OK/ALLOW/ACCEPTED/FAIL/DENY/BLOCKED). Timestamps may be ISO-8601 or `YYYY-MM-DD HH:MM:SS`. Optional: `destination_ip`, `source_line`. Max 64 MB per upload. A full processed dataset CSV can be uploaded directly.
