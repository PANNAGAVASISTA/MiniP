# CyberGuard AI: Task 2 build

This app contains **only the work completed so far** according to Task2.pdf (the WBS and Kanban board).
The full app in the parent `MiniP` folder is unchanged.

## Included (Completed / Testing / In Progress in Task 2)
| Task | Feature | Use case |
|---|---|---|
| T-1, T-2 | Login with PBKDF2 hashing, signed tokens, role-based menu and API guards (401 / 403) | UC-05 |
| T-3 | Dashboard: KPI cards, severity chart, recent alerts | |
| T-4 | FastAPI + SQLite schema (users, log_files, security_events, evidence_vault, investigations) | |
| T-5, T-6, T-7 | CSV/log upload with required-column check (422), real Loghub data, duplicate rejection by SHA-256 (409) | UC-01 |
| T-8, T-10 | Rules R-01 / R-02, Threat Detection page with filters, scores and reasons | UC-02 |
| T-11, T-12 | Evidence Vault: SHA-256 on intake, Verify, tamper demo, restore | UC-03 |
| T-14 | Incident Timeline (SQL pivot by IP/user) | UC-02 |
| T-16 | Investigation Reports with PDF export | UC-04 |

## Not included (To Do in Task 2)
- T-9 trained Isolation Forest: only the deterministic stand-in score exists (labelled "mock")
- T-13 NetworkX correlation graph
- T-15 AI / RAG Assistant (UC-06)
- Full User & Role Management screens (a later "Could", note D2)
- T-17 to T-20 testing, metrics and final report (the report shows metrics as "Pending")

## Run
Double-click `start.bat` (first run installs dependencies), or run it manually:
```
cd backend && python -m venv .venv && .venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m uvicorn app.main:app --port 8000
cd frontend && npm install && npm run dev      -> http://localhost:5173
```
The first start builds `backend/cyberguard.db` from the datasets, which takes about 15 seconds.

Demo accounts (password `CyberGuard@123`): `admin`, `analyst`, `investigator`, `manager`.
| Role | Pages |
|---|---|
| Admin | All pages |
| Analyst | Dashboard, Log Ingestion, Threat Detection, Timeline |
| Investigator | Dashboard, Evidence Vault, Timeline |
| Manager | Dashboard, Investigation Reports |
