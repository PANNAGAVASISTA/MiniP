# SEPM Workspace Content: AIML Batch-04 (CyberGuard AI)

Project: An Evidence-Driven Autonomous Cybersecurity Investigation and Digital Forensics Framework
Team: Amogha V Raikar (4JN24AI005), Kushal K Chavan (4JN24AI022), Nandan D (4JN24AI034, team leader), Pannaga H N (4JN24AI036)
Guide: Mr. Nishanth S, M.E.

IDs (ST-xx, FR-xx, NFR-xx, UC-xx) match the approved Requirements Report of 13/11/2026.

---

## 1 · USE CASE DIAGRAM

### Actors (keep as they are)
| Actor ID | Actor / external system |
|---|---|
| ST-01 | Security analyst |
| ST-02 | Digital forensics investigator |
| ST-03 | IT / security manager |
| ST-04 | System administrator |
| ST-05 | Affected user / organisation (employee, bank customer, patient) |

### Use cases: participating actors to select
| Use-case ID | Goal | Related requirement IDs | Participating actors (Ctrl-click) |
|---|---|---|---|
| UC-01 | Load a security log file so it can be analysed. | FR-02, NFR-03 | ST-01, ST-04 |
| UC-02 | Find suspicious activity such as repeated failed logins followed by a success. | FR-03, FR-04, NFR-01, NFR-02 | ST-01, ST-02 |
| UC-03 | Confirm that stored evidence has not been changed. | FR-05, FR-06 | ST-02 |
| UC-04 | Get a clear report with recommendations for an incident. | FR-04, FR-07 | ST-03, ST-02 |
| UC-05 | Sign in and see only the pages allowed for their role. | FR-01, NFR-03 | ST-01, ST-02, ST-03, ST-04 |
| **UC-06 (add with "+ Use case")** | Ask questions about an incident and get answers from stored evidence. | FR-08 | ST-03, ST-02 |

ST-05 is not linked to any use case (see decision D3 below).

### Design decisions / unresolved questions (paste into the box)
```
D1. UC-06 was added so that FR-08 (AI question answering) is covered by a use case; previously no use case traced to FR-08. It stays a "Could" requirement and can be dropped if the AI work in week 7 runs late.
D2. UC-05 covers sign-in with role-based access only. Full user management for ST-04 is treated as a later "Could" (agreed in the requirements validation, 13 Nov 2026).
D3. ST-05 (affected user / organisation) is a beneficiary, not a user of the system. They never log in, so they have no association line; notifying or protecting end users directly is out of scope.
D4. Only ST-01 and ST-04 upload logs (UC-01). The investigator (ST-02) reviews detections and the timeline (UC-02) but does not ingest data.
D5. UC-02 uses UC-01's stored data (precondition), and UC-04 uses UC-02's results and UC-03's integrity check. We show these as preconditions rather than <<include>> links to keep the diagram readable.
Unresolved: (a) Should ST-02 also be allowed to export PDF reports (UC-04), or only view them? (b) Confirm the NFR-01 target (10,000 records within 30 s) with real test runs in week 8.
```

Final checkbox: tick "Our team reviewed this diagram against the requirements."

---

## 2 · SEQUENCE DIAGRAMS (one scenario per use case)

Lifelines used in all scenarios:
Actor · React UI · FastAPI Backend · Auth/RBAC · Log Parser & Validator · Detection Engine (Rules + Isolation Forest) · Correlation Engine · Evidence Service (hashlib SHA-256) · Report Generator · AI Assistant (RAG) · SQLite DB · Evidence Store (files)

### SQ-01 · UC-01 Load a security log file (FR-02, NFR-03)
Participants: Security analyst (ST-01), React UI, FastAPI Backend, Auth/RBAC, Log Parser & Validator, Detection Engine, SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | Analyst → React UI | Open Log Ingestion page, choose CSV file and source type |
| 2 | React UI → React UI | Pre-check header columns (timestamp, source_ip, username, event_type, status) |
| 3 | React UI → FastAPI Backend | POST /api/logs/upload (file, source_type, bearer token) |
| 4 | FastAPI Backend → Auth/RBAC | Verify token and role ∈ {admin, analyst} |
| 5 | Auth/RBAC → FastAPI Backend | Authorised |
| 6 | FastAPI Backend → SQLite DB | Check SHA-256 of file against log_files.sha256 |
| 7 | FastAPI Backend → Log Parser & Validator | parse_csv(file) |
| 8 | Log Parser & Validator → FastAPI Backend | Normalised rows + skipped-row errors |
| 9 | FastAPI Backend → Detection Engine | analyze(rows) |
| 10 | Detection Engine → FastAPI Backend | Flags, anomaly scores, incidents |
| 11 | FastAPI Backend → SQLite DB | INSERT log_files row; bulk INSERT security_events |
| 12 | FastAPI Backend → React UI | 200 OK: record count, flagged count, incidents |
| 13 | React UI → Analyst | Success toast with record count |

Alternate flows:
- alt [token missing / wrong role]: Auth/RBAC → React UI: 401 / 403, then redirect to login or "Access denied".
- alt [required columns missing]: Log Parser → FastAPI → React UI: 422 "Missing required column(s): …". Nothing is stored.
- alt [same file uploaded again]: FastAPI → React UI: 409 "Duplicate rejected".

### SQ-02 · UC-02 Find suspicious activity (FR-03, FR-04, NFR-01, NFR-02)
Participants: Security analyst (ST-01), React UI, FastAPI Backend, Detection Engine, Correlation Engine, SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | Analyst → React UI | Open Threat Detection, set filters (flagged only, event type, IP) |
| 2 | React UI → FastAPI Backend | GET /api/events?anomalous_only=true |
| 3 | FastAPI Backend → SQLite DB | SELECT flagged security_events (paginated) |
| 4 | SQLite DB → FastAPI Backend | Events with detection_reason, anomaly_score |
| 5 | FastAPI Backend → React UI | Event list + counts per rule (R-01, R-02, Isolation Forest) |
| 6 | Analyst → React UI | Click a source IP / username |
| 7 | React UI → FastAPI Backend | GET /api/timeline?entity=<ip or user> |
| 8 | FastAPI Backend → Correlation Engine | Correlate events by IP and user; pivot through successful logins |
| 9 | Correlation Engine → SQLite DB | SELECT events WHERE source_ip = e OR username = e ORDER BY timestamp |
| 10 | Correlation Engine → FastAPI Backend | Chronological events + linked users / IPs |
| 11 | FastAPI Backend → React UI | Timeline payload |
| 12 | React UI → Analyst | Vertical incident timeline with severity markers |

Detection detail (runs at ingestion, inside SQ-01 step 9):
- Detection Engine applies Rule R-01: 5 or more failed logins for one account within 30 min, then a SUCCESS.
- Detection Engine applies Rule R-02: 20 or more failed attempts from one IP within 10 min.
- Detection Engine computes the Isolation Forest anomaly score and flags it if above the threshold (0.6).

Alternate flows:
- alt [no flagged events]: React UI shows "No anomalies detected".
- alt [log empty / unreadable]: Backend returns an error and the UI asks for a new upload.

### SQ-03 · UC-03 Confirm evidence has not been changed (FR-05, FR-06)
Participants: Forensics investigator (ST-02), React UI, FastAPI Backend, Evidence Service, Evidence Store, SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | Investigator → React UI | Open Evidence Vault |
| 2 | React UI → FastAPI Backend | GET /api/evidence |
| 3 | FastAPI Backend → SQLite DB | SELECT evidence_vault |
| 4 | FastAPI Backend → React UI | Evidence list with stored SHA-256 hashes |
| 5 | Investigator → React UI | Click "Verify Integrity" on an item |
| 6 | React UI → FastAPI Backend | POST /api/evidence/{id}/verify |
| 7 | FastAPI Backend → Evidence Store | Read file bytes |
| 8 | FastAPI Backend → Evidence Service | hashlib.sha256(file) |
| 9 | Evidence Service → FastAPI Backend | Recomputed 64-character hash |
| 10 | FastAPI Backend → FastAPI Backend | Compare recomputed hash with stored hash |
| 11 | FastAPI Backend → SQLite DB | UPDATE integrity_status, last_verified_at |
| 12 | FastAPI Backend → React UI | match = true, "Match: Integrity Confirmed" |
| 13 | React UI → Investigator | Green result with both hashes shown |

Alternate flows:
- alt [hash differs]: status set to TAMPERED, response "Mismatch: Evidence May Be Altered", UI shows red with the differing characters highlighted.
- alt [file missing]: "Mismatch: Evidence file missing from vault".

(Optional SQ-03b, evidence collection, FR-05: Investigator → UI: Collect New Evidence. UI → Backend: POST /api/evidence/upload. Backend → Evidence Service: sha256. Backend → Evidence Store: save file and preserved copy. Backend → SQLite: INSERT evidence_vault (code, size, hash). Backend → UI: evidence code and hash.)

### SQ-04 · UC-04 Get a report with recommendations (FR-04, FR-07)
Participants: IT / security manager (ST-03), React UI, FastAPI Backend, Auth/RBAC, Report Generator, SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | Manager → React UI | Open Investigation Reports, select an investigation |
| 2 | React UI → FastAPI Backend | GET /api/investigations/{id}/report |
| 3 | FastAPI Backend → Auth/RBAC | Verify role ∈ {admin, manager} |
| 4 | FastAPI Backend → SQLite DB | SELECT investigation, correlated events, cited evidence |
| 5 | SQLite DB → FastAPI Backend | Summary, timeline, flagged events, evidence hashes |
| 6 | FastAPI Backend → React UI | Report payload (summary, timeline, evidence, metrics, recommendations) |
| 7 | React UI → Manager | Report preview |
| 8 | Manager → React UI | Click "Export Investigation Report (PDF)" |
| 9 | React UI → Report Generator | Build PDF (header, summary, timeline table, evidence, metrics, recommendations) |
| 10 | Report Generator → Manager | INV-xxxx_investigation_report.pdf downloaded |

Alternate flows:
- alt [no analysis results]: the UI asks the user to run the analysis / upload logs first.
- alt [PDF generation fails]: show an error and allow a retry.

### SQ-05 · UC-05 Sign in with role-based access (FR-01, NFR-03)
Participants: User (ST-01 to ST-04), React UI, FastAPI Backend, Auth/RBAC, SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | User → React UI | Enter username and password |
| 2 | React UI → FastAPI Backend | POST /api/auth/login |
| 3 | FastAPI Backend → SQLite DB | SELECT user by username |
| 4 | FastAPI Backend → Auth/RBAC | Verify PBKDF2 password hash |
| 5 | Auth/RBAC → FastAPI Backend | Valid; issue signed token containing the role |
| 6 | FastAPI Backend → React UI | token + user (role) |
| 7 | React UI → React UI | Build navigation from the role (RBAC matrix) |
| 8 | React UI → User | Dashboard showing only permitted modules |
| 9 | User → React UI | Open a page outside their role |
| 10 | React UI → User | 403 Access Denied page (API also returns 403) |

Alternate flows:
- alt [wrong password]: 401 "Invalid username or password".
- alt [no / expired token]: redirect to the login page.

### SQ-06 · UC-06 Ask questions about an incident (FR-08)
Participants: IT / security manager (ST-03), React UI, FastAPI Backend, AI Assistant (RAG), SQLite DB
| # | From → To | Message |
|---|---|---|
| 1 | Manager → React UI | Type a question, e.g. "Summarise the brute-force attack" |
| 2 | React UI → FastAPI Backend | POST /api/assistant/chat {message} |
| 3 | FastAPI Backend → AI Assistant | answer(message) |
| 4 | AI Assistant → SQLite DB | Retrieve matching events, evidence hashes, investigation |
| 5 | SQLite DB → AI Assistant | Retrieved context |
| 6 | AI Assistant → AI Assistant | Generate grounded answer (Gemini in Phase 4; template stub now) |
| 7 | AI Assistant → FastAPI Backend | Answer + citations (log IDs, evidence codes) |
| 8 | FastAPI Backend → React UI | Response |
| 9 | React UI → Manager | Answer with citation chips |

Alternate flows:
- alt [nothing relevant retrieved]: say so instead of guessing, e.g. "No data-transfer events exist in the ingested logs."

---

## 3 · ACTIVITY DIAGRAMS

Notation: (Start) ●, [Action], <Decision?>, ⊗ (End). Swimlanes: User | System.

### AD-01 · Log ingestion and detection (UC-01, UC-02)
1. ● Start
2. [User] Open the Log Ingestion page
3. [User] Select a CSV/log file and source type
4. <System> Is the user authenticated with an analyst or admin role?
   - No → [System] Redirect to login / show 403 → ⊗ End
5. <System> Are all required columns present?
   - No → [System] Show "Missing required column(s)" → back to step 3
6. <System> Was this exact file (SHA-256) already ingested?
   - Yes → [System] Reject as duplicate → ⊗ End
7. [System] Parse and normalise rows (timestamps, status SUCCESS/FAILED); skip malformed rows
8. Fork (parallel):
   - [System] Apply Rule R-01 (5+ failed logins in 30 min, then success)
   - [System] Apply Rule R-02 (20+ failed attempts per IP in 10 min)
   - [System] Compute Isolation Forest anomaly score
9. Join
10. [System] Store log file record and events in SQLite
11. <System> Did R-01 or R-02 fire?
    - Yes → [System] Create investigation; for R-01, auto-preserve evidence with SHA-256
12. [System] Show success toast with record count and flagged count
13. ⊗ End

### AD-02 · Investigating suspicious activity (UC-02)
1. ● Start
2. [Analyst] Open Threat Detection
3. [System] Load flagged events and rule counts
4. <Analyst> Any flagged events?
   - No → [System] Show "No anomalies detected" → ⊗ End
5. [Analyst] Filter by IP, user, event type or status
6. [Analyst] Select a suspicious IP or user
7. [System] Correlate events by IP/user and through successful logins
8. [System] Build the chronological timeline
9. [Analyst] Review timeline and severity
10. <Analyst> Is it a real incident?
    - Yes → [Analyst] Hand over to investigator / manager (investigation stays Open)
    - No → [Analyst] Mark investigation Closed (false positive)
11. ⊗ End

### AD-03 · Evidence integrity verification (UC-03)
1. ● Start
2. [Investigator] Open Evidence Vault
3. [Investigator] Select an evidence item, click Verify Integrity
4. <System> Does the file exist in the vault?
   - No → [System] Report "Evidence file missing" and record the failed check → ⊗ End
5. [System] Recalculate SHA-256 of the file
6. <System> Recalculated hash = stored hash?
   - Yes → [System] Status = VERIFIED, show "Match: Integrity Confirmed" (green)
   - No → [System] Status = TAMPERED, show "Mismatch: Evidence May Be Altered" (red)
7. [System] Record verification time with the evidence metadata
8. ⊗ End

### AD-04 · Generate investigation report (UC-04)
1. ● Start
2. [Manager] Open Investigation Reports and select an incident
3. <System> Does the incident have analysis results?
   - No → [System] Ask to run analysis first → ⊗ End
4. [System] Compile summary, correlated timeline, flagged events, evidence hashes, metrics, recommendations
5. [Manager] Review the preview; optionally update the status
6. [Manager] Click Export PDF
7. <System> PDF generated successfully?
   - No → [System] Show error → back to step 6 (retry)
8. [Manager] Download the PDF
9. ⊗ End

### AD-05 · Sign in with role-based access (UC-05)
1. ● Start
2. [User] Enter username and password
3. <System> Are the credentials valid?
   - No → [System] Show "Invalid username or password" → back to step 2
4. [System] Issue a token and load the role
5. [System] Build navigation for the role (admin / analyst / investigator / manager)
6. [User] Open a module
7. <System> Is the module allowed for the role?
   - No → [System] Show 403 Access Denied → back to step 6
   - Yes → [System] Show the module
8. ⊗ End

### AD-06 · Ask the AI assistant (UC-06)
1. ● Start → 2. [Manager] Type a question → 3. [System] Retrieve related events, evidence and cases
4. <System> Was relevant context found?
   - No → [System] Say the data does not contain the answer
   - Yes → [System] Generate an answer with citations (log IDs, evidence codes)
5. [Manager] Read the answer / ask a follow-up → 6. ⊗ End

---

## 4 · ER DIAGRAM IN ERDPlus (https://erdplus.com → New Diagram → ER Diagram)

### Entities and attributes
Key attributes are underlined; optional attributes may be null.

**USER**
- **user_id** (key)
- username (unique)
- email (unique)
- password_hash
- role (admin / analyst / investigator / manager)

**LOG_FILE**
- **log_file_id** (key)
- filename
- source_type (System / Network / User)
- uploaded_at
- status
- sha256 (optional)
- record_count (derived attribute: dashed oval, counted from SECURITY_EVENT)

**SECURITY_EVENT**
- **event_id** (key)
- timestamp
- source_ip
- destination_ip (optional)
- username
- event_type
- status (SUCCESS / FAILED)
- is_anomalous
- anomaly_score
- detection_reason (optional)
- source_line (optional)

**EVIDENCE**
- **evidence_id** (key)
- evidence_code (unique)
- filename
- file_size
- sha256_hash
- collected_at
- integrity_status (VERIFIED / TAMPERED)
- last_verified_at (optional)

**INVESTIGATION**
- **investigation_id** (key)
- title
- severity (Critical / High / Medium / Low)
- status (Open / In Progress / Under Review / Closed)
- summary
- recommendations
- entity (optional)
- created_at

### Relationships (diamonds)
| Relationship | Between | Cardinality | Participation |
|---|---|---|---|
| UPLOADS | USER, LOG_FILE | 1 : N (one user uploads many log files) | USER optional, LOG_FILE mandatory |
| CONTAINS | LOG_FILE, SECURITY_EVENT | 1 : N | LOG_FILE optional, SECURITY_EVENT mandatory (every event belongs to one log file) |
| COLLECTS | USER, EVIDENCE | 1 : N | USER optional, EVIDENCE mandatory |
| CORRELATES | INVESTIGATION, SECURITY_EVENT | M : N | both optional |
| CITES | INVESTIGATION, EVIDENCE | M : N | both optional |

How this maps to the tables:
- UPLOADS is stored as `log_files.uploaded_by`.
- CONTAINS is the foreign key `security_events.log_file_id`.
- COLLECTS is stored as `evidence_vault.collected_by`.
- CORRELATES is resolved through `investigations.entity` (an IP or username).
- CITES is resolved through the evidence codes listed in `investigations.summary`.

In ERDPlus you can also use "Convert to Relational Schema" to produce the table view for the report.

---

## 5 · IMPLEMENTATION JOURNEY (WBS → Gantt → Kanban)

Schedule follows deck slide 6:
- W3: 26 Nov – 3 Dec
- W4: 3 – 10 Dec
- W5: 10 – 17 Dec
- W6: 17 – 24 Dec
- W7: 24 – 31 Dec
- W8: 31 Dec – 7 Jan

Status is as of 01 Dec 2026. Owners are a suggested split, so adjust them to who actually does each task.

| ID | Implementation module | Task / deliverable | Owner | Start | End | Kanban status |
|---|---|---|---|---|---|---|
| T01 | Authentication | Implement login API with PBKDF2 password hashing and signed tokens (FR-01) | Nandan D | 2026-11-26 | 2026-11-29 | Completed |
| T02 | Authentication | Role-based navigation and API route guards for 4 roles (FR-01, NFR-03) | Amogha V Raikar | 2026-11-27 | 2026-12-02 | Completed |
| T03 | Dashboard | React dashboard: KPI cards, severity chart, recent alerts | Amogha V Raikar | 2026-11-26 | 2026-12-03 | Completed |
| T04 | Backend setup | FastAPI project structure and SQLite schema (5 tables) | Nandan D | 2026-11-26 | 2026-11-30 | Completed |
| T05 | Log Ingestion | CSV/log upload with required-column validation and error messages (FR-02) | Nandan D | 2026-12-03 | 2026-12-06 | Testing |
| T06 | Log Ingestion | Convert Loghub OpenSSH/Linux logs, normalise and bulk-store events | Kushal K Chavan | 2026-12-04 | 2026-12-08 | Testing |
| T07 | Log Ingestion | Reject duplicate uploads using file SHA-256 | Kushal K Chavan | 2026-12-08 | 2026-12-10 | Testing |
| T08 | Threat Detection | Rule-based checks R-01 (5+ failures then success) and R-02 (brute-force campaign) (FR-03) | Nandan D | 2026-12-10 | 2026-12-13 | Testing |
| T09 | Threat Detection | Train Isolation Forest on log features and replace the mock scorer (FR-03) | Pannaga H N | 2026-12-10 | 2026-12-17 | To Do |
| T10 | Threat Detection | Threat Detection page with filters, scores and detection reasons | Amogha V Raikar | 2026-12-12 | 2026-12-17 | Testing |
| T11 | Forensics & Evidence | Evidence vault: collect files and generate SHA-256 on intake (FR-05) | Kushal K Chavan | 2026-12-17 | 2026-12-20 | Testing |
| T12 | Forensics & Evidence | Integrity verification, tamper detection and verification log (FR-06) | Kushal K Chavan | 2026-12-19 | 2026-12-24 | Testing |
| T13 | Investigation & Correlation | NetworkX IP–user correlation graph (FR-04) | Pannaga H N | 2026-12-24 | 2026-12-28 | To Do |
| T14 | Investigation & Correlation | Chronological incident timeline view (FR-04) | Amogha V Raikar | 2026-12-24 | 2026-12-31 | In Progress |
| T15 | AI Assistant | Gemini RAG assistant over logs and evidence with citations (FR-08, Could) | Pannaga H N | 2026-12-24 | 2026-12-31 | To Do |
| T16 | Reports | PDF investigation report: timeline, flagged events, recommendations (FR-07) | Kushal K Chavan | 2026-12-31 | 2027-01-03 | Testing |
| T17 | Testing | API tests with Pytest and Postman for all endpoints and roles | Nandan D | 2026-12-31 | 2027-01-04 | To Do |
| T18 | Testing | Performance test: 10,000-record log analysed within 30 s, 3 runs (NFR-01) | Nandan D | 2027-01-02 | 2027-01-04 | To Do |
| T19 | Testing | Measure accuracy, precision, recall, F1 and FPR on test datasets (NFR-02) | Pannaga H N | 2027-01-02 | 2027-01-06 | To Do |
| T20 | Demo & Report | Fix defects, prepare demo script and final project report | Nandan D | 2027-01-05 | 2027-01-07 | To Do |

Kanban totals:
- To Do: 7
- In Progress: 1
- Testing: 8
- Completed: 4

Why so many items are in "Testing": a working prototype of each exists, but its acceptance criteria from the requirements report have not been formally tested yet. Move each item to Completed when its acceptance test passes.

---

## Notes to mention to the guide
- **Dataset:** the deck lists CICIDS2017 / UNSW-NB15 / LANL. We implemented with the Loghub OpenSSH and Linux datasets (real authentication logs, CC-BY-4.0) because they contain exactly the login-success/failure fields that FR-03 needs. CICIDS2017 can still be used for Isolation Forest evaluation (T09, T19).
- **Requirement IDs in the app:** FR-07 = PDF report and FR-08 = AI assistant, as in the requirements report.
