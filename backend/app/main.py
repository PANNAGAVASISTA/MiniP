"""CyberGuard AI: FastAPI application (Phase 1 / Weeks 1-3 MVP)."""
import hashlib
import re
import shutil

from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import case, func, inspect, or_, select
from sqlalchemy.orm import Session

from . import assistant
from .database import Base, EVIDENCE_DIR, ORIGINALS_DIR, SessionLocal, engine, get_db
from .detection import LogValidationError, REQUIRED_COLUMNS, event_severity, parse_csv
from .models import ROLES, Evidence, Investigation, LogFile, SecurityEvent, User
from .security import create_token, get_current_user, hash_password, require_roles, verify_password
from .datasets import DATASETS, HOLDOUT, SOURCE, ensure_holdout_file, rel
from .seed import TAMPER_DEMO_PREFIX, ingest_rows, seed

ADMIN, ANALYST, INVESTIGATOR, MANAGER = ROLES
ALL = ROLES
REPORT_LIMIT, REPORT_FLAGGED_LIMIT = 150, 60
# SQL mirror of detection.event_severity()
SEVERITY_SQL = case(
    (SecurityEvent.detection_reason.like("%->%"), "Critical"),
    (SecurityEvent.anomaly_score >= 0.9, "Critical"),
    (SecurityEvent.anomaly_score >= 0.75, "High"),
    (SecurityEvent.detection_reason.like("%Rule R-0%"), "High"),
    (SecurityEvent.anomaly_score >= 0.6, "Medium"),
    else_="Low",
)
FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
    yield


app = FastAPI(title="CyberGuard AI API", version="0.3.0", lifespan=lifespan,
              description="Evidence-Driven Autonomous Cybersecurity Investigation & Digital Forensics Framework")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                   allow_methods=["*"], allow_headers=["*"])


# ---------- serializers ----------
def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "email": u.email, "role": u.role}


def event_out(e: SecurityEvent) -> dict:
    return {"id": e.id, "log_file_id": e.log_file_id, "timestamp": e.timestamp.isoformat(sep=" "),
            "source_ip": e.source_ip, "destination_ip": e.destination_ip, "username": e.username,
            "event_type": e.event_type, "status": e.status, "is_anomalous": e.is_anomalous,
            "anomaly_score": e.anomaly_score, "detection_reason": e.detection_reason, "source_line": e.source_line,
            "severity": event_severity(e.anomaly_score, e.detection_reason) if e.is_anomalous else None}


def logfile_out(f: LogFile) -> dict:
    return {"id": f.id, "filename": f.filename, "source_type": f.source_type, "uploaded_by": f.uploaded_by,
            "uploaded_at": f.uploaded_at.isoformat(sep=" "), "record_count": f.record_count, "status": f.status,
            "sha256": f.sha256}


def evidence_out(e: Evidence) -> dict:
    return {"id": e.id, "evidence_code": e.evidence_code, "filename": e.filename, "file_size": e.file_size,
            "sha256_hash": e.sha256_hash, "collected_by": e.collected_by,
            "collected_at": e.collected_at.isoformat(sep=" "), "integrity_status": e.integrity_status,
            "last_verified_at": e.last_verified_at.isoformat(sep=" ") if e.last_verified_at else None,
            "can_tamper": e.filename.startswith(TAMPER_DEMO_PREFIX),
            "can_restore": (ORIGINALS_DIR / e.filename).exists()}


def inv_out(i: Investigation) -> dict:
    return {"id": i.id, "case_code": f"INV-{i.id:04d}", "title": i.title, "severity": i.severity,
            "status": i.status, "summary": i.summary, "entity": i.entity,
            "recommendations": [r for r in i.recommendations.splitlines() if r.strip()],
            "created_at": i.created_at.isoformat(sep=" ")}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- auth ----------
class LoginIn(BaseModel):
    username: str
    password: str


@app.post("/api/auth/login", tags=["Auth"], summary="Authenticate and receive a bearer token")
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == body.username.strip()))
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid username or password")
    return {"token": create_token(user), "user": user_out(user)}


@app.get("/api/auth/me", tags=["Auth"], summary="Current session user")
def me(user: User = Depends(get_current_user)):
    return user_out(user)


# ---------- users (admin) ----------
class UserIn(BaseModel):
    username: str
    email: str
    password: str
    role: str


class RoleIn(BaseModel):
    role: str


@app.get("/api/users", tags=["Users"], summary="List users and roles")
def list_users(db: Session = Depends(get_db), _=Depends(require_roles(ADMIN))):
    return [user_out(u) for u in db.scalars(select(User).order_by(User.id))]


@app.post("/api/users", tags=["Users"], summary="Create a user")
def create_user(body: UserIn, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN))):
    if body.role not in ROLES:
        raise HTTPException(422, f"role must be one of {ROLES}")
    if db.scalar(select(User).where(or_(User.username == body.username, User.email == body.email))):
        raise HTTPException(409, "Username or email already exists")
    if len(body.password) < 8:
        raise HTTPException(422, "Password must be at least 8 characters")
    u = User(username=body.username.strip(), email=body.email.strip(), role=body.role,
             password_hash=hash_password(body.password))
    db.add(u)
    db.commit()
    return user_out(u)


@app.patch("/api/users/{user_id}/role", tags=["Users"], summary="Change a user's role")
def change_role(user_id: int, body: RoleIn, db: Session = Depends(get_db), me_: User = Depends(require_roles(ADMIN))):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if body.role not in ROLES:
        raise HTTPException(422, f"role must be one of {ROLES}")
    if u.id == me_.id and body.role != ADMIN:
        raise HTTPException(400, "You cannot remove your own admin role")
    u.role = body.role
    db.commit()
    return user_out(u)


@app.delete("/api/users/{user_id}", tags=["Users"], summary="Delete a user")
def delete_user(user_id: int, db: Session = Depends(get_db), me_: User = Depends(require_roles(ADMIN))):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == me_.id:
        raise HTTPException(400, "You cannot delete your own account")
    db.delete(u)
    db.commit()
    return {"deleted": user_id}


# ---------- dashboard ----------
@app.get("/api/dashboard/stats", tags=["Dashboard"], summary="KPIs, severity distribution, recent alerts")
def dashboard(db: Session = Depends(get_db), _=Depends(require_roles(*ALL))):
    E = SecurityEvent
    total = db.scalar(select(func.count(E.id))) or 0
    flagged_n = db.scalar(select(func.count(E.id)).where(E.is_anomalous.is_(True))) or 0
    sev = dict(db.execute(select(SEVERITY_SQL, func.count()).where(E.is_anomalous.is_(True)).group_by(SEVERITY_SQL)).all())
    # activity: daily buckets over the most recent 30 days that contain data
    last = db.scalar(select(func.max(E.timestamp)))
    activity = []
    if last:
        day = func.strftime("%Y-%m-%d", E.timestamp)
        rows = db.execute(select(day, func.count(), func.sum(case((E.is_anomalous.is_(True), 1), else_=0)))
                          .where(E.timestamp >= last - timedelta(days=30)).group_by(day).order_by(day)).all()
        activity = [{"bucket": d, "total": t, "anomalous": a or 0} for d, t, a in rows]
    recent = db.scalars(select(E).where(E.is_anomalous.is_(True)).order_by(E.timestamp.desc(), E.id.desc()).limit(8))
    evid = list(db.scalars(select(Evidence)))
    invs = list(db.scalars(select(Investigation)))
    return {
        "kpis": {
            "total_logs": total,
            "log_files": db.scalar(select(func.count(LogFile.id))),
            "flagged_anomalies": flagged_n,
            "verified_evidence": sum(e.integrity_status == "VERIFIED" for e in evid),
            "total_evidence": len(evid),
            "active_investigations": sum(i.status != "Closed" for i in invs),
            "total_investigations": len(invs),
        },
        "severity_distribution": [{"severity": s, "count": sev.get(s, 0)} for s in ("Critical", "High", "Medium", "Low")],
        "activity": activity,
        "activity_note": f"Daily events, 30 days up to {last:%Y-%m-%d}" if last else "",
        "recent_alerts": [event_out(e) for e in recent],
    }


# ---------- datasets ----------
def _file_info(p: Path) -> dict:
    return {"path": rel(p), "exists": p.exists(), "size": p.stat().st_size if p.exists() else 0}


@app.get("/api/datasets", tags=["Datasets"], summary="Real datasets in use: provenance, paths, sizes")
def datasets_info(db: Session = Depends(get_db), _=Depends(get_current_user)):
    out = []
    for d in DATASETS:
        lf = db.scalar(select(LogFile).where(LogFile.filename == d["processed"].name))
        out.append({"key": d["key"], "title": d["title"], "description": d["description"],
                    "source_type": d["source_type"], "year_note": d["year_note"],
                    "archive": _file_info(d["archive"]), "raw": _file_info(d["raw"]),
                    "processed": _file_info(d["processed"]), "events_loaded": lf.record_count if lf else 0})
    hold = ensure_holdout_file()
    return {"source": SOURCE, "datasets": out, "holdout": {**_file_info(hold), "window": list(HOLDOUT[1:])},
            "converter": "backend/tools/convert_loghub.py"}


# ---------- log ingestion ----------
@app.get("/api/logs/sample", tags=["Logs"], summary="Download the held-out real log excerpt (Loghub OpenSSH)")
def download_sample():
    path = ensure_holdout_file()
    return FileResponse(path, media_type="text/csv", filename=path.name)


@app.get("/api/logs/files", tags=["Logs"], summary="List ingested log files")
def list_logfiles(db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, ANALYST))):
    return [logfile_out(f) for f in db.scalars(select(LogFile).order_by(LogFile.uploaded_at.desc()))]


@app.post("/api/logs/upload", tags=["Logs"], summary="Upload, validate, parse and analyse a CSV log")
async def upload_log(file: UploadFile = File(...), source_type: str = Form("System"),
                     db: Session = Depends(get_db), user: User = Depends(require_roles(ADMIN, ANALYST))):
    if source_type not in ("System", "Network", "User"):
        raise HTTPException(422, "source_type must be System, Network or User")
    raw = await file.read()
    if len(raw) > 64 * 1024 * 1024:
        raise HTTPException(413, "File exceeds the 64 MB limit")
    digest = hashlib.sha256(raw).hexdigest()
    if (dup := db.scalar(select(LogFile).where(LogFile.sha256 == digest))):
        raise HTTPException(409, f"This exact file (SHA-256 {digest[:12]}...) was already ingested as log file "
                                 f"#{dup.id} '{dup.filename}' on {dup.uploaded_at:%Y-%m-%d %H:%M}. Duplicate rejected.")
    try:
        rows, row_errors = parse_csv(raw.decode("utf-8-sig", errors="replace"))
    except LogValidationError as e:
        raise HTTPException(422, str(e))
    lf = LogFile(filename=file.filename or "upload.csv", source_type=source_type, uploaded_by=user.username,
                 uploaded_at=datetime.now().replace(microsecond=0), status="PARSED", sha256=digest)
    db.add(lf)
    db.flush()
    incidents = ingest_rows(db, lf, rows)
    flagged = sum(r["is_anomalous"] for r in rows)
    created = []
    r01 = [i for i in incidents if i["rule"] == "R-01"]
    r02 = sorted((i for i in incidents if i["rule"] == "R-02"), key=lambda i: -i["failed_count"])
    for inc in r01 + r02[:2]:
        if inc["rule"] == "R-01":
            title = f"Brute Force Followed by Successful Login: '{inc['username']}' from {inc['source_ip']}"
            sev = "Critical"
            summary = (f"Rule R-01 fired on ingestion of {lf.filename}: {inc['failed_count']} failed logins for account "
                       f"'{inc['username']}' within 30 minutes, followed by a SUCCESSFUL login from {inc['source_ip']} "
                       f"at {inc['success_at']}. This may be a compromised account or a legitimate user mistyping a "
                       f"password; confirm with the account owner. Correlated log IDs: "
                       f"{', '.join(f'#{i}' for i in inc['event_ids'])}.")
            recs = (f"Contact the owner of '{inc['username']}' to confirm the login from {inc['source_ip']}\n"
                    f"If unconfirmed: lock '{inc['username']}', reset credentials and review its session activity\n"
                    "Preserve the authentication log extract in the Evidence Vault")
        else:
            title = f"Brute-Force Campaign from {inc['source_ip']}: {inc['failed_count']:,} failed logins"
            sev = "High"
            summary = (f"Rule R-02 fired on ingestion of {lf.filename}: {inc['failed_count']:,} failed authentication "
                       f"attempts from {inc['source_ip']} between {inc['first_seen']} and {inc['last_seen']} against "
                       f"{inc['distinct_usernames']} account names (top: "
                       f"{', '.join(f'{u} ({n})' for u, n in inc['top_usernames'])}). First and last flagged log IDs: "
                       f"#{inc['event_ids'][0]}, #{inc['event_ids'][-1]}.")
            recs = f"Block {inc['source_ip']} at the perimeter\nRate-limit SSH authentication attempts"
        if db.scalar(select(Investigation).where(Investigation.entity == inc["source_ip"],
                                                 Investigation.title == title, Investigation.status != "Closed")):
            continue  # an open case already tracks this
        if inc["rule"] == "R-01":
            ev = _preserve_incident_rows(db, inc, lf.filename, user.username)
            summary += f" Evidence auto-preserved: {ev.evidence_code} (SHA-256 {ev.sha256_hash[:16]}...)."
        inv = Investigation(title=title, severity=sev, status="Open", entity=inc["source_ip"],
                            created_at=datetime.now().replace(microsecond=0), summary=summary, recommendations=recs)
        db.add(inv)
        db.flush()
        created.append(inv_out(inv))
    db.commit()
    return {"log_file": logfile_out(lf), "inserted": len(rows), "flagged": flagged, "skipped_rows": row_errors[:20],
            "brute_force_incidents": [{k: v for k, v in i.items() if k != "top_usernames"} for i in r01],
            "campaigns": [{k: v for k, v in i.items()} for i in r02[:5]], "campaign_count": len(r02),
            "investigations_created": created}


def _next_evidence_code(db: Session) -> str:
    n = (db.scalar(select(func.count(Evidence.id))) or 0) + 1
    while db.scalar(select(Evidence.id).where(Evidence.evidence_code == f"EVD-{datetime.now().year}-{n:04d}")):
        n += 1
    return f"EVD-{datetime.now().year}-{n:04d}"


def _preserve_incident_rows(db: Session, inc: dict, source_file: str, collector: str) -> Evidence:
    """Write the exact ingested rows of an incident to the vault and hash them (chain of custody)."""
    events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(inc["event_ids"])).order_by(SecurityEvent.id)))
    lines = [f"# CyberGuard evidence extract | source file: {source_file} | rule: {inc['rule']}",
             "log_id,timestamp,source_ip,username,event_type,status,raw_source_line"]
    lines += [f"{e.id},{e.timestamp:%Y-%m-%d %H:%M:%S},{e.source_ip},{e.username},{e.event_type},{e.status},"
              f"{e.source_line or ''}" for e in events]
    data = ("\n".join(lines) + "\n").encode()
    code = _next_evidence_code(db)
    name = f"{code}_r01_{re.sub(r'[^A-Za-z0-9._-]', '_', inc['username'])}_{inc['source_ip']}.csv"
    EVIDENCE_DIR.mkdir(exist_ok=True)
    ORIGINALS_DIR.mkdir(exist_ok=True)
    (EVIDENCE_DIR / name).write_bytes(data)
    shutil.copyfile(EVIDENCE_DIR / name, ORIGINALS_DIR / name)
    now = datetime.now().replace(microsecond=0)
    ev = Evidence(evidence_code=code, filename=name, file_size=len(data), sha256_hash=hashlib.sha256(data).hexdigest(),
                  collected_by=collector, collected_at=now, integrity_status="VERIFIED", last_verified_at=now)
    db.add(ev)
    db.flush()
    return ev


# ---------- events / threat detection ----------
@app.get("/api/events", tags=["Threat Detection"], summary="Filterable list of parsed security events")
def list_events(q: str | None = None, event_type: str | None = None, status: str | None = None,
                anomalous_only: bool = False, log_file_id: int | None = None, limit: int = 100, offset: int = 0,
                db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, ANALYST, INVESTIGATOR))):
    stmt = select(SecurityEvent)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(SecurityEvent.source_ip.like(like), SecurityEvent.destination_ip.like(like),
                              SecurityEvent.username.like(like), SecurityEvent.detection_reason.like(like)))
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if status:
        stmt = stmt.where(SecurityEvent.status == status)
    if anomalous_only:
        stmt = stmt.where(SecurityEvent.is_anomalous.is_(True))
    if log_file_id:
        stmt = stmt.where(SecurityEvent.log_file_id == log_file_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(SecurityEvent.timestamp.desc()).offset(offset).limit(min(limit, 500)))
    types = sorted(db.scalars(select(SecurityEvent.event_type).distinct()))
    return {"total": total, "items": [event_out(e) for e in items], "event_types": types}


@app.get("/api/events/summary", tags=["Threat Detection"], summary="Detection counts by rule / model")
def events_summary(db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, ANALYST, INVESTIGATOR))):
    E = SecurityEvent
    cnt = lambda *w: db.scalar(select(func.count(E.id)).where(*w)) or 0  # noqa: E731
    return {"flagged": cnt(E.is_anomalous.is_(True)),
            "r01_compromises": cnt(E.detection_reason.like("%->%")),
            "r01_hits": cnt(E.detection_reason.like("%R-01%")),
            "r02_hits": cnt(E.detection_reason.like("%R-02%")),
            "r02_sources": db.scalar(select(func.count(func.distinct(E.source_ip))).where(E.detection_reason.like("%R-02%"))) or 0,
            "ml_hits": cnt(E.detection_reason.like("%IsolationForest%"))}


@app.get("/api/timeline/entities", tags=["Threat Detection"], summary="Entities (IP/user) ranked by anomaly count")
def timeline_entities(db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, ANALYST, INVESTIGATOR))):
    E = SecurityEvent
    out = []
    # accounts with a brute-force-then-success hit first: the most important pivots
    for u, ip in db.execute(select(E.username, E.source_ip).where(E.detection_reason.like("%->%")).distinct()).all():
        out += [{"entity": u, "kind": "user", "anomalies": None, "tag": "R-01"},
                {"entity": ip, "kind": "ip", "anomalies": None, "tag": "R-01"}]
    ips = db.execute(select(E.source_ip, func.count()).where(E.is_anomalous.is_(True)).group_by(E.source_ip)
                     .order_by(func.count().desc()).limit(10)).all()
    users = db.execute(select(E.username, func.count()).where(E.is_anomalous.is_(True), E.username.not_in(["-", "(empty)"]))
                       .group_by(E.username).order_by(func.count().desc()).limit(6)).all()
    out += [{"entity": k, "kind": "ip", "anomalies": v} for k, v in ips]
    out += [{"entity": k, "kind": "user", "anomalies": v} for k, v in users]
    seen, res = set(), []
    for o in out:
        if o["entity"] in seen:
            continue
        seen.add(o["entity"])
        if o["anomalies"] is None:
            o["anomalies"] = db.scalar(select(func.count(E.id)).where(E.is_anomalous.is_(True), or_(
                E.source_ip == o["entity"], E.username == o["entity"])))
        res.append(o)
    return res


TIMELINE_LIMIT = 300


@app.get("/api/timeline", tags=["Threat Detection"], summary="Chronological incident timeline correlated by IP/user")
def timeline(entity: str, flagged_only: bool = False, db: Session = Depends(get_db),
             _=Depends(require_roles(ADMIN, ANALYST, INVESTIGATOR))):
    E = SecurityEvent
    match = or_(E.source_ip == entity, E.destination_ip == entity, E.username == entity)
    base = select(E).where(match)
    if flagged_only:
        base = base.where(E.is_anomalous.is_(True))
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    direct = list(db.scalars(base.order_by(E.timestamp, E.id).limit(TIMELINE_LIMIT)))
    # Correlate through successful logins: IP -> accounts it logged into; account -> IPs it logged in from
    linked_users = sorted(set(db.scalars(select(E.username).where(E.source_ip == entity, E.status == "SUCCESS").distinct()))
                          - {entity, "-"})
    linked_ips = sorted(set(db.scalars(select(E.source_ip).where(E.username == entity, E.status == "SUCCESS").distinct()))
                        - {entity})[:12]
    pivot = []
    if linked_users:
        pivot = list(db.scalars(select(E).where(E.username.in_(linked_users), E.source_ip != entity)
                                .order_by(E.timestamp).limit(60)))
    ids = {e.id for e in direct}
    items = []
    for e in direct + [p for p in pivot if p.id not in ids]:
        d = event_out(e)
        d["link"] = ("ip" if entity in (e.source_ip, e.destination_ip) else "user") if e.id in ids else "pivot"
        items.append(d)
    items.sort(key=lambda d: (d["timestamp"], d["id"]))
    return {"entity": entity, "linked_users": linked_users, "linked_ips": linked_ips, "events": items,
            "total": total, "truncated": total > TIMELINE_LIMIT, "limit": TIMELINE_LIMIT}


# ---------- evidence vault ----------
@app.get("/api/evidence", tags=["Evidence Vault"], summary="List preserved evidence with SHA-256 hashes")
def list_evidence(db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, INVESTIGATOR))):
    return [evidence_out(e) for e in db.scalars(select(Evidence).order_by(Evidence.evidence_code))]


@app.post("/api/evidence/upload", tags=["Evidence Vault"], summary="Collect a new evidence file (hash on intake)")
async def upload_evidence(file: UploadFile = File(...), db: Session = Depends(get_db),
                          user: User = Depends(require_roles(ADMIN, INVESTIGATOR))):
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(413, "Evidence file exceeds the 25 MB demo limit")
    n = (db.scalar(select(func.count(Evidence.id))) or 0) + 1
    code = f"EVD-{datetime.now().year}-{n:04d}"
    while db.scalar(select(Evidence).where(Evidence.evidence_code == code)):
        n += 1
        code = f"EVD-{datetime.now().year}-{n:04d}"
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(file.filename or "evidence.bin").name)
    name = f"{code}_{safe}"
    EVIDENCE_DIR.mkdir(exist_ok=True)
    ORIGINALS_DIR.mkdir(exist_ok=True)
    (EVIDENCE_DIR / name).write_bytes(data)
    shutil.copyfile(EVIDENCE_DIR / name, ORIGINALS_DIR / name)
    now = datetime.now().replace(microsecond=0)
    ev = Evidence(evidence_code=code, filename=name, file_size=len(data), sha256_hash=hashlib.sha256(data).hexdigest(),
                  collected_by=user.username, collected_at=now, integrity_status="VERIFIED", last_verified_at=now)
    db.add(ev)
    db.commit()
    return evidence_out(ev)


@app.post("/api/evidence/{evidence_id}/verify", tags=["Evidence Vault"], summary="Recompute SHA-256 and compare")
def verify_evidence(evidence_id: int, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, INVESTIGATOR))):
    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    path = EVIDENCE_DIR / ev.filename
    computed = _sha256(path) if path.exists() else None
    match = computed == ev.sha256_hash
    ev.integrity_status = "VERIFIED" if match else "TAMPERED"
    ev.last_verified_at = datetime.now().replace(microsecond=0)
    db.commit()
    return {"evidence": evidence_out(ev), "match": match, "stored_hash": ev.sha256_hash,
            "computed_hash": computed, "message": "Match: Integrity Confirmed" if match else
            ("Mismatch: Evidence May Be Altered" if computed else "Mismatch: Evidence file missing from vault")}


@app.post("/api/evidence/{evidence_id}/tamper", tags=["Evidence Vault"], summary="DEMO: modify a sample file on disk")
def tamper_evidence(evidence_id: int, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, INVESTIGATOR))):
    ev = db.get(Evidence, evidence_id)
    if not ev or not ev.filename.startswith(TAMPER_DEMO_PREFIX):
        raise HTTPException(400, "Tamper simulation is only enabled for the designated demo evidence item")
    with (EVIDENCE_DIR / ev.filename).open("ab") as fh:
        fh.write(f"\n# injected by attacker at {datetime.now():%H:%M:%S}\n".encode())
    return {"tampered": ev.evidence_code, "message": "File modified on disk. Run Verify Integrity to detect it."}


@app.post("/api/evidence/{evidence_id}/restore", tags=["Evidence Vault"], summary="DEMO: restore the original file")
def restore_evidence(evidence_id: int, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, INVESTIGATOR))):
    ev = db.get(Evidence, evidence_id)
    if not ev or not (ORIGINALS_DIR / ev.filename).exists():
        raise HTTPException(404, "No preserved original for this item")
    shutil.copyfile(ORIGINALS_DIR / ev.filename, EVIDENCE_DIR / ev.filename)
    return {"restored": ev.evidence_code}


# ---------- investigations / reports ----------
class InvStatusIn(BaseModel):
    status: str


@app.get("/api/investigations", tags=["Investigations"], summary="List investigations")
def list_investigations(db: Session = Depends(get_db), _=Depends(require_roles(*ALL))):
    return [inv_out(i) for i in db.scalars(select(Investigation).order_by(Investigation.created_at.desc()))]


@app.patch("/api/investigations/{inv_id}", tags=["Investigations"], summary="Update investigation status")
def update_investigation(inv_id: int, body: InvStatusIn, db: Session = Depends(get_db),
                         _=Depends(require_roles(ADMIN, MANAGER))):
    inv = db.get(Investigation, inv_id)
    if not inv:
        raise HTTPException(404, "Investigation not found")
    if body.status not in ("Open", "In Progress", "Under Review", "Closed"):
        raise HTTPException(422, "Invalid status")
    inv.status = body.status
    db.commit()
    return inv_out(inv)


@app.get("/api/investigations/{inv_id}/report", tags=["Investigations"], summary="Full investigation report payload")
def investigation_report(inv_id: int, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, MANAGER))):
    inv = db.get(Investigation, inv_id)
    if not inv:
        raise HTTPException(404, "Investigation not found")
    E = SecurityEvent
    cited = {int(x) for x in re.findall(r"#(\d+)", inv.summary)}
    total = 0
    ids = set(cited)
    if inv.entity:
        match = or_(E.source_ip == inv.entity, E.username == inv.entity, E.destination_ip == inv.entity)
        total = db.scalar(select(func.count(E.id)).where(match)) or 0
        ids |= set(db.scalars(select(E.id).where(match).order_by(E.timestamp).limit(REPORT_LIMIT)))
        ids |= set(db.scalars(select(E.id).where(match, E.status == "SUCCESS").limit(20)))
    events = list(db.scalars(select(E).where(E.id.in_(ids)).order_by(E.timestamp, E.id)))
    flagged = [e for e in events if e.is_anomalous]
    codes = set(re.findall(r"EVD-\d{4}-\d{4}", inv.summary))
    evidence = list(db.scalars(select(Evidence).where(Evidence.evidence_code.in_(codes))))
    return {
        "investigation": inv_out(inv),
        "timeline": [event_out(e) for e in events],
        "timeline_total": max(total, len(events)),
        "flagged_events": [event_out(e) for e in flagged[:REPORT_FLAGGED_LIMIT]],
        "flagged_total": len(flagged),
        "evidence": [evidence_out(e) for e in evidence],
        "metrics": {"accuracy": None, "precision": None, "recall": None, "f1": None, "fpr": None,
                    "note": "Placeholder: computed against labelled ground truth once the Isolation Forest "
                            "model is trained (Phase 3)."},
        "generated_at": datetime.now().replace(microsecond=0).isoformat(sep=" "),
    }


# ---------- AI assistant ----------
class ChatIn(BaseModel):
    message: str


@app.post("/api/assistant/chat", tags=["AI Assistant"], summary="Ask the (mock) RAG investigation assistant")
def chat(body: ChatIn, db: Session = Depends(get_db), _=Depends(require_roles(ADMIN, MANAGER))):
    if not body.message.strip():
        raise HTTPException(422, "Message is empty")
    return assistant.answer(db, body.message)


# ---------- blueprint ----------
@app.get("/api/blueprint", tags=["System"], summary="Live ER schema + REST endpoint catalogue")
def blueprint(_=Depends(get_current_user)):
    insp = inspect(engine)
    tables = []
    for t in Base.metadata.sorted_tables:
        fks = {fk["constrained_columns"][0]: f"{fk['referred_table']}.{fk['referred_columns'][0]}"
               for fk in insp.get_foreign_keys(t.name)}
        tables.append({"name": t.name, "columns": [
            {"name": c.name, "type": str(c.type), "pk": c.primary_key, "fk": fks.get(c.name),
             "nullable": c.nullable} for c in t.columns]})
    endpoints = [{"method": sorted(r.methods - {"HEAD", "OPTIONS"})[0], "path": r.path, "summary": r.summary or r.name,
                  "tag": (r.tags or ["Other"])[0]} for r in app.routes if isinstance(r, APIRoute)]
    return {"tables": tables, "endpoints": endpoints, "required_log_columns": REQUIRED_COLUMNS}


@app.get("/api/health", tags=["System"], summary="Health check")
def health():
    return {"status": "ok", "mode": "Local Single-Instance Mode", "time": datetime.now().isoformat(timespec="seconds")}


# ---------- serve built frontend (optional single-process demo) ----------
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "Not found")
        target = FRONTEND_DIST / full_path
        return FileResponse(target if full_path and target.is_file() else FRONTEND_DIST / "index.html")
