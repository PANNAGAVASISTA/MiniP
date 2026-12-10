"""First-start import of the real Loghub datasets, evidence and data-derived investigations.

Nothing here is synthetic: events come from datasets/processed/*.csv (converted from the raw
Loghub logs by tools/convert_loghub.py), evidence items are the original archives and verbatim
raw-log extracts, and investigation text is computed from detection results.
Only the four application login accounts are created by hand.
"""
import hashlib
import re
import shutil
from collections import Counter
from datetime import datetime

from sqlalchemy import func, insert, or_, select
from sqlalchemy.orm import Session

from .database import EVIDENCE_DIR, ORIGINALS_DIR
from .datasets import DATASETS, HOLDOUT, ensure_holdout_file
from .detection import analyze, parse_csv
from .models import Evidence, Investigation, LogFile, SecurityEvent, User
from .security import hash_password

DEMO_PASSWORD = "CyberGuard@123"
DEMO_USERS = [
    ("admin", "admin@cyberguard.local", "admin"),
    ("analyst", "analyst@cyberguard.local", "analyst"),
    ("investigator", "investigator@cyberguard.local", "investigator"),
    ("manager", "manager@cyberguard.local", "manager"),
]
TAMPER_DEMO_PREFIX = "linux_sshd_bruteforce_extract"  # the one evidence item with the tamper demo enabled
_COLS = ("timestamp", "source_ip", "destination_ip", "username", "event_type", "status",
         "is_anomalous", "anomaly_score", "detection_reason", "source_line")


def ingest_rows(db: Session, log_file: LogFile, rows: list[dict]) -> list[dict]:
    """Run detection and bulk-insert rows. Returns incidents with real event IDs."""
    incidents = analyze(rows)
    start = (db.scalar(select(func.max(SecurityEvent.id))) or 0) + 1
    payload = [{"id": start + i, "log_file_id": log_file.id, **{c: r.get(c) for c in _COLS}} for i, r in enumerate(rows)]
    for k in range(0, len(payload), 20_000):
        db.execute(insert(SecurityEvent), payload[k:k + 20_000])
    for inc in incidents:
        inc["event_ids"] = [start + i for i in inc.pop("row_indices")]
    log_file.record_count = len(rows)
    return incidents


def correlated_ids(db: Session, entity: str, anomalous_only: bool = True, limit: int | None = None) -> list[int]:
    q = select(SecurityEvent.id).where(or_(SecurityEvent.source_ip == entity, SecurityEvent.username == entity,
                                           SecurityEvent.destination_ip == entity))
    if anomalous_only:
        q = q.where(SecurityEvent.is_anomalous.is_(True))
    q = q.order_by(SecurityEvent.timestamp)
    return list(db.scalars(q.limit(limit) if limit else q))


def _preserve(src_name: str, data: bytes) -> tuple[int, str]:
    EVIDENCE_DIR.mkdir(exist_ok=True)
    ORIGINALS_DIR.mkdir(exist_ok=True)
    (EVIDENCE_DIR / src_name).write_bytes(data)
    shutil.copyfile(EVIDENCE_DIR / src_name, ORIGINALS_DIR / src_name)
    return len(data), hashlib.sha256(data).hexdigest()


def _raw_extract(path, pattern: str, limit: int) -> bytes:
    rx = re.compile(pattern)
    out = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if rx.search(line):
                out.append(f"{n:>7}: {line.rstrip()}")
                if len(out) >= limit:
                    break
    return ("\n".join(out) + "\n").encode()


def _ip_rx(ip: str) -> str:
    return rf"(?<![\d.]){re.escape(ip)}(?![\d])"


def seed(db: Session) -> None:
    if db.scalar(select(User.id).limit(1)):
        return
    now = datetime.now().replace(microsecond=0)
    print("[seed] importing real Loghub datasets (first start only, ~30-60 s)...", flush=True)
    for username, email, role in DEMO_USERS:
        db.add(User(username=username, email=email, role=role, password_hash=hash_password(DEMO_PASSWORD)))

    campaigns: dict[str, list[dict]] = {}
    for ds in DATASETS:
        text = ds["processed"].read_text(encoding="utf-8")
        rows, errors = parse_csv(text)
        if ds["key"] == HOLDOUT[0]:
            lo, hi = datetime.fromisoformat(HOLDOUT[1]), datetime.fromisoformat(HOLDOUT[2])
            rows = [r for r in rows if not (lo <= r["timestamp"] < hi)]
        lf = LogFile(filename=ds["processed"].name, source_type=ds["source_type"], uploaded_by="dataset-import",
                     uploaded_at=now, status="PARSED", sha256=hashlib.sha256(text.encode()).hexdigest())
        db.add(lf)
        db.flush()
        incidents = ingest_rows(db, lf, rows)
        campaigns[ds["key"]] = sorted((i for i in incidents if i["rule"] == "R-02"), key=lambda i: -i["failed_count"])
        print(f"[seed]   {ds['processed'].name}: {len(rows):,} events, {len(incidents)} incidents, "
              f"{len(errors)} rows skipped", flush=True)
    db.flush()
    ensure_holdout_file()

    ssh, linux = DATASETS[0], DATASETS[1]
    top_ssh, top_linux = campaigns["openssh"][:3], campaigns["linux"][:1]

    # Evidence vault: original archives + verbatim raw-log extracts (with raw line numbers)
    items = [(ssh["archive"].name, ssh["archive"].read_bytes()), (linux["archive"].name, linux["archive"].read_bytes())]
    if top_ssh:
        ip = top_ssh[0]["source_ip"]
        items.append((f"ssh_campaign_extract_{ip}.log", _raw_extract(ssh["raw"], _ip_rx(ip), 2000)))
    items.append(("ssh_2015-12-20_curi_login_extract.log",
                  _raw_extract(ssh["raw"], r"^Dec 20 17:2[0-9].*(curi|123\.255\.103\.142|ip-123-255-103-142)", 200)))
    if top_linux:
        ip = top_linux[0]["source_ip"]
        items.append((f"{TAMPER_DEMO_PREFIX}_{ip}.log", _raw_extract(linux["raw"], _ip_rx(ip), 500)))
    codes = {}
    for n, (name, data) in enumerate(items, start=1):
        size, digest = _preserve(name, data)
        code = f"EVD-{now.year}-{n:04d}"
        codes[name] = code
        db.add(Evidence(evidence_code=code, filename=name, file_size=size, sha256_hash=digest,
                        collected_by="investigator", collected_at=now, integrity_status="VERIFIED", last_verified_at=now))

    # Investigations derived from detected R-02 campaigns
    statuses = ["In Progress", "Open", "Under Review"]
    for k, c in enumerate(top_ssh):
        _campaign_case(db, c, "SSH", statuses[k],
                       [codes.get(f"ssh_campaign_extract_{c['source_ip']}.log"), codes.get(ssh["archive"].name)])
    for c in top_linux:
        _campaign_case(db, c, "Linux sshd", "Closed",
                       [codes.get(f"{TAMPER_DEMO_PREFIX}_{c['source_ip']}.log"), codes.get(linux["archive"].name)])
    db.commit()
    print("[seed] done.", flush=True)


def _campaign_case(db: Session, c: dict, label: str, status: str, evidence_codes: list) -> Investigation:
    ip = c["source_ip"]
    successes = db.scalar(select(func.count(SecurityEvent.id)).where(
        SecurityEvent.source_ip == ip, SecurityEvent.status == "SUCCESS")) or 0
    types = Counter(dict(db.execute(select(SecurityEvent.event_type, func.count()).where(
        SecurityEvent.source_ip == ip).group_by(SecurityEvent.event_type)).all()))
    users = ", ".join(f"{u} ({n:,})" for u, n in c["top_usernames"])
    ev = [e for e in evidence_codes if e]
    inv = Investigation(
        title=f"{label} Brute-Force Campaign from {ip}: {c['failed_count']:,} failed logins",
        severity="Critical" if successes else "High", status=status, entity=ip,
        created_at=datetime.fromisoformat(c["last_seen"]),
        summary=(f"Rule R-02 detected a sustained password-guessing campaign from {ip} between {c['first_seen']} and "
                 f"{c['last_seen']}: {c['failed_count']:,} failed authentication attempts against "
                 f"{c['distinct_usernames']:,} distinct account names (most targeted: {users}). "
                 f"{c['flagged_count']:,} attempts exceeded the 20-per-10-minute threshold. "
                 + (f"WARNING: {successes} successful login(s) from this IP were observed. " if successes else
                    "No successful authentication from this IP was observed. ")
                 + f"Event mix: {', '.join(f'{t} {n:,}' for t, n in types.most_common(4))}. "
                 f"First and last flagged log IDs: #{c['event_ids'][0]}, #{c['event_ids'][-1]}. "
                 + (f"Evidence preserved: {', '.join(ev)}." if ev else "")),
        recommendations=f"Block {ip} at the perimeter firewall / add to fail2ban\n"
                        "Disable SSH password authentication for root (PermitRootLogin no) and require keys\n"
                        "Enforce account lockout or rate limiting after 5 failed attempts\n"
                        "Report the source to its ISP abuse contact with the preserved log extract")
    db.add(inv)
    return inv
