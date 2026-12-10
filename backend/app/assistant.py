"""Mock RAG investigation assistant.

Phase-1 stand-in for the Gemini RAG pipeline: real *retrieval* against SQLite (log events,
evidence hashes, investigations) with templated answer generation that cites the retrieved
record IDs and SHA-256 digests. Uses SQL aggregates so it scales to the full real dataset.
"""
import re

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .detection import event_severity
from .models import Evidence, Investigation, SecurityEvent as E

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EVD_RE = re.compile(r"EVD-\d{4}-\d{4}")
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
MODEL_LABEL = "mock-rag-v0 (Gemini RAG stub, Phase 1)"


def _log_cite(e: E) -> dict:
    src = f" (raw line {e.source_line})" if e.source_line else ""
    return {"kind": "log", "ref": f"#{e.id}",
            "detail": f"{e.timestamp:%Y-%m-%d %H:%M:%S} {e.event_type} {e.status} {e.username}@{e.source_ip}{src}"}


def _ev_cite(ev: Evidence) -> dict:
    return {"kind": "evidence", "ref": ev.evidence_code, "detail": ev.sha256_hash}


def _line(e: E, note: str = "") -> str:
    reason = (e.detection_reason or "").split(" | ")[0]
    raw = f", raw line {e.source_line}" if e.source_line else ""
    return (f"- Log #{e.id} ({e.timestamp:%Y-%m-%d %H:%M:%S}{raw}): {e.event_type} {e.status} as `{e.username}` "
            f"from `{e.source_ip}`, score {e.anomaly_score:.2f}. {note or reason}")


def _entity_answer(db: Session, entity: str) -> tuple[str, list[dict]]:
    match = or_(E.source_ip == entity, E.username == entity, E.destination_ip == entity)
    total = db.scalar(select(func.count(E.id)).where(match)) or 0
    if not total:
        return f"I found no stored log records for `{entity}`.", []
    flagged = db.scalar(select(func.count(E.id)).where(match, E.is_anomalous.is_(True))) or 0
    first, last = db.execute(select(func.min(E.timestamp), func.max(E.timestamp)).where(match)).one()
    types = db.execute(select(E.event_type, E.status, func.count()).where(match)
                       .group_by(E.event_type, E.status).order_by(func.count().desc()).limit(6)).all()
    is_ip = bool(IP_RE.fullmatch(entity))
    other_col = E.username if is_ip else E.source_ip
    others = db.execute(select(other_col, func.count()).where(match).group_by(other_col)
                        .order_by(func.count().desc()).limit(6)).all()
    lines = [f"**Retrieved {total:,} log records for `{entity}`** ({flagged:,} flagged as anomalous), "
             f"spanning {first:%Y-%m-%d %H:%M} to {last:%Y-%m-%d %H:%M}.", "",
             "- Event mix: " + ", ".join(f"{t} {s} ({n:,})" for t, s, n in types),
             ("- Account names tried: " if is_ip else "- Source IPs seen: ")
             + ", ".join(f"`{o}` ({n:,})" for o, n in others)]
    cites = []
    successes = list(db.scalars(select(E).where(match, E.status == "SUCCESS").order_by(E.timestamp).limit(5)))
    compromise = list(db.scalars(select(E).where(match, E.detection_reason.like("%->%")).order_by(E.timestamp)))
    if compromise:
        lines += ["", "**Rule R-01 (brute force followed by success):**"]
        for c in compromise[:3]:
            streak = list(db.scalars(select(E).where(E.username == c.username, E.status == "FAILED",
                                                     E.detection_reason.like("%R-01%"), E.timestamp <= c.timestamp)
                                     .order_by(E.timestamp.desc()).limit(10)))[::-1]
            if streak:
                lines.append(f"- Logs #{streak[0].id}-#{streak[-1].id}: {len(streak)} failed logins for "
                             f"`{c.username}` from {streak[0].timestamp:%H:%M:%S} to {streak[-1].timestamp:%H:%M:%S}")
                cites += [_log_cite(s) for s in streak]
            lines.append(_line(c, "SUCCESSFUL login immediately after the failure streak."))
            cites.append(_log_cite(c))
    elif successes:
        lines += ["", f"**Successful logins ({len(successes)} shown):**"] + [_line(s, "") for s in successes]
        cites += [_log_cite(s) for s in successes]
    else:
        lines += ["", "**No successful authentication** was recorded for this entity."]
    top = list(db.scalars(select(E).where(match, E.is_anomalous.is_(True)).order_by(E.anomaly_score.desc()).limit(3)))
    if top:
        lines += ["", "**Highest-scoring flagged events:**"] + [_line(e) for e in top]
        cites += [_log_cite(e) for e in top]
        worst = compromise[0] if compromise else top[0]
        lines += ["", f"**Assessed severity:** {event_severity(worst.anomaly_score, worst.detection_reason)}"
                      f" (driven by log #{worst.id})."]
    inv = db.scalar(select(Investigation).where(or_(Investigation.entity == entity, Investigation.title.contains(entity)))
                    .order_by(Investigation.id.desc()))
    if inv:
        lines += ["", f"**Linked case:** INV-{inv.id:04d} \"{inv.title}\" ({inv.severity}, {inv.status})."]
        codes = sorted(set(EVD_RE.findall(inv.summary)))
        for ev in db.scalars(select(Evidence).where(Evidence.evidence_code.in_(codes))):
            lines.append(f"- Evidence {ev.evidence_code} `{ev.filename}` SHA-256 `{ev.sha256_hash}` ({ev.integrity_status})")
            cites.append(_ev_cite(ev))
        recs = [r for r in inv.recommendations.splitlines() if r.strip()]
        if recs:
            lines += ["", "**Recommended actions:**"] + [f"- {r}" for r in recs]
    return "\n".join(lines), cites


def _evidence_answer(db: Session) -> tuple[str, list[dict]]:
    items = list(db.scalars(select(Evidence).order_by(Evidence.evidence_code)))
    tampered = [e for e in items if e.integrity_status != "VERIFIED"]
    lines = [f"**Evidence vault holds {len(items)} items.** "
             + (f"{len(tampered)} item(s) currently FAIL integrity checks." if tampered
                else "All items passed their last SHA-256 verification."), ""]
    for ev in items:
        lines.append(f"- {ev.evidence_code} `{ev.filename}` ({ev.integrity_status})  \n  SHA-256 `{ev.sha256_hash}`")
    lines += ["", "Chain of custody: each hash was computed with `hashlib.sha256` at collection time and is "
                  "recomputed on demand via `POST /api/evidence/{id}/verify`."]
    return "\n".join(lines), [_ev_cite(e) for e in items]


def _recommend_answer(db: Session) -> tuple[str, list[dict]]:
    invs = sorted((i for i in db.scalars(select(Investigation)) if i.status != "Closed"),
                  key=lambda i: SEV_ORDER.get(i.severity, 9))
    lines = [f"**{len(invs)} open investigations, prioritised by severity:**", ""]
    for inv in invs:
        lines.append(f"**INV-{inv.id:04d} ({inv.severity}): {inv.title}**")
        lines += [f"- {r}" for r in inv.recommendations.splitlines() if r.strip()]
        lines.append("")
    return "\n".join(lines).strip(), []


def _overview(db: Session) -> tuple[str, list[dict]]:
    total = db.scalar(select(func.count(E.id))) or 0
    flagged = db.scalar(select(func.count(E.id)).where(E.is_anomalous.is_(True))) or 0
    ips = db.execute(select(E.source_ip, func.count()).where(E.is_anomalous.is_(True)).group_by(E.source_ip)
                     .order_by(func.count().desc()).limit(5)).all()
    users = db.execute(select(E.username, func.count()).where(E.status == "FAILED", E.username.not_in(["-", "(empty)"]))
                       .group_by(E.username).order_by(func.count().desc()).limit(5)).all()
    succ = db.scalar(select(func.count(E.id)).where(E.status == "SUCCESS", E.event_type == "LOGIN")) or 0
    n_inv = db.scalar(select(func.count(Investigation.id))) or 0
    comp = list(db.scalars(select(E).where(E.detection_reason.like("%->%")).limit(3)))
    lines = [f"**Environment overview:** {total:,} real log records parsed, {flagged:,} flagged, "
             f"{succ:,} successful logins, {n_inv} investigations on record.", "",
             "**Most active flagged source IPs:**"]
    lines += [f"- `{ip}`: {n:,} flagged events" for ip, n in ips]
    lines += ["", "**Most targeted account names (failed attempts):**"]
    lines += [f"- `{u}`: {n:,}" for u, n in users]
    if comp:
        lines += ["", "**Brute force followed by success (R-01):**"] + [_line(c) for c in comp]
    lines += ["", f"Try: *\"Summarise the brute-force attack\"*, *\"Investigate {ips[0][0] if ips else 'an IP'}\"*, "
                  "*\"Which IPs probed the server?\"*, *\"Verify the evidence hashes\"*."]
    return "\n".join(lines), [_log_cite(c) for c in comp]


def answer(db: Session, message: str) -> dict:
    msg = message.lower()
    entity = next(iter(IP_RE.findall(message)), None)
    if not entity and (m := re.search(r"\b(?:user|account|username)\s+['\"`]?([\w.\-]+)", message, re.I)):
        if db.scalar(select(E.id).where(E.username == m.group(1)).limit(1)):
            entity = m.group(1)
    if not entity:
        # Only real accounts (ones with a successful login) are matched from free text; attackers tried
        # thousands of dictionary words as usernames, so matching any username would hijack ordinary words.
        real_accounts = set(db.scalars(select(E.username).where(E.status == "SUCCESS", E.username != "-").distinct()))
        entity = next((t for t in re.findall(r"[\w.\-]+", msg) if t in real_accounts), None)
    if not entity:
        if any(k in msg for k in ("brute", "password", "failed login", "credential", "compromis")):
            hit = db.scalar(select(E).where(E.detection_reason.like("%->%")).order_by(E.timestamp.desc()))
            if hit:
                entity = hit.username
            else:
                top = db.execute(select(E.source_ip, func.count()).where(E.detection_reason.like("%R-02%"))
                                 .group_by(E.source_ip).order_by(func.count().desc()).limit(1)).first()
                entity = top[0] if top else None
        elif any(k in msg for k in ("scan", "probe", "recon", "break-in", "break in")):
            top = db.execute(select(E.source_ip, func.count()).where(E.event_type.in_(["SCAN_PROBE", "POSSIBLE_BREAK_IN"]))
                             .group_by(E.source_ip).order_by(func.count().desc()).limit(1)).first()
            entity = top[0] if top else None
        elif any(k in msg for k in ("exfil", "data transfer", "data_transfer")):
            n = db.scalar(select(func.count(E.id)).where(E.event_type == "DATA_TRANSFER")) or 0
            if not n:
                return {"answer": "**No data-transfer events exist in the ingested logs.** The loaded datasets are "
                                  "authentication and connection logs (sshd, PAM, ftpd), which record logins but not "
                                  "file or network transfer volumes, so exfiltration cannot be confirmed or ruled out "
                                  "from this evidence. Network flow or proxy logs would be needed.",
                        "citations": [], "retrieved": 0, "model": MODEL_LABEL}
    if entity:
        text, cites = _entity_answer(db, entity)
    elif any(k in msg for k in ("evidence", "hash", "integrity", "sha", "custody", "tamper")):
        text, cites = _evidence_answer(db)
    elif any(k in msg for k in ("recommend", "mitigat", "next step", "should we", "remediat", "action")):
        text, cites = _recommend_answer(db)
    else:
        text, cites = _overview(db)
    uniq = list({c["ref"]: c for c in cites}.values())
    return {"answer": text, "citations": uniq[:40], "retrieved": len(uniq), "model": MODEL_LABEL}
