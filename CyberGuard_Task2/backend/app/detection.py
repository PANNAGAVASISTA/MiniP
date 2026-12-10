"""CSV log parsing, rule-based detection, and a *mocked* Isolation Forest scorer.

Rules (deterministic, explainable):
  R-01  Brute force -> compromise: >= 5 failed auth attempts for one account within 30 min,
        followed by a SUCCESS for that account.
  R-02  Brute-force campaign: >= 20 failed auth attempts from one source IP within 10 min.

Phase-1 note: the anomaly score is a deterministic feature-weighted heuristic that imitates the
output range of sklearn's IsolationForest (burst rate, per-IP failure volume, invalid-user and
reconnaissance events, success-after-failure, rarity, off-hours). It is replaced by the trained
model in a later phase.
"""
import csv
import hashlib
import io
import ipaddress
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

REQUIRED_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status"]
OPTIONAL_COLUMNS = ["destination_ip", "source_line"]
AUTH_KEYWORDS = ("LOGIN", "AUTH", "SSH", "RDP", "LOGON")
RECON_TYPES = {"POSSIBLE_BREAK_IN", "SCAN_PROBE", "MAX_AUTH_EXCEEDED", "PORT_SCAN", "FIREWALL_BLOCK"}
INVALID_USER_TYPES = {"INVALID_USER", "LOGIN_INVALID_USER"}
R01_THRESHOLD, R01_WINDOW = 5, timedelta(minutes=30)
R02_THRESHOLD, R02_WINDOW = 20, timedelta(minutes=10)
BURST_WINDOW = timedelta(seconds=60)
ANOMALY_THRESHOLD = 0.6
_TS_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M")


class LogValidationError(ValueError):
    pass


def _parse_ts(raw: str) -> datetime:
    raw = raw.strip().replace("Z", "")
    try:
        return datetime.fromisoformat(raw).replace(tzinfo=None)
    except ValueError:
        pass
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp '{raw}'")


def _norm_status(raw: str) -> str:
    s = raw.strip().upper()
    if s in ("SUCCESS", "SUCCEEDED", "OK", "ALLOW", "ALLOWED", "PASS", "ACCEPTED"):
        return "SUCCESS"
    if s in ("FAILED", "FAIL", "FAILURE", "DENY", "DENIED", "BLOCKED", "ERROR"):
        return "FAILED"
    raise ValueError(f"status must be SUCCESS or FAILED, got '{raw}'")


def parse_csv(text: str) -> tuple[list[dict], list[str]]:
    """Validate header + parse rows. Returns (rows, row_errors). Raises on missing columns."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise LogValidationError("File is empty or has no header row.")
    reader.fieldnames = [h.strip().lower() for h in reader.fieldnames]
    missing = [c for c in REQUIRED_COLUMNS if c not in reader.fieldnames]
    if missing:
        raise LogValidationError(
            f"Missing required column(s): {', '.join(missing)}. Expected: {', '.join(REQUIRED_COLUMNS)}")
    rows, errors = [], []
    for line_no, rec in enumerate(reader, start=2):
        if not any((v or "").strip() for v in rec.values() if isinstance(v, str)):
            continue
        try:
            ip = (rec["source_ip"] or "").strip()
            ipaddress.ip_address(ip)
            sl = (rec.get("source_line") or "").strip()
            rows.append({
                "timestamp": _parse_ts(rec["timestamp"] or ""),
                "source_ip": ip,
                "destination_ip": (rec.get("destination_ip") or "").strip() or None,
                "username": (rec["username"] or "").strip() or "-",
                "event_type": (rec["event_type"] or "").strip().upper().replace(" ", "_") or "UNKNOWN",
                "status": _norm_status(rec["status"] or ""),
                "source_line": int(sl) if sl.isdigit() else None,
            })
        except ValueError as e:
            errors.append(f"Line {line_no}: {e}")
    if not rows:
        raise LogValidationError("No valid rows found. " + ("; ".join(errors[:3]) if errors else ""))
    return rows, errors


def _jitter(row: dict) -> float:
    h = hashlib.md5(f"{row['timestamp']}{row['source_ip']}{row['event_type']}{row['username']}".encode()).digest()
    return (h[0] / 255 - 0.5) * 0.08


def _is_auth(etype: str) -> bool:
    return any(k in etype for k in AUTH_KEYWORDS)


def analyze(rows: list[dict]) -> list[dict]:
    """Annotate rows in place with is_anomalous / anomaly_score / detection_reason.
    Returns incidents: R-01 compromises and R-02 campaigns (one per source IP)."""
    rows.sort(key=lambda r: r["timestamp"])
    total = max(len(rows), 1)
    reasons: dict[int, list[str]] = defaultdict(list)
    incidents: list[dict] = []
    type_freq = Counter(r["event_type"] for r in rows)
    fails_by_ip = Counter(r["source_ip"] for r in rows if r["status"] == "FAILED")

    # R-01: per-account failure streak (30-min window) followed by success
    streak: dict[str, deque] = defaultdict(deque)
    for i, r in enumerate(rows):
        if not _is_auth(r["event_type"]):
            continue
        q = streak[r["username"]]
        while q and r["timestamp"] - rows[q[0]]["timestamp"] > R01_WINDOW:
            q.popleft()
        if r["status"] == "FAILED":
            q.append(i)
        else:
            fails = list(q)
            q.clear()
            if len(fails) >= R01_THRESHOLD:
                for j in fails:
                    reasons[j].append(f"Rule R-01 Brute Force: failed attempt in {len(fails)}-attempt streak")
                reasons[i].append(f"Rule R-01 Brute Force: {len(fails)} failed logins -> SUCCESS")
                incidents.append({"rule": "R-01", "username": r["username"], "source_ip": r["source_ip"],
                                  "failed_count": len(fails), "success_at": r["timestamp"].isoformat(sep=" "),
                                  "row_indices": fails + [i]})

    # R-02: per-IP failed-auth rate (10-min window); also per-IP 60 s burst size for scoring
    by_ip: dict[str, list[int]] = defaultdict(list)
    for i, r in enumerate(rows):
        by_ip[r["source_ip"]].append(i)
    burst = [0] * len(rows)
    succ_after_fail: set[int] = set()
    for ip, idxs in by_ip.items():
        times = [rows[i]["timestamp"] for i in idxs]
        for k, i in enumerate(idxs):
            burst[i] = k - bisect_left(times, times[k] - BURST_WINDOW) + 1
        fail_idx = [i for i in idxs if rows[i]["status"] == "FAILED" and _is_auth(rows[i]["event_type"])]
        ftimes = [rows[i]["timestamp"] for i in fail_idx]
        flagged = []
        for k, i in enumerate(fail_idx):
            n = k - bisect_left(ftimes, ftimes[k] - R02_WINDOW) + 1
            if n >= R02_THRESHOLD:
                reasons[i].append(f"Rule R-02 Brute-Force Campaign: {n} failed auth attempts from {ip} in 10 min")
                flagged.append(i)
        if flagged:
            users = Counter(rows[i]["username"] for i in fail_idx)
            incidents.append({"rule": "R-02", "source_ip": ip, "failed_count": len(fail_idx),
                              "flagged_count": len(flagged), "first_seen": ftimes[0].isoformat(sep=" "),
                              "last_seen": ftimes[-1].isoformat(sep=" "), "top_usernames": users.most_common(5),
                              "distinct_usernames": len(users), "row_indices": [flagged[0], flagged[-1]]})
        for i in idxs:  # success from an IP that failed within the previous 30 min
            if rows[i]["status"] == "SUCCESS":
                k = bisect_left(ftimes, rows[i]["timestamp"] - R01_WINDOW)
                if k < len(ftimes) and ftimes[k] <= rows[i]["timestamp"]:
                    succ_after_fail.add(i)

    # Mock Isolation Forest scoring
    seen_user_ip: set[tuple[str, str]] = set()
    for i, r in enumerate(rows):
        score, feats = 0.08, []
        if burst[i] >= 10:
            score += 0.22 + (0.08 if burst[i] >= 30 else 0)
            feats.append(f"burst of {burst[i]} events/min from source")
        fv = fails_by_ip[r["source_ip"]]
        if fv >= 10:
            score += 0.15 if fv >= 1000 else 0.10 if fv >= 100 else 0.05
            feats.append(f"source IP has {fv:,} failed attempts")
        if r["event_type"] in RECON_TYPES:
            score += 0.15
            feats.append(f"reconnaissance indicator {r['event_type']}")
        elif r["event_type"] in INVALID_USER_TYPES:
            score += 0.12
            feats.append("non-existent account targeted")
        if r["status"] == "FAILED":
            score += 0.05
        if r["timestamp"].hour < 6:
            score += 0.08
            feats.append("off-hours activity")
        if type_freq[r["event_type"]] / total < 0.01:
            score += 0.08
            feats.append("rare event type")
        if r["status"] == "SUCCESS":
            key = (r["username"], r["source_ip"])
            if i in succ_after_fail:
                score += 0.35
                feats.append("successful login after failures from same IP")
            if key not in seen_user_ip:
                score += 0.10
                feats.append("first login for this account from this IP")
            seen_user_ip.add(key)
        if reasons[i]:
            score += 0.10
        score = round(min(0.99, max(0.01, score + _jitter(r))), 3)
        r["anomaly_score"] = score
        if score >= ANOMALY_THRESHOLD and feats:
            reasons[i].append(f"IsolationForest (mock) score {score:.2f}: " + ", ".join(feats))
        r["is_anomalous"] = bool(reasons[i])
        r["detection_reason"] = " | ".join(reasons[i]) or None
    return incidents


def severity_for(score: float) -> str:
    if score >= 0.9:
        return "Critical"
    if score >= 0.75:
        return "High"
    if score >= 0.6:
        return "Medium"
    return "Low"


def event_severity(score: float, reason: str | None) -> str:
    """Severity of a flagged event: rule hits set a floor, otherwise score bands apply."""
    reason = reason or ""
    if "->" in reason:  # R-01 success after brute force = likely compromise
        return "Critical"
    base = severity_for(score)
    if "Rule R-0" in reason and base in ("Medium", "Low"):
        return "High"
    return base
