"""Convert raw Loghub logs (real OpenSSH + Linux syslog) into CyberGuard's ingestion CSV schema.

Dataset: Loghub, "A Large Collection of System Log Datasets for AI-driven Log Analytics"
         (He, Zhu, He, Li, Lyu; ISSRE 2023), Zenodo record 8196385, licence CC-BY-4.0.

Output columns: timestamp, source_ip, destination_ip, username, event_type, status, source_line
(source_line = 1-based line number in the raw log, kept for forensic traceability).

Syslog lines carry no year. Years are assigned from --ssh-year / --linux-year and incremented
whenever the month goes backwards (e.g. Dec -> Jan), so relative ordering is exact.

Usage:  python -I tools/convert_loghub.py <raw_dir> <out_dir>
"""
import csv
import ipaddress
import re
import sys
from datetime import datetime
from pathlib import Path

MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
HEADER = ["timestamp", "source_ip", "destination_ip", "username", "event_type", "status", "source_line"]

SSH_LINE = re.compile(r"^(\w{3})\s+(\d+) (\d\d:\d\d:\d\d) \S+ sshd\[(\d+)\]: (.*)$")
SSH_RULES = [  # (regex, event_type, status, username group, ip group)
    (re.compile(r"^Failed (?:password|none|publickey) for invalid user (.*?) from (\S+) port \d+"), "LOGIN_INVALID_USER", "FAILED", 1, 2),
    (re.compile(r"^Failed (?:password|none|publickey) for (.*?) from (\S+) port \d+"), "LOGIN", "FAILED", 1, 2),
    (re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port"), "LOGIN", "SUCCESS", 1, 2),
    (re.compile(r"^Invalid user (.*?) from (\S+)\s*$"), "INVALID_USER", "FAILED", 1, 2),
    (re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?(.*?) from (\S+) port"), "MAX_AUTH_EXCEEDED", "FAILED", 1, 2),
    (re.compile(r"^reverse mapping checking getaddrinfo for \S+ \[(\S+)\] failed - POSSIBLE BREAK-IN ATTEMPT!"), "POSSIBLE_BREAK_IN", "FAILED", None, 1),
    (re.compile(r"^Address (\S+) maps to \S+, but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!"), "POSSIBLE_BREAK_IN", "FAILED", None, 1),
    (re.compile(r"^Did not receive identification string from (\S+)"), "SCAN_PROBE", "FAILED", None, 1),
]
TOO_MANY = re.compile(r"^Disconnecting: Too many authentication failures for (?:invalid user )?(.*?) \[preauth\]")
REPEAT = re.compile(r"^message repeated (\d+) times: \[ (.*)\]\s*$")
ANY_IP = re.compile(r"(?:from |rhost=)(\d+\.\d+\.\d+\.\d+)")

LINUX_LINE = re.compile(r"^(\w{3})\s+(\d+) (\d\d:\d\d:\d\d) \S+ ([\w.\-]+)(?:\(pam_unix\))?(?:\[\d+\])?: (.*)$")
LINUX_AUTHFAIL = re.compile(r"authentication failure;.*rhost=(\S+)(?:\s+user=(\S+))?")
LINUX_FTP = re.compile(r"^connection from (\d+\.\d+\.\d+\.\d+)")


def _ip(s: str) -> str | None:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


class YearTracker:
    def __init__(self, year: int):
        self.year, self.last = year, None

    def ts(self, mon: str, day: str, hms: str) -> str:
        m = MONTHS[mon]
        if self.last and m < self.last:
            self.year += 1
        self.last = m
        return datetime.strptime(f"{self.year}-{m:02d}-{int(day):02d} {hms}", "%Y-%m-%d %H:%M:%S").isoformat(sep=" ")


def _clean_user(u: str | None) -> str:
    u = (u or "").strip()
    return u if u else "(empty)"


def convert_ssh(path: Path, out: Path, year: int) -> dict:
    yt, pid_ip, stats = YearTracker(year), {}, {"lines": 0, "events": 0, "skipped": 0}
    with path.open(encoding="utf-8", errors="replace") as fh, out.open("w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(HEADER)
        for n, line in enumerate(fh, 1):
            stats["lines"] += 1
            m = SSH_LINE.match(line.rstrip("\n"))
            if not m:
                stats["skipped"] += 1
                continue
            mon, day, hms, pid, msg = m.groups()
            ts = yt.ts(mon, day, hms)
            if (ipm := ANY_IP.search(msg)):
                pid_ip[pid] = ipm.group(1)
            repeat = 1
            if (r := REPEAT.match(msg)):
                repeat, msg = int(r.group(1)), r.group(2)
            row = None
            for rx, etype, status, ug, ig in SSH_RULES:
                if (mm := rx.match(msg)) and (ip := _ip(mm.group(ig))):
                    row = [ts, ip, "", _clean_user(mm.group(ug)) if ug else "-", etype, status, n]
                    break
            if row is None and (mm := TOO_MANY.match(msg)) and pid in pid_ip:
                row = [ts, pid_ip[pid], "", _clean_user(mm.group(1)), "MAX_AUTH_EXCEEDED", "FAILED", n]
            if row is None:
                stats["skipped"] += 1  # session/PAM bookkeeping lines that duplicate an event above
                continue
            for _ in range(repeat):
                w.writerow(row)
                stats["events"] += 1
    return stats


def convert_linux(path: Path, out: Path, year: int) -> dict:
    yt, stats = YearTracker(year), {"lines": 0, "events": 0, "skipped": 0, "hostname_only": 0}
    with path.open(encoding="utf-8", errors="replace") as fh, out.open("w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(HEADER)
        for n, line in enumerate(fh, 1):
            stats["lines"] += 1
            m = LINUX_LINE.match(line.rstrip("\n"))
            if not m:
                stats["skipped"] += 1
                continue
            mon, day, hms, proc, msg = m.groups()
            ts = yt.ts(mon, day, hms)
            row = None
            if proc == "sshd" and (mm := LINUX_AUTHFAIL.search(msg)):
                ip = _ip(mm.group(1))
                if ip:
                    row = [ts, ip, "", _clean_user(mm.group(2)) if mm.group(2) else "unknown", "LOGIN", "FAILED", n]
                else:
                    stats["hostname_only"] += 1  # rhost logged as DNS name only; no IP to attribute
            elif proc == "ftpd" and (mm := LINUX_FTP.match(msg)):
                row = [ts, mm.group(1), "", "-", "FTP_CONNECTION", "SUCCESS", n]
            if row:
                w.writerow(row)
                stats["events"] += 1
            else:
                stats["skipped"] += 1
    return stats


if __name__ == "__main__":
    raw, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    print("OpenSSH:", convert_ssh(raw / "loghub_openssh" / "SSH.log", out / "openssh_auth_events.csv", 2015))
    print("Linux:  ", convert_linux(raw / "loghub_linux" / "Linux.log", out / "linux_server_events.csv", 2005))
