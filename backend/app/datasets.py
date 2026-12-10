"""Registry of the real datasets CyberGuard ingests (Loghub, CC-BY-4.0)."""
import csv
from pathlib import Path

from .database import BASE_DIR

DATASET_DIR = BASE_DIR / "datasets"
RAW_DIR = DATASET_DIR / "raw"
PROCESSED_DIR = DATASET_DIR / "processed"

SOURCE = {
    "name": "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics",
    "authors": "Curated by LOGPAI (Zenodo, published 2023-07-31)",
    "url": "https://zenodo.org/records/8196385",
    "repo": "https://github.com/logpai/loghub",
    "license": "CC-BY-4.0",
}

DATASETS = [
    {
        "key": "openssh",
        "title": "Loghub OpenSSH: real SSH server authentication log",
        "description": "28 days of sshd logs from a university lab server (host 'LabSZ') exposed to the Internet: "
                       "real brute-force campaigns, invalid-user enumeration, reverse-DNS break-in warnings and "
                       "legitimate logins.",
        "source_type": "System",
        "archive": RAW_DIR / "loghub_openssh" / "SSH.tar.gz",
        "raw": RAW_DIR / "loghub_openssh" / "SSH.log",
        "processed": PROCESSED_DIR / "openssh_auth_events.csv",
        "year_note": "Syslog omits the year; converter assigns 2015 for Dec and 2016 for Jan (ordering exact).",
    },
    {
        "key": "linux",
        "title": "Loghub Linux: real Linux server syslog",
        "description": "Syslog from a public Linux server ('combo'): sshd PAM authentication failures with remote "
                       "hosts and inbound FTP connections.",
        "source_type": "Network",
        "archive": RAW_DIR / "loghub_linux" / "Linux.tar.gz",
        "raw": RAW_DIR / "loghub_linux" / "Linux.log",
        "processed": PROCESSED_DIR / "linux_server_events.csv",
        "year_note": "Syslog omits the year; converter assigns 2005 from June and rolls to 2006 after December.",
    },
]

# Held-out real window, NOT seeded, served as the "sample log" for the live upload demo.
# It contains the only R-01 hit in the dataset (account 'curi', 2015-12-20 17:26:55).
HOLDOUT = ("openssh", "2015-12-20 16:30:00", "2015-12-20 18:00:00")
HOLDOUT_FILE = PROCESSED_DIR / "openssh_upload_sample_2015-12-20.csv"


def ensure_holdout_file() -> Path:
    if HOLDOUT_FILE.exists():
        return HOLDOUT_FILE
    src = next(d for d in DATASETS if d["key"] == HOLDOUT[0])["processed"]
    with src.open(encoding="utf-8") as fi, HOLDOUT_FILE.open("w", newline="", encoding="utf-8") as fo:
        r = csv.reader(fi)
        w = csv.writer(fo)
        w.writerow(next(r))
        for row in r:
            if HOLDOUT[1] <= row[0] < HOLDOUT[2]:
                w.writerow(row)
    return HOLDOUT_FILE


def rel(p: Path) -> str:
    return str(p.relative_to(BASE_DIR.parent)).replace("\\", "/")
