"""Deterministic log parsing and profiling for LogHound.

Files are streamed line by line; only aggregates and a bounded sample of
interesting lines are kept in memory, so tens of megabytes of logs stay cheap.
"""

from __future__ import annotations

import csv
import hashlib
import re
from collections import Counter
from pathlib import Path

MAX_FILE_MB = 200
MAX_SUSPICIOUS_LINES = 300
MAX_SAMPLED_LINES = 150
MAX_LINE_CHARS = 500

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIMESTAMP_PATTERNS = [
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
    re.compile(r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"),
    re.compile(r"\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}"),
]
SEVERITY_RE = re.compile(
    r"\b(EMERG(?:ENCY)?|ALERT|CRIT(?:ICAL)?|FATAL|ERROR|ERR|WARN(?:ING)?|NOTICE|INFO|DEBUG)\b",
    re.IGNORECASE,
)
SEVERITY_ALIASES = {
    "EMERGENCY": "EMERG",
    "CRITICAL": "CRIT",
    "ERR": "ERROR",
    "WARNING": "WARN",
}

SUSPICIOUS_PATTERNS = [
    ("failed_auth", re.compile(r"(?:fail(?:ed|ure)|invalid|bad).{0,30}(?:login|logon|password|auth)", re.I)),
    ("auth_failure", re.compile(r"authentication failure|login failed|logon failure", re.I)),
    ("invalid_user", re.compile(r"invalid user|unknown user|nonexistent user", re.I)),
    ("access_denied", re.compile(r"permission denied|access denied|\bdenied\b", re.I)),
    ("privilege_escalation", re.compile(r"\bsudo\b|\bsu:\b|privilege|elevat|runas", re.I)),
    ("account_change", re.compile(r"(?:added|created|modified|deleted).{0,20}(?:user|account|group)|useradd|usermod|groupadd", re.I)),
    ("network_reject", re.compile(r"connection refused|connection reset|blocked|dropped|reject|\bdeny\b", re.I)),
    ("port_scan", re.compile(r"\b(?:nmap|masscan|port ?scan|syn scan)\b", re.I)),
    ("malware", re.compile(r"\b(?:malware|trojan|ransom|backdoor|rootkit|keylog)\b", re.I)),
    ("exploit", re.compile(r"\b(?:exploit|shellcode|payload|buffer overflow|\brce\b|webshell)\b", re.I)),
    ("injection", re.compile(r"\b(?:sql ?injection|\bsqli\b|xss|union select|command injection)\b", re.I)),
    ("c2_beacon", re.compile(r"\b(?:c2|command and control|beacon|implant)\b", re.I)),
    ("credential_access", re.compile(r"mimikatz|lsass|sekurlsa|credential dump|hashdump", re.I)),
    ("persistence", re.compile(r"\b(?:scheduled task|schtasks|crontab|autorun|run key|service install|7045)\b", re.I)),
    ("error", re.compile(r"\b(?:error|exception|traceback|segfault|crash|panic|fatal)\b", re.I)),
    ("timeout", re.compile(r"\btimeout\b|timed out", re.I)),
    ("windows_event", re.compile(r"\b(?:4625|4648|4672|4688|4698|4720|7045|1102)\b")),
    ("data_exfil", re.compile(r"\b(?:exfil|upload(?:ed)?|large transfer|archive created)\b", re.I)),
]


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _detect_encoding(path: Path) -> str:
    with open(path, "rb") as handle:
        head = handle.read(65536)
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    for candidate in ("cp1252", "latin-1"):
        try:
            head.decode(candidate)
            return candidate
        except UnicodeDecodeError:
            continue
    return "latin-1"


def _normalize(text: str) -> str:
    normalized = IPV4_RE.sub("<IP>", text)
    normalized = re.sub(r"\b[0-9a-fA-F]{8,}\b", "<HEX>", normalized)
    normalized = re.sub(r"\d+", "#", normalized)
    return normalized.strip()[:220]


def _sniff_delimiter(path: Path, encoding: str) -> str:
    try:
        with open(path, "r", encoding=encoding, errors="replace") as handle:
            sample = handle.read(8192)
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except (csv.Error, UnicodeError):
        return ","


def parse_log(path_str: str) -> dict:
    path = Path(path_str).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise ValueError(f"Not a file: {path}")
    size = path.stat().st_size
    if size == 0:
        raise ValueError("File is empty")
    if size > MAX_FILE_MB * 1024 * 1024:
        raise ValueError(f"File is {size / 1048576:.1f} MB - limit is {MAX_FILE_MB} MB")

    fmt = {".csv": "csv", ".log": "log", ".txt": "txt"}.get(path.suffix.lower(), "txt")
    encoding = _detect_encoding(path)
    sha256 = _hash_file(path)

    state = {"total_lines": 0, "first_ts": None, "last_ts": None}
    severity = Counter()
    src_ip = Counter()
    templates = Counter()
    suspicious: list[dict] = []
    sampled: list[dict] = []

    def ingest(text: str) -> None:
        text = text.rstrip("\r\n")
        line_no = state["total_lines"]
        if (line_no <= 10 or line_no % 200 == 0) and len(sampled) < MAX_SAMPLED_LINES:
            sampled.append({"line_no": line_no, "text": text[:MAX_LINE_CHARS]})
        for pattern in TIMESTAMP_PATTERNS:
            match = pattern.search(text)
            if match:
                if state["first_ts"] is None:
                    state["first_ts"] = match.group(0)
                state["last_ts"] = match.group(0)
                break
        severity_match = SEVERITY_RE.search(text)
        if severity_match:
            raw = severity_match.group(1).upper()
            severity[SEVERITY_ALIASES.get(raw, raw)] += 1
        for ip in IPV4_RE.findall(text):
            src_ip[ip] += 1
        templates[_normalize(text)] += 1
        reasons = [label for label, pattern in SUSPICIOUS_PATTERNS if pattern.search(text)]
        if reasons and len(suspicious) < MAX_SUSPICIOUS_LINES:
            suspicious.append({"line_no": line_no, "text": text[:MAX_LINE_CHARS], "reasons": reasons})

    if fmt == "csv":
        delimiter = _sniff_delimiter(path, encoding)
        with open(path, "r", encoding=encoding, errors="replace", newline="") as handle:
            reader = csv.reader(handle, delimiter=delimiter)
            header = None
            for row in reader:
                if not row or not any(cell.strip() for cell in row):
                    continue
                if header is None:
                    header = [cell.strip() or f"col{i}" for i, cell in enumerate(row)]
                    continue
                state["total_lines"] += 1
                rendered = " | ".join(
                    f"{header[i]}={cell}" if i < len(header) else cell
                    for i, cell in enumerate(row)
                )
                ingest(rendered)
    else:
        with open(path, "r", encoding=encoding, errors="replace") as handle:
            for raw in handle:
                if not raw.strip():
                    continue
                state["total_lines"] += 1
                ingest(raw)

    return {
        "path": str(path.resolve()),
        "name": path.name,
        "size_bytes": size,
        "sha256": sha256,
        "format": fmt,
        "encoding": encoding,
        "total_lines": state["total_lines"],
        "time_range": [state["first_ts"], state["last_ts"]],
        "severity_counts": dict(severity.most_common()),
        "top_sources": [[ip, count] for ip, count in src_ip.most_common(10)],
        "top_templates": [[tpl, count] for tpl, count in templates.most_common(10)],
        "suspicious_lines": suspicious,
        "sampled_lines": sampled,
    }
