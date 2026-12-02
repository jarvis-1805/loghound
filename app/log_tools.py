"""Deterministic log query tools for LogHound chat.

The chat model only ever sees bounded excerpts, so analyst-style requests
(search, count, timeline, top entities, IOC extraction, CSV aggregation,
line context) are executed here directly over the raw log. The results are
handed to the model as computed facts, not generated text.
"""

from __future__ import annotations

import csv
import re
from collections import Counter
from pathlib import Path

from app.log_parser import IPV4_RE, _detect_encoding, _sniff_delimiter

MAX_SEARCH_LINES = 40
MAX_TOP_VALUES = 15
LINE_PREVIEW_CHARS = 160

_TS_PATTERNS = [
    re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2}):\d{2}"),
    re.compile(r"([A-Z][a-z]{2}\s+\d{1,2}) (\d{2}):(\d{2}):\d{2}"),
    re.compile(r"(\d{2}/\d{2}/\d{4}) (\d{2}):(\d{2}):\d{2}"),
]

_USER_PATTERNS = [
    re.compile(r"for (?:invalid )?user (\S+)", re.I),
    re.compile(r"\buser=(\S+)", re.I),
    re.compile(r"Accepted \S+ for (\S+)", re.I),
    re.compile(r"session opened for user (\S+)", re.I),
    re.compile(r"new user: name=([^,\s]+)", re.I),
    re.compile(r"sudo:\s+(\S+)\s+:", re.I),
    re.compile(r"\((\w+)\) CMD", re.I),
    re.compile(r"authentication failure for user (\S+)", re.I),
]

_URL_RE = re.compile(r"https?://\S+")
_DOMAIN_RE = re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
_PATH_RE = re.compile(r"(?<![\w.@-])/(?:[\w.-]+/)+[\w.-]+")

_FILE_EXT_SUFFIXES = {
    "log", "csv", "txt", "js", "css", "php", "py", "sh", "bak", "old",
    "conf", "ini", "html", "json", "xml",
}

_FILLER = {
    "the", "a", "an", "all", "any", "lines", "line", "with", "containing", "contains",
    "mentioning", "mentions", "about", "related", "to", "of", "in", "for", "from", "and",
    "or", "that", "those", "this", "these", "please", "show", "list", "find", "search",
    "grep", "get", "me", "give", "there", "are", "was", "were", "what", "which", "who",
    "how", "many", "count", "total", "number", "entries", "entry", "records", "record",
    "log", "logs", "file", "do", "does", "did", "is", "it", "on", "at", "by", "can", "you",
}

_ALIASES = {
    "failed login": "Failed password",
    "failed logins": "Failed password",
    "failed login attempts": "Failed password",
    "failed login attempt": "Failed password",
    "failed logon": "Failed password",
    "brute force": "Failed password",
}


def _iter_rows(path: Path):
    """Yield (line_no, text). CSV rows are rendered as 'col=value | ...'."""
    encoding = _detect_encoding(path)
    if path.suffix.lower() == ".csv":
        delimiter = _sniff_delimiter(path, encoding)
        with open(path, "r", encoding=encoding, errors="replace", newline="") as handle:
            reader = csv.reader(handle, delimiter=delimiter)
            header = None
            line_no = 0
            for row in reader:
                if not row or not any(cell.strip() for cell in row):
                    continue
                if header is None:
                    header = [cell.strip() or f"col{i}" for i, cell in enumerate(row)]
                    continue
                line_no += 1
                yield line_no, " | ".join(
                    f"{header[i]}={cell}" if i < len(header) else cell
                    for i, cell in enumerate(row)
                )
    else:
        with open(path, "r", encoding=encoding, errors="replace") as handle:
            line_no = 0
            for raw in handle:
                if not raw.strip():
                    continue
                line_no += 1
                yield line_no, raw.rstrip("\r\n")


def _compile(pattern: str, regex: bool):
    if regex:
        try:
            return re.compile(pattern)
        except re.error:
            pass
    return re.compile(re.escape(pattern), re.IGNORECASE)


def _search(path: Path, pattern: str, regex: bool = False) -> dict | None:
    rx = _compile(pattern, regex)
    matches: list[tuple[int, str]] = []
    total = 0
    for line_no, text in _iter_rows(path):
        if rx.search(text):
            total += 1
            if len(matches) < MAX_SEARCH_LINES:
                matches.append((line_no, text))
    if total == 0:
        return None
    header = f"SEARCH for {pattern!r}: {total} matching line(s)"
    if total > len(matches):
        header += f" (showing the first {len(matches)})"
    shown = "\n".join(f"L{n} {t[:LINE_PREVIEW_CHARS]}" for n, t in matches)
    return {
        "tool": "search",
        "summary": f"search {pattern!r} -> {total} matches",
        "content": header + "\n" + shown,
    }


def _count(path: Path, pattern: str, regex: bool = False) -> dict | None:
    rx = _compile(pattern, regex)
    total = 0
    examples: list[str] = []
    for line_no, text in _iter_rows(path):
        if rx.search(text):
            total += 1
            if len(examples) < 5:
                examples.append(f"L{line_no} {text[:LINE_PREVIEW_CHARS]}")
    if total == 0:
        return None
    content = f"COUNT for {pattern!r}: {total} matching line(s)"
    if examples:
        content += "\nExamples:\n" + "\n".join(examples)
    return {
        "tool": "count",
        "summary": f"count {pattern!r} -> {total}",
        "content": content,
    }


def _ts_key(text: str, interval: str) -> str | None:
    for rx in _TS_PATTERNS:
        match = rx.search(text)
        if match:
            date, hour, minute = match.group(1), match.group(2), match.group(3)
            if interval == "day":
                return date
            if interval == "minute":
                return f"{date} {hour}:{minute}"
            return f"{date} {hour}:00"
    return None


def _timeline(path: Path, interval: str) -> dict | None:
    counts: Counter[str] = Counter()
    for _, text in _iter_rows(path):
        key = _ts_key(text, interval)
        if key:
            counts[key] += 1
    if not counts:
        return None
    items = list(counts.items())[:40]
    top = max(count for _, count in items) or 1
    lines = []
    for key, count in items:
        bar = "#" * max(1, round(count / top * 30))
        lines.append(f"{key}  {count:>5}  {bar}")
    return {
        "tool": "timeline",
        "summary": f"timeline per {interval} -> {len(counts)} bucket(s)",
        "content": f"LINE COUNT PER {interval.upper()} (first 40 buckets):\n" + "\n".join(lines),
    }


def _top_entities(path: Path, kind: str) -> dict | None:
    counter: Counter[str] = Counter()
    for _, text in _iter_rows(path):
        if kind == "ip":
            counter.update(IPV4_RE.findall(text))
        elif kind == "user":
            for rx in _USER_PATTERNS:
                counter.update(rx.findall(text))
        elif kind == "path":
            counter.update(_PATH_RE.findall(text))
    if kind == "user":
        counter = Counter({k: v for k, v in counter.items() if not k.isdigit() and len(k) < 64})
    if not counter:
        return None
    items = counter.most_common(MAX_TOP_VALUES)
    label = {"ip": "IPs", "user": "USERS", "path": "FILE PATHS"}[kind]
    lines = [f"{value}  ({count} hits)" for value, count in items]
    return {
        "tool": f"top_{kind}",
        "summary": f"top {label.lower()} -> {len(counter)} unique, showing {len(items)}",
        "content": (
            f"TOP {label} ({len(counter)} unique, top {len(items)} by hits):\n" + "\n".join(lines)
        ),
    }


def _ioc_summary(path: Path) -> dict | None:
    ips: Counter[str] = Counter()
    users: Counter[str] = Counter()
    urls: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    hashes: Counter[str] = Counter()
    paths: Counter[str] = Counter()
    for _, text in _iter_rows(path):
        ips.update(IPV4_RE.findall(text))
        for rx in _USER_PATTERNS:
            users.update(rx.findall(text))
        urls.update(url.rstrip(").,;'\"") for url in _URL_RE.findall(text))
        hashes.update(_HASH_RE.findall(text))
        paths.update(_PATH_RE.findall(text))
        for token in _DOMAIN_RE.findall(text):
            if IPV4_RE.fullmatch(token):
                continue
            if token.rsplit(".", 1)[-1].lower() in _FILE_EXT_SUFFIXES:
                continue
            domains[token] += 1
    sections = []

    def add(title: str, counter: Counter[str]) -> None:
        if counter:
            values = ", ".join(f"{value} ({count})" for value, count in counter.most_common(10))
            sections.append(f"{title}: {values}")

    add("IP addresses", ips)
    add("Users/accounts", users)
    add("Domains", domains)
    add("URLs", urls)
    add("File paths", paths)
    add("Hash-like strings", hashes)
    if not sections:
        return None
    return {
        "tool": "iocs",
        "summary": "extracted IOCs",
        "content": "EXTRACTED IOCS (ranked by occurrences)\n" + "\n".join(sections),
    }


def _line_context(path: Path, start: int, end: int, padding: int = 3) -> dict | None:
    lo = max(1, start - padding)
    hi = end + padding
    collected: list[str] = []
    for line_no, text in _iter_rows(path):
        if line_no > hi:
            break
        if line_no >= lo:
            collected.append(f"L{line_no} {text[:LINE_PREVIEW_CHARS]}")
    if not collected:
        return None
    return {
        "tool": "line_context",
        "summary": f"lines {start}-{end} with context -> {len(collected)} lines",
        "content": f"LINES {start}-{end} WITH CONTEXT (untrusted log data):\n" + "\n".join(collected),
    }


def _csv_breakdown(path: Path, ips: list[str]) -> list[str]:
    encoding = _detect_encoding(path)
    delimiter = _sniff_delimiter(path, encoding)
    with open(path, "r", encoding=encoding, errors="replace", newline="") as handle:
        reader = csv.reader(handle, delimiter=delimiter)
        header = None
        for row in reader:
            if row and any(cell.strip() for cell in row):
                header = [cell.strip() or f"col{i}" for i, cell in enumerate(row)]
                break
        if not header:
            return []

        def col(*names: str) -> int | None:
            for name in names:
                for index, header_name in enumerate(header):
                    if name in header_name.lower():
                        return index
            return None

        action_idx = col("action", "verdict")
        port_idx = col("port")
        proto_idx = col("protocol", "proto")
        actions: Counter[str] = Counter()
        ports: Counter[str] = Counter()
        protos: Counter[str] = Counter()
        for row in reader:
            joined = " ".join(row)
            if not any(ip in joined for ip in ips):
                continue
            if action_idx is not None and len(row) > action_idx:
                actions[row[action_idx]] += 1
            if port_idx is not None and len(row) > port_idx:
                ports[row[port_idx]] += 1
            if proto_idx is not None and len(row) > proto_idx:
                protos[row[proto_idx]] += 1
        lines = []
        if actions:
            lines.append("  actions: " + ", ".join(f"{k}={v}" for k, v in actions.most_common(6)))
        if ports:
            lines.append(
                "  destination ports: " + ", ".join(f"{k}={v}" for k, v in ports.most_common(6))
            )
        if protos:
            lines.append("  protocols: " + ", ".join(f"{k}={v}" for k, v in protos.most_common(6)))
        return lines


def _ip_details(path: Path, profile: dict, ips: list[str]) -> dict | None:
    targets = [ip for ip in ips if ip]
    if not targets:
        targets = [ip for ip, _ in profile["top_sources"][:3]]
    targets = list(dict.fromkeys(targets))[:5]
    if not targets:
        return None
    totals: Counter[str] = Counter()
    samples: dict[str, list[str]] = {ip: [] for ip in targets}
    for line_no, text in _iter_rows(path):
        for ip in targets:
            if ip in text:
                totals[ip] += 1
                if len(samples[ip]) < 8:
                    samples[ip].append(f"L{line_no} {text[:150]}")
    if not totals:
        return None
    parts = ["IP DETAILS (lines mentioning each address):"]
    for ip in targets:
        if totals[ip]:
            parts.append(f"{ip}: {totals[ip]} line(s)")
            parts.extend("  " + sample for sample in samples[ip])
        else:
            parts.append(f"{ip}: no matching lines")
    if profile["format"] == "csv":
        breakdown = _csv_breakdown(path, targets)
        if breakdown:
            parts.append("Traffic breakdown for rows involving these addresses:")
            parts.extend(breakdown)
    return {
        "tool": "ip_details",
        "summary": "IP details for " + ", ".join(targets),
        "content": "\n".join(parts),
    }


def _csv_aggregate(path: Path, message: str) -> dict | None:
    encoding = _detect_encoding(path)
    delimiter = _sniff_delimiter(path, encoding)
    with open(path, "r", encoding=encoding, errors="replace", newline="") as handle:
        reader = csv.reader(handle, delimiter=delimiter)
        header = None
        for row in reader:
            if row and any(cell.strip() for cell in row):
                header = [cell.strip() or f"col{i}" for i, cell in enumerate(row)]
                break
        if not header:
            return None

        lowered = {name.lower(): name for name in header}

        def resolve(name: str):
            name = name.lower()
            if name in lowered:
                return lowered[name]
            for candidate in header:
                if name in candidate.lower():
                    return candidate
            return None

        sum_match = re.search(r"\bsum\s+(\w+)\s+by\s+(\w+)", message, re.I)
        if sum_match:
            value_col = resolve(sum_match.group(1))
            group_col = resolve(sum_match.group(2))
            if value_col and group_col:
                idx_v = header.index(value_col)
                idx_g = header.index(group_col)
                sums: Counter[str] = Counter()
                for row in reader:
                    if len(row) > max(idx_v, idx_g):
                        try:
                            sums[row[idx_g]] += float(row[idx_v])
                        except ValueError:
                            continue
                if sums:
                    items = sums.most_common(MAX_TOP_VALUES)
                    lines = []
                    for key, value in items:
                        total = f"{value:,.0f}" if value == int(value) else f"{value:,.2f}"
                        lines.append(f"{key}  total={total}")
                    return {
                        "tool": "csv_aggregate",
                        "summary": f"sum {value_col} by {group_col} -> {len(sums)} groups",
                        "content": f"SUM OF {value_col.upper()} BY {group_col.upper()}:\n"
                        + "\n".join(lines),
                    }

        count_match = re.search(r"\b(?:count|group)\s+(?:rows\s+)?by\s+(\w+)", message, re.I)
        if count_match:
            group_col = resolve(count_match.group(1))
            if group_col:
                idx_g = header.index(group_col)
                counts: Counter[str] = Counter()
                for row in reader:
                    if len(row) > idx_g:
                        counts[row[idx_g]] += 1
                if counts:
                    items = counts.most_common(MAX_TOP_VALUES)
                    lines = [f"{key}  {value} row(s)" for key, value in items]
                    return {
                        "tool": "csv_aggregate",
                        "summary": f"count by {group_col} -> {len(counts)} groups",
                        "content": f"ROW COUNT BY {group_col.upper()}:\n" + "\n".join(lines),
                    }
    return None


def _extract_pattern(message: str) -> str | None:
    for quote in ('"', "'", "`"):
        parts = message.split(quote)
        if len(parts) >= 3 and parts[1].strip():
            return parts[1].strip()
    match = re.search(
        r"(?:containing|contains|mentioning|mentions|matching|related to|about|"
        r"(?:lines?|entries|records|ones)\s+with)\s+(.+)$",
        message,
        re.I,
    )
    if match:
        candidate = match.group(1).strip().rstrip("?.!,; ")
        words = candidate.split()
        if len(candidate) > 60:
            candidate = words[0]
        if candidate and not all(word.lower() in _FILLER for word in words):
            return candidate
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", message)
    if ip_match:
        return ip_match.group(0)
    path_match = re.search(r"(?<![\w.@-])/(?:[\w.-]+/)+[\w.-]+", message)
    if path_match:
        return path_match.group(0)
    return None


def run(message: str, profile: dict) -> list[dict]:
    """Route a chat message to deterministic log tools. Returns up to 2 results."""
    path = Path(profile["path"])
    if not path.is_file():
        return []
    msg = message.lower()
    results: list[dict] = []

    def add(item: dict | None) -> None:
        if item:
            results.append(item)

    line_match = re.search(r"\b(?:lines?|l)\s*(\d+)(?:\s*(?:-|to|and)\s*(?:l(?:ines?)?\s*)?(\d+))?", msg)
    if line_match and re.search(r"\b(?:show|what|context|around|explain|detail)", msg):
        start = int(line_match.group(1))
        end = int(line_match.group(2)) if line_match.group(2) else start
        add(_line_context(path, start, end))

    if profile["format"] == "csv" and re.search(r"\b(?:count|sum|group)", msg):
        add(_csv_aggregate(path, message))

    if re.search(r"\btimeline\b|per (?:minute|hour|day)|by (?:minute|hour|day)|over time", msg):
        if "minute" in msg:
            interval = "minute"
        elif "day" in msg:
            interval = "day"
        else:
            interval = "hour"
        add(_timeline(path, interval))

    if re.search(r"\biocs?\b|indicator|observable", msg):
        add(_ioc_summary(path))

    ips_in_message = IPV4_RE.findall(message)
    followup_words = re.search(
        r"\b(?:details?|detailed|about|explain|requests?|activity|traffic|what did|behaviou?r)\b", msg
    )
    if (
        re.search(r"\b(?:these|those|the|this)\s+ips?\b", msg)
        or (ips_in_message and followup_words)
        or re.search(r"\b(?:details?|detailed|requests?|activity|traffic)\b", msg)
    ):
        add(_ip_details(path, profile, ips_in_message))

    if re.search(r"\b(?:ips?|address(?:es)?)\b", msg) and re.search(
        r"\b(?:top|unique|list|all|which|what|show|most|frequent|source)\b", msg
    ) and not any(item["tool"] == "ip_details" for item in results):
        add(_top_entities(path, "ip"))

    if re.search(r"\b(?:users?|accounts?)\b", msg) and re.search(
        r"\b(?:top|unique|list|all|which|what|show|most|frequent)\b", msg
    ):
        add(_top_entities(path, "user"))

    wants_count = bool(re.search(r"\b(?:how many|count|number of|occurrences?|times)\b", msg))
    pattern = _extract_pattern(message)
    if pattern:
        pattern = _ALIASES.get(pattern.lower(), pattern)
        covered_by_ip_details = any(item["tool"] == "ip_details" for item in results) and pattern in ips_in_message
        if not covered_by_ip_details:
            add(_count(path, pattern) if wants_count else _search(path, pattern))
    elif not results:
        literal = None
        if "login" in msg and ("fail" in msg or "brute" in msg):
            literal = "Failed password"
        else:
            for word in ("failed", "error", "denied", "blocked", "dropped", "malware"):
                if word in msg:
                    literal = word
                    break
        if literal:
            add(_count(path, literal) if wants_count else _search(path, literal))

    return results[:2]
