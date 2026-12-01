"""Plain-text report generation for LogHound."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"


def write_report(profile: dict, analysis: dict) -> str:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = Path(profile["name"]).stem or "log"
    safe_stem = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in stem)[:60]
    output = REPORTS_DIR / f"loghound_{safe_stem}_{stamp}.txt"

    time_range = profile["time_range"]
    severities = ", ".join(f"{key}: {value}" for key, value in profile["severity_counts"].items()) or "none"
    templates = "\n".join(f"  {count:>6}x  {tpl}" for tpl, count in profile["top_templates"]) or "  none"
    sources = ", ".join(f"{ip} ({count})" for ip, count in profile["top_sources"]) or "none"
    suspicious = "\n".join(
        f"  L{item['line_no']:>7}  [{', '.join(item['reasons'])}]  {item['text']}"
        for item in profile["suspicious_lines"][:100]
    ) or "  none"
    excerpts = "\n\n".join(
        f"--- Excerpt {index} ---\n{finding}"
        for index, finding in enumerate(analysis.get("excerpt_findings", []), 1)
    ) or "  none"

    body = f"""LogHound - DFIR Log Analysis Report
Generated: {datetime.now().isoformat(timespec="seconds")}
Model: {analysis.get("model", "unknown")}

============================================================
FILE
============================================================
Path:       {profile["path"]}
Size:       {profile["size_bytes"]:,} bytes
SHA-256:    {profile["sha256"]}
Format:     {profile["format"]} (encoding: {profile["encoding"]})
Lines:      {profile["total_lines"]:,}
Time range: {time_range[0] or "unknown"} -> {time_range[1] or "unknown"}

============================================================
PROFILE
============================================================
Severity counts: {severities}
Top source IPs:  {sources}

Top message templates:
{templates}

============================================================
SUSPICIOUS LINES (first 100 of {profile["total_lines"]:,} lines scanned)
============================================================
{suspicious}

============================================================
EXCERPT FINDINGS
============================================================
{excerpts}

============================================================
LLM ASSESSMENT ({analysis.get("model", "unknown")})
============================================================
{analysis.get("summary", "")}

============================================================
DISCLAIMER
============================================================
This report was generated with a local LLM and deterministic log parsing.
LLM output can be wrong or incomplete - verify findings against the raw log
before acting. LogHound only reads the analyzed file and never modifies it.
"""
    output.write_text(body, encoding="utf-8")
    return str(output)
