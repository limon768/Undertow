"""jsleak's pattern file and output format.

jsleak's -s does nothing without a -t pattern file, and it prints
`[+] Found [name] [match] [url]` / `[+] Found link: [link] in [url]`.
Shared by Stage 6 (writes the pattern file) and Stages 10/11 (parse JS/jsleak.txt).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import knowledge

SECRET_RE = re.compile(r"^\[\+\] Found \[([^\]]+)\] \[(.*)\] \[(https?://\S+)\]$")
LINK_RE = re.compile(r"^\[\+\] Found link: \[(.*)\] in \[(https?://\S+)\]$")


def write_pattern_file(path: Path) -> Path:
    # JSON is valid YAML, so no YAML library is needed.
    data = {"patterns": [{"pattern": {"name": name, "regex": regex, "confidence": severity}}
                         for name, severity, regex in knowledge.JS_SECRET_PATTERNS]}
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return path


def secrets(lines: list[str]) -> list[tuple[str, str, str]]:
    """Unique (pattern name, matched value, js url) triples."""
    found = (m.groups() for m in map(SECRET_RE.match, lines) if m)
    return list(dict.fromkeys(found))


def links(lines: list[str]) -> list[tuple[str, str]]:
    """Unique (link, js url) pairs."""
    found = (m.groups() for m in map(LINK_RE.match, lines) if m)
    return list(dict.fromkeys(found))


def redact(value: str) -> str:
    """Enough to identify a secret without copying it into the report."""
    if value.startswith("-----BEGIN"):
        return value
    if len(value) <= 14:
        return value[:3] + "..."
    return f"{value[:6]}...{value[-4:]}"
