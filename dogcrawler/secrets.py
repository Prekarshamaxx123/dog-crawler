"""Secret, token, and sensitive-endpoint scanner for DogCrawler."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Tuple

# Curated high-signal secret & sensitive-data patterns
_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("Stripe Key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("SendGrid Key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{32,64}\b")),
    ("Twilio Account SID", re.compile(r"\bAC[0-9a-fA-F]{32}\b")),
    ("Mailgun Key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("Telegram Bot Token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
    ("Firebase URL", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com\b", re.IGNORECASE)),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    (
        "Hardcoded Secret",
        re.compile(
            r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|private[_-]?key|db[_-]?password)\s*["'`]?\s*[:=]\s*["'`]([A-Za-z0-9_\-./+=@!#$%^&*]{12,120})["'`]"""
        ),
    ),
    (
        "GraphQL Endpoint",
        re.compile(r"""["'`](/[a-zA-Z0-9_\-/]*graphql[a-zA-Z0-9_\-/]*)["'`]""", re.IGNORECASE),
    ),
)

_PLACEHOLDER_HINTS = (
    "your_", "your-", "example", "placeholder", "changeme",
    "xxxxxxxx", "12345678", "abcdef", "sample", "dummy", "test_key",
    "process.env", "import.meta", "${", "{{",
)


@dataclass(frozen=True)
class SecretFinding:
    kind: str
    value: str
    source_url: str

    def format_line(self) -> str:
        display = self.value if len(self.value) <= 180 else self.value[:177] + "..."
        return f"[{self.kind}] {display}  (source: {self.source_url})"


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    if any(hint in low for hint in _PLACEHOLDER_HINTS):
        return True
    # Filter strings with almost no character variety (e.g. "aaaaaaaaaaaa")
    if len(set(val)) < 4:
        return True
    return False


def scan_text_for_secrets(text: str, source_url: str, max_bytes: int = 1_500_000) -> List[SecretFinding]:
    """Scan JS, JSON, HTML, or source-map text for high-signal secrets and tokens."""
    if not text or len(text) > max_bytes:
        return []

    findings: List[SecretFinding] = []
    seen_local: set[Tuple[str, str]] = set()

    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(1) if match.lastindex else match.group(0)
            val = val.strip()
            if not val:
                continue
            if kind == "Hardcoded Secret" and _is_placeholder(val):
                continue
            key = (kind, val)
            if key in seen_local:
                continue
            seen_local.add(key)
            findings.append(SecretFinding(kind=kind, value=val, source_url=source_url))

    return findings


def merge_findings(target: List[SecretFinding], new_items: Iterable[SecretFinding]) -> int:
    existing = {(f.kind, f.value, f.source_url) for f in target}
    added = 0
    for item in new_items:
        sig = (item.kind, item.value, item.source_url)
        if sig not in existing:
            existing.add(sig)
            target.append(item)
            added += 1
    return added
