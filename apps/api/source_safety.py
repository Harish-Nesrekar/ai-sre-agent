"""Conservative secret-material screening for source snapshots sent to the AI worker."""
from __future__ import annotations

import re

_SECRET_PATTERNS = (
    re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
        r"npm_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|"
        r"sk_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|"
        r"AKIA[0-9A-Z]{16})\b"
    ),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(
        r"""(?:api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?access[_-]?key|password|bearer)\s*[:=]\s*["'][^"'\r\n]{20,}["']""",
        re.IGNORECASE,
    ),
)


def contains_secret_material(source: str) -> bool:
    """Return True when a source file contains a high-confidence credential pattern."""
    if not isinstance(source, str):
        return True
    return any(pattern.search(source) for pattern in _SECRET_PATTERNS)
