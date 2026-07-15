"""Small shared helpers used across collectors and the pipeline."""

from __future__ import annotations

import re
import time
from pathlib import Path


def normalize_domain(value: str) -> str:
    """Lowercase, strip whitespace/trailing dots, and drop wildcard prefixes."""
    v = value.strip().lower()
    v = v.rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    return v


def is_valid_hostname(value: str) -> bool:
    """Very light sanity check — not a full RFC validator."""
    if not value or len(value) > 253:
        return False
    pattern = re.compile(
        r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
    )
    return bool(pattern.match(value))


def safe_sleep(seconds: float) -> None:
    """Sleep used for rate limiting — kept tiny/safe by config, never long."""
    if seconds > 0:
        time.sleep(seconds)


def ensure_dir(path: str | Path) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_filename(name: str) -> str:
    """Convert a company name into a filesystem-safe filename stem."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", name.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned or "company"
