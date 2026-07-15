"""Writes pipeline output (assets/findings/scores/run summary) as JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from passive_osint.logging_setup import get_logger
from passive_osint.utils import ensure_dir

logger = get_logger(__name__)


def _to_jsonable(obj: Any) -> Any:
    if isinstance(obj, BaseModel):
        return json.loads(obj.model_dump_json())
    if isinstance(obj, list):
        return [_to_jsonable(o) for o in obj]
    return obj


def write_json(output_dir: str, filename: str, data: Any) -> Path:
    ensure_dir(output_dir)
    path = Path(output_dir) / filename
    with path.open("w", encoding="utf-8") as fh:
        json.dump(_to_jsonable(data), fh, indent=2, default=str)
    logger.info(f"Wrote {path}")
    return path


def write_run_summary(
    output_dir: str,
    mode: str,
    companies_processed: int,
    total_assets: int,
    total_findings: int,
    warnings: list[str],
    started_at: datetime,
) -> Path:
    summary = {
        "mode": mode,
        "companies_processed": companies_processed,
        "total_assets": total_assets,
        "total_findings": total_findings,
        "warnings": warnings,
        "started_at": started_at.isoformat(),
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    return write_json(output_dir, "run_summary.json", summary)
