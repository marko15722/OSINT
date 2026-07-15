"""Deduplicate and merge assets collected from multiple sources."""

from __future__ import annotations

from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset
from passive_osint.utils import normalize_domain

logger = get_logger(__name__)


def _dedupe_key(asset: Asset) -> tuple[str, str, str]:
    value = normalize_domain(asset.value) if "." in asset.value and ":" not in asset.value else asset.value.strip().lower()
    return (asset.company_name, asset.asset_type.value, value)


def normalize_assets(assets: list[Asset]) -> list[Asset]:
    """Merge duplicate assets (same company/type/value) across sources."""
    merged: dict[tuple[str, str, str], Asset] = {}

    for asset in assets:
        asset.value = normalize_domain(asset.value) if (
            "." in asset.value and ":" not in asset.value
        ) else asset.value.strip()

        key = _dedupe_key(asset)
        if key not in merged:
            merged[key] = asset.model_copy(deep=True)
            continue

        existing = merged[key]
        existing.ip_addresses = sorted(set(existing.ip_addresses) | set(asset.ip_addresses))
        existing.ports = sorted(set(existing.ports) | set(asset.ports))
        existing.protocols = sorted(set(existing.protocols) | set(asset.protocols))
        existing.products = sorted(set(existing.products) | set(asset.products))
        existing.versions = sorted(set(existing.versions) | set(asset.versions))
        existing.sources = sorted(set(existing.sources) | set(asset.sources))
        existing.tags = sorted(set(existing.tags) | set(asset.tags))
        existing.last_seen = max(existing.last_seen, asset.last_seen)
        existing.first_seen = min(existing.first_seen, asset.first_seen)
        # Keep raw evidence from both sources, keyed by source list index.
        if isinstance(existing.raw, dict) and isinstance(asset.raw, dict):
            existing.raw = {**asset.raw, **existing.raw, "merged_raw": True}

    result = list(merged.values())
    logger.info(f"Normalized {len(assets)} raw asset(s) down to {len(result)} unique asset(s)")
    return result
