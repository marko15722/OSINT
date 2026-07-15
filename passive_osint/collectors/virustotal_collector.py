"""Passive VirusTotal domain report lookups.

Only retrieves existing domain reports and relationships. Never
uploads files or submits URLs for scanning.
"""

from __future__ import annotations

import requests
from tenacity import retry, stop_after_attempt, wait_fixed

from passive_osint.collectors.base import BaseCollector
from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import normalize_domain, safe_sleep

logger = get_logger(__name__)

VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains/{domain}"


class VirusTotalCollector(BaseCollector):
    name = "virustotal"

    def __init__(self, api_key: str | None, timeout: int = 20, delay_seconds: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def is_configured(self) -> bool:
        return bool(self.api_key)

    @retry(stop=stop_after_attempt(2), wait=wait_fixed(3), reraise=True)
    def _get_report(self, domain: str) -> dict:
        headers = {"x-apikey": self.api_key} if self.api_key else {}
        resp = requests.get(
            VT_DOMAIN_URL.format(domain=domain), headers=headers, timeout=self.timeout
        )
        resp.raise_for_status()
        return resp.json()

    def collect(self, target: TargetOrganization) -> list[Asset]:
        if not self.is_configured():
            logger.warning(f"[{self.name}] VIRUSTOTAL_API_KEY missing. Skipping VirusTotal collector.")
            return []

        domain = normalize_domain(target.domain)
        logger.info(f"[{self.name}] fetching existing report for {domain}")

        try:
            data = self._get_report(domain)
        except requests.RequestException as exc:
            logger.error(f"[{self.name}] request failed for {domain}: {exc}")
            return []
        finally:
            safe_sleep(self.delay_seconds)

        attributes = data.get("data", {}).get("attributes", {})
        reputation = attributes.get("reputation")
        stats = attributes.get("last_analysis_stats", {})
        malicious_count = stats.get("malicious", 0)

        tags = ["virustotal_report"]
        if malicious_count and malicious_count > 0:
            tags.append("virustotal_reputation_signal")

        asset = Asset(
            company_name=target.company_name,
            root_domain=domain,
            asset_type=AssetType.DOMAIN,
            value=domain,
            sources=[self.name],
            tags=tags,
            raw={
                "reputation": reputation,
                "last_analysis_stats": stats,
                "note": "Third-party reputation signal requiring validation."
                if malicious_count
                else "No adverse reputation signal in existing report.",
            },
        )

        logger.info(f"[{self.name}] retrieved report for {domain}")
        return [asset]
