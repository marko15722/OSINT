"""Passive certificate-transparency subdomain discovery via crt.sh.

Only queries crt.sh's public JSON search endpoint for names already
present in CT logs. Does not brute force subdomains, does not crawl,
does not resolve anything itself (DNS resolution is handled by
DnsCollector).
"""

from __future__ import annotations

import json

import requests
from tenacity import retry, stop_after_attempt, wait_fixed

from passive_osint.collectors.base import BaseCollector
from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import is_valid_hostname, normalize_domain, safe_sleep

logger = get_logger(__name__)

CRTSH_URL = "https://crt.sh/"


class CrtShCollector(BaseCollector):
    name = "crt.sh"

    def __init__(self, timeout: int = 20, delay_seconds: float = 2.0):
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def is_configured(self) -> bool:
        # No credentials required — crt.sh is a free public service.
        return True

    @retry(stop=stop_after_attempt(3), wait=wait_fixed(2), reraise=True)
    def _fetch(self, domain: str) -> list[dict]:
        params = {"q": f"%.{domain}", "output": "json"}
        resp = requests.get(CRTSH_URL, params=params, timeout=self.timeout)
        resp.raise_for_status()
        try:
            return resp.json()
        except json.JSONDecodeError:
            # crt.sh occasionally returns concatenated/invalid JSON under load.
            logger.warning(f"[{self.name}] non-JSON response for {domain}, attempting recovery")
            text = resp.text.strip()
            if not text:
                return []
            # Try to salvage by wrapping newline-delimited JSON objects.
            records: list[dict] = []
            for line in text.splitlines():
                line = line.strip().rstrip(",")
                if not line or line in "[]":
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            return records

    def collect(self, target: TargetOrganization) -> list[Asset]:
        domain = normalize_domain(target.domain)
        logger.info(f"[{self.name}] querying certificate transparency logs for {domain}")

        try:
            records = self._fetch(domain)
        except requests.RequestException as exc:
            logger.error(f"[{self.name}] request failed for {domain}: {exc}")
            return []

        safe_sleep(self.delay_seconds)

        discovered: set[str] = set()
        for record in records:
            name_value = record.get("name_value", "")
            for raw_name in name_value.split("\n"):
                name = normalize_domain(raw_name)
                if not name or not is_valid_hostname(name):
                    continue
                if not (name == domain or name.endswith("." + domain)):
                    continue
                discovered.add(name)

        assets: list[Asset] = []
        for name in sorted(discovered):
            asset_type = AssetType.DOMAIN if name == domain else AssetType.SUBDOMAIN
            assets.append(
                Asset(
                    company_name=target.company_name,
                    root_domain=domain,
                    asset_type=asset_type,
                    value=name,
                    sources=[self.name],
                    tags=["certificate_transparency", "discovered_subdomain"]
                    if asset_type == AssetType.SUBDOMAIN
                    else ["certificate_transparency"],
                    raw={"source": "crt.sh"},
                )
            )

        logger.info(f"[{self.name}] discovered {len(discovered)} names for {domain}")
        return assets
