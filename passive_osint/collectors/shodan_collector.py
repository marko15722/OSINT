"""Passive Shodan lookups (already-indexed data only).

This collector only calls Shodan's search/host-lookup endpoints for
data Shodan has already indexed from its own internet-wide scanning.
It never triggers an on-demand scan and never probes the target
directly in any way.
"""

from __future__ import annotations

import requests
from tenacity import retry, stop_after_attempt, wait_fixed

from passive_osint.collectors.base import BaseCollector
from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import normalize_domain, safe_sleep

logger = get_logger(__name__)

SHODAN_HOST_SEARCH_URL = "https://api.shodan.io/shodan/host/search"


class ShodanCollector(BaseCollector):
    name = "shodan"

    def __init__(self, api_key: str | None, timeout: int = 20, delay_seconds: float = 1.0):
        self.api_key = api_key
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def is_configured(self) -> bool:
        return bool(self.api_key)

    @retry(stop=stop_after_attempt(2), wait=wait_fixed(2), reraise=True)
    def _search(self, query: str) -> dict:
        params = {"key": self.api_key, "query": query}
        resp = requests.get(SHODAN_HOST_SEARCH_URL, params=params, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def collect(self, target: TargetOrganization) -> list[Asset]:
        if not self.is_configured():
            logger.warning(f"[{self.name}] SHODAN_API_KEY missing. Skipping Shodan collector.")
            return []

        domain = normalize_domain(target.domain)
        # Passive, already-indexed hostname search — NOT an on-demand scan.
        query = f'hostname:"{domain}"'
        logger.info(f"[{self.name}] querying indexed data for hostname:{domain}")

        try:
            data = self._search(query)
        except requests.RequestException as exc:
            logger.error(f"[{self.name}] request failed for {domain}: {exc}")
            return []
        finally:
            safe_sleep(self.delay_seconds)

        matches = data.get("matches", [])
        assets: list[Asset] = []

        for match in matches:
            ip = match.get("ip_str")
            port = match.get("port")
            product = match.get("product")
            version = match.get("version")
            transport = match.get("transport", "tcp")
            hostnames = match.get("hostnames", [])
            vulns = list(match.get("vulns", {}).keys()) if isinstance(match.get("vulns"), dict) else []

            tags = ["shodan_indexed"]
            if vulns:
                tags.append("shodan_public_vuln_metadata")

            assets.append(
                Asset(
                    company_name=target.company_name,
                    root_domain=domain,
                    asset_type=AssetType.SERVICE,
                    value=f"{ip}:{port}" if ip and port else (ip or domain),
                    ip_addresses=[ip] if ip else [],
                    ports=[port] if port else [],
                    protocols=[transport] if transport else [],
                    products=[product] if product else [],
                    versions=[version] if version else [],
                    sources=[self.name],
                    tags=tags,
                    raw={
                        "hostnames": hostnames,
                        "org": match.get("org"),
                        "isp": match.get("isp"),
                        "country": match.get("location", {}).get("country_name"),
                        "timestamp": match.get("timestamp"),
                        "vulns": vulns,
                        "note": "Public index metadata, not independently validated.",
                    },
                )
            )

        logger.info(f"[{self.name}] found {len(assets)} indexed service(s) for {domain}")
        return assets
