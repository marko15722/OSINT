"""Passive Censys lookups (already-indexed data only).

Only uses Censys's search endpoint against its existing index. Never
triggers a live rescan of the target.
"""

from __future__ import annotations

import requests
from tenacity import retry, stop_after_attempt, wait_fixed

from passive_osint.collectors.base import BaseCollector
from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import normalize_domain, safe_sleep

logger = get_logger(__name__)

CENSYS_SEARCH_URL = "https://search.censys.io/api/v2/hosts/search"


class CensysCollector(BaseCollector):
    name = "censys"

    def __init__(
        self,
        api_id: str | None,
        api_secret: str | None,
        timeout: int = 20,
        delay_seconds: float = 1.0,
    ):
        self.api_id = api_id
        self.api_secret = api_secret
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def is_configured(self) -> bool:
        return bool(self.api_id and self.api_secret)

    @retry(stop=stop_after_attempt(2), wait=wait_fixed(2), reraise=True)
    def _search(self, query: str) -> dict:
        resp = requests.get(
            CENSYS_SEARCH_URL,
            params={"q": query},
            auth=(self.api_id, self.api_secret),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def collect(self, target: TargetOrganization) -> list[Asset]:
        if not self.is_configured():
            logger.warning(
                f"[{self.name}] CENSYS_API_ID/CENSYS_API_SECRET missing. Skipping Censys collector."
            )
            return []

        domain = normalize_domain(target.domain)
        query = f"services.tls.certificates.leaf_data.subject.common_name: {domain}"
        logger.info(f"[{self.name}] querying indexed data for {domain}")

        try:
            data = self._search(query)
        except requests.RequestException as exc:
            logger.error(f"[{self.name}] request failed for {domain}: {exc}")
            return []
        finally:
            safe_sleep(self.delay_seconds)

        hits = data.get("result", {}).get("hits", [])
        assets: list[Asset] = []

        for hit in hits:
            ip = hit.get("ip")
            services = hit.get("services", [])
            ports = [s.get("port") for s in services if s.get("port")]
            protocols = list({s.get("service_name", "") for s in services if s.get("service_name")})

            assets.append(
                Asset(
                    company_name=target.company_name,
                    root_domain=domain,
                    asset_type=AssetType.SERVICE,
                    value=ip or domain,
                    ip_addresses=[ip] if ip else [],
                    ports=ports,
                    protocols=protocols,
                    sources=[self.name],
                    tags=["censys_indexed_observation"],
                    raw={
                        "services": services,
                        "note": "Indexed public observation, not independently validated.",
                    },
                )
            )

        logger.info(f"[{self.name}] found {len(assets)} indexed host(s) for {domain}")
        return assets
