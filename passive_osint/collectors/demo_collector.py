"""Demo/mock collector — generates realistic-looking sample data.

Used in --mode demo so the whole pipeline (normalization, scoring,
reporting) can be exercised end-to-end without any API keys and
without touching any external service. All values here are clearly
synthetic and are labeled as demo data throughout the output.
"""

from __future__ import annotations

from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import normalize_domain

logger = get_logger(__name__)

_DEMO_SUBDOMAIN_TEMPLATES = ["vpn", "owa", "mail", "dev", "remote", "admin", "test"]


class DemoCollector:
    """Not a BaseCollector subclass — invoked directly by the pipeline
    in demo mode instead of the real collector chain."""

    name = "demo"

    def collect(self, target: TargetOrganization) -> list[Asset]:
        domain = normalize_domain(target.domain)
        logger.info(f"[{self.name}] generating mock passive data for {domain}")

        assets: list[Asset] = []

        # Root domain
        assets.append(
            Asset(
                company_name=target.company_name,
                root_domain=domain,
                asset_type=AssetType.DOMAIN,
                value=domain,
                ip_addresses=["203.0.113.10"],
                sources=["demo"],
                tags=["demo_data"],
                raw={"note": "DEMO DATA — not a real observation."},
            )
        )

        # Subdomains discovered "via crt.sh" (mocked)
        for sub in _DEMO_SUBDOMAIN_TEMPLATES:
            name = f"{sub}.{domain}"
            assets.append(
                Asset(
                    company_name=target.company_name,
                    root_domain=domain,
                    asset_type=AssetType.SUBDOMAIN,
                    value=name,
                    sources=["demo"],
                    tags=["certificate_transparency", "discovered_subdomain", "demo_data"],
                    raw={"note": "DEMO DATA — not a real observation."},
                )
            )

        # Mock VPN/remote-access style service (demonstrates scoring)
        assets.append(
            Asset(
                company_name=target.company_name,
                root_domain=domain,
                asset_type=AssetType.SERVICE,
                value=f"vpn.{domain}:443",
                ip_addresses=["203.0.113.11"],
                ports=[443],
                protocols=["tcp"],
                products=["FortiGate SSL VPN"],
                sources=["demo"],
                tags=["shodan_indexed", "demo_data"],
                raw={
                    "note": "DEMO DATA — Public index metadata, not independently validated.",
                    "vulns": [],
                },
            )
        )

        # Mock legacy Exchange/OWA style service
        assets.append(
            Asset(
                company_name=target.company_name,
                root_domain=domain,
                asset_type=AssetType.SERVICE,
                value=f"owa.{domain}:443",
                ip_addresses=["203.0.113.12"],
                ports=[443],
                protocols=["tcp"],
                products=["Microsoft Exchange OWA"],
                sources=["demo"],
                tags=["shodan_indexed", "demo_data"],
                raw={"note": "DEMO DATA — Public index metadata, not independently validated."},
            )
        )

        # Mock weak email security posture
        assets.append(
            Asset(
                company_name=target.company_name,
                root_domain=domain,
                asset_type=AssetType.EMAIL_SECURITY,
                value=domain,
                sources=["demo"],
                tags=["weak_dmarc_policy_none"],
                raw={
                    "spf_present": True,
                    "dmarc_present": True,
                    "dmarc_policy": "none",
                    "dmarc_record": "v=DMARC1; p=none; (DEMO DATA)",
                    "note": "DEMO DATA — not a real observation.",
                },
            )
        )

        logger.info(f"[{self.name}] generated {len(assets)} mock asset(s) for {domain}")
        return assets
