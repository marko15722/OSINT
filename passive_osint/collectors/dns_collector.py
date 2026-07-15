"""Low-volume public DNS lookups for known domains/subdomains.

Only resolves names that are already known (the root domain, plus
whatever crt.sh already discovered) — never brute forces or guesses
subdomains. This keeps DNS query volume low and non-intrusive.
"""

from __future__ import annotations

import dns.exception
import dns.resolver

from passive_osint.collectors.base import BaseCollector
from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, AssetType, TargetOrganization
from passive_osint.utils import normalize_domain, safe_sleep

logger = get_logger(__name__)

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]


class DnsCollector(BaseCollector):
    name = "dns"

    def __init__(self, timeout: int = 10, delay_seconds: float = 0.2, known_names: list[str] | None = None):
        self.timeout = timeout
        self.delay_seconds = delay_seconds
        # Populated by the pipeline after crt.sh runs, so DNS only looks
        # up names that are already publicly known — never guessed.
        self.known_names = known_names or []
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout
        self.resolver.timeout = timeout

    def is_configured(self) -> bool:
        return True

    def _lookup(self, name: str, rtype: str) -> list[str]:
        try:
            answers = self.resolver.resolve(name, rtype)
            return [str(r).rstrip(".") for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return []
        except dns.exception.DNSException as exc:
            logger.debug(f"[{self.name}] lookup failed for {name} {rtype}: {exc}")
            return []

    def _email_security_asset(self, target: TargetOrganization, domain: str) -> Asset | None:
        txt_records = self._lookup(domain, "TXT")
        safe_sleep(self.delay_seconds)
        dmarc_records = self._lookup(f"_dmarc.{domain}", "TXT")
        safe_sleep(self.delay_seconds)

        spf_present = any("v=spf1" in r.lower() for r in txt_records)
        dmarc_txt = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), None)

        dmarc_policy = None
        if dmarc_txt:
            for part in dmarc_txt.split(";"):
                part = part.strip()
                if part.lower().startswith("p="):
                    dmarc_policy = part.split("=", 1)[1].strip().lower()
                    break

        tags = []
        if not spf_present:
            tags.append("no_spf")
        if not dmarc_txt:
            tags.append("missing_dmarc")
        elif dmarc_policy == "none":
            tags.append("weak_dmarc_policy_none")
        elif dmarc_policy in ("quarantine", "reject"):
            tags.append(f"dmarc_policy_{dmarc_policy}")

        return Asset(
            company_name=target.company_name,
            root_domain=domain,
            asset_type=AssetType.EMAIL_SECURITY,
            value=domain,
            sources=[self.name],
            tags=tags,
            raw={
                "spf_present": spf_present,
                "dmarc_present": dmarc_txt is not None,
                "dmarc_policy": dmarc_policy,
                "dmarc_record": dmarc_txt,
            },
        )

    def collect(self, target: TargetOrganization) -> list[Asset]:
        domain = normalize_domain(target.domain)
        names_to_check = sorted({domain, *[normalize_domain(n) for n in self.known_names]})
        logger.info(f"[{self.name}] resolving DNS for {len(names_to_check)} known name(s) under {domain}")

        assets: list[Asset] = []

        for name in names_to_check:
            record_data: dict[str, list[str]] = {}
            for rtype in RECORD_TYPES:
                values = self._lookup(name, rtype)
                if values:
                    record_data[rtype] = values
                safe_sleep(self.delay_seconds)

            if not record_data:
                continue

            ip_addresses = record_data.get("A", []) + record_data.get("AAAA", [])
            assets.append(
                Asset(
                    company_name=target.company_name,
                    root_domain=domain,
                    asset_type=AssetType.DNS_RECORD,
                    value=name,
                    ip_addresses=ip_addresses,
                    sources=[self.name],
                    tags=["dns_record"],
                    raw=record_data,
                )
            )

        email_asset = self._email_security_asset(target, domain)
        if email_asset:
            assets.append(email_asset)

        logger.info(f"[{self.name}] completed DNS collection for {domain}")
        return assets
