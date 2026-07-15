"""Transparent, rule-based scoring engine.

Turns normalized assets into cautiously-worded Findings, then rolls
those up into a per-company score/rating. All wording deliberately
avoids definitive exploitability claims — see the WORDING NOTE below.

WORDING NOTE: because this tool never performs active validation, no
finding may claim a system "is vulnerable" or "can be exploited".
Language stays in the register of "publicly visible", "appears to",
"may indicate", "should be reviewed", "requires validation".
"""

from __future__ import annotations

from passive_osint.logging_setup import get_logger
from passive_osint.models import (
    Asset,
    AssetType,
    CompanyScore,
    Confidence,
    Finding,
    Rating,
    Severity,
)

logger = get_logger(__name__)

RISKY_PORTS: dict[int, tuple[str, int]] = {
    3389: ("Exposed RDP (3389)", 40),
    5900: ("Exposed VNC (5900)", 40),
    445: ("Exposed SMB (445)", 35),
    1433: ("Exposed MSSQL database (1433)", 35),
    3306: ("Exposed MySQL database (3306)", 35),
    5432: ("Exposed PostgreSQL database (5432)", 35),
    6379: ("Exposed Redis (6379)", 35),
    27017: ("Exposed MongoDB (27017)", 35),
}

REMOTE_ACCESS_PRODUCT_KEYWORDS: dict[str, int] = {
    "fortinet": 35,
    "fortigate": 35,
    "pulse secure": 35,
    "ivanti": 35,
    "sonicwall": 35,
    "cisco asa": 35,
    "globalprotect": 35,
    "openvpn": 35,
    "wireguard": 35,
}

LEGACY_MS_KEYWORDS: dict[str, int] = {
    "owa": 30,
    "exchange": 30,
    "rdweb": 30,
    "adfs": 30,
}

INTERESTING_SUBDOMAIN_KEYWORDS: dict[str, int] = {
    kw: 15
    for kw in [
        "admin",
        "vpn",
        "remote",
        "rdp",
        "citrix",
        "owa",
        "mail",
        "dev",
        "test",
        "stage",
        "staging",
        "old",
        "backup",
        "intranet",
    ]
}

WEAK_DMARC_NONE_SCORE = 15
MISSING_DMARC_SCORE = 20
NO_SPF_SCORE = 10
EXPIRED_CERT_SCORE = 10
CERT_EXPIRING_SOON_SCORE = 10
PUBLIC_VULN_METADATA_SCORE = 25


def _score_service_asset(asset: Asset) -> list[Finding]:
    findings: list[Finding] = []
    product_text = " ".join(asset.products).lower()

    for port in asset.ports:
        if port in RISKY_PORTS:
            title, impact = RISKY_PORTS[port]
            findings.append(
                Finding(
                    company_name=asset.company_name,
                    title=title,
                    description=(
                        f"A publicly indexed service on {asset.value} appears to expose "
                        f"port {port}, which is commonly associated with this service type. "
                        "This is an indexed observation, not an independently validated finding."
                    ),
                    asset=asset.value,
                    evidence=f"Indexed port {port} observed via {', '.join(asset.sources)}.",
                    source=", ".join(asset.sources),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    recommendation=(
                        "Confirm whether this exposure is intended, restrict access via "
                        "firewall rules where possible, and enforce MFA on any remote access."
                    ),
                    tags=["risky_port", str(port)],
                    score_impact=impact,
                )
            )

    for keyword, impact in REMOTE_ACCESS_PRODUCT_KEYWORDS.items():
        if keyword in product_text:
            findings.append(
                Finding(
                    company_name=asset.company_name,
                    title=f"Publicly visible remote access / VPN product ({keyword})",
                    description=(
                        f"A publicly indexed service on {asset.value} appears to be running "
                        f"a remote access or VPN product associated with '{keyword}'. Product "
                        "and version strings come from a third-party index and are not "
                        "independently verified."
                    ),
                    asset=asset.value,
                    evidence=f"Product string '{', '.join(asset.products)}' observed via {', '.join(asset.sources)}.",
                    source=", ".join(asset.sources),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    recommendation=(
                        "Verify the patch level of this remote access product, confirm MFA "
                        "is enforced, and review whether public exposure is required."
                    ),
                    tags=["remote_access_product", keyword],
                    score_impact=impact,
                )
            )

    for keyword, impact in LEGACY_MS_KEYWORDS.items():
        if keyword in product_text or keyword in asset.value.lower():
            findings.append(
                Finding(
                    company_name=asset.company_name,
                    title=f"Publicly visible legacy Microsoft remote access surface ({keyword.upper()})",
                    description=(
                        f"{asset.value} appears to expose a service associated with "
                        f"'{keyword.upper()}'. This is an indexed observation that may "
                        "indicate a legacy remote access surface worth reviewing."
                    ),
                    asset=asset.value,
                    evidence=f"Keyword '{keyword}' observed in indexed data via {', '.join(asset.sources)}.",
                    source=", ".join(asset.sources),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    recommendation=(
                        "Review patch level, confirm MFA is enforced, and evaluate whether "
                        "this legacy surface should remain internet-facing."
                    ),
                    tags=["legacy_ms_remote_access", keyword],
                    score_impact=impact,
                )
            )

    vulns = asset.raw.get("vulns") if isinstance(asset.raw, dict) else None
    if vulns:
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="Public vulnerability index metadata associated with a service",
                description=(
                    f"A third-party index lists possible vulnerability metadata associated "
                    f"with {asset.value}. This is public index metadata, not independently "
                    "validated, and should not be treated as a confirmed vulnerability."
                ),
                asset=asset.value,
                evidence=f"Index metadata references: {', '.join(vulns)}.",
                source=", ".join(asset.sources),
                severity=Severity.CRITICAL_INTEREST,
                confidence=Confidence.LOW,
                recommendation=(
                    "Treat as a lead for a formal, authorized vulnerability assessment — "
                    "do not treat as confirmed without independent validation."
                ),
                tags=["public_vuln_metadata"],
                score_impact=PUBLIC_VULN_METADATA_SCORE,
            )
        )

    return findings


def _score_subdomain_asset(asset: Asset) -> list[Finding]:
    findings: list[Finding] = []
    value_lower = asset.value.lower()
    label = value_lower.split(".")[0]

    if label in INTERESTING_SUBDOMAIN_KEYWORDS:
        impact = INTERESTING_SUBDOMAIN_KEYWORDS[label]
        findings.append(
            Finding(
                company_name=asset.company_name,
                title=f"Interesting subdomain naming pattern: '{label}'",
                description=(
                    f"The subdomain {asset.value} was discovered via certificate "
                    f"transparency logs. Its naming pattern ('{label}') may indicate a "
                    "notable function (administration, remote access, or a non-production "
                    "environment) that could be worth reviewing."
                ),
                asset=asset.value,
                evidence=f"Discovered via {', '.join(asset.sources)}.",
                source=", ".join(asset.sources),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                recommendation="Confirm ownership and intended exposure of this subdomain.",
                tags=["interesting_subdomain", label],
                score_impact=impact,
            )
        )
    return findings


def _score_email_security_asset(asset: Asset) -> list[Finding]:
    findings: list[Finding] = []
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    spf_present = raw.get("spf_present", True)
    dmarc_present = raw.get("dmarc_present", True)
    dmarc_policy = raw.get("dmarc_policy")

    if not dmarc_present:
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="Missing DMARC record",
                description=(
                    f"No DMARC TXT record was found at _dmarc.{asset.value}. Missing DMARC "
                    "may increase exposure to email spoofing/phishing using this domain."
                ),
                asset=asset.value,
                evidence="No DMARC TXT record returned by public DNS lookup.",
                source=", ".join(asset.sources),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                recommendation="Publish a DMARC record starting at p=none for monitoring, then move to quarantine/reject.",
                tags=["missing_dmarc"],
                score_impact=MISSING_DMARC_SCORE,
            )
        )
    elif dmarc_policy == "none":
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="Weak DMARC policy (p=none)",
                description=(
                    f"{asset.value} publishes a DMARC record with policy 'none', which "
                    "means non-compliant email is only monitored, not blocked."
                ),
                asset=asset.value,
                evidence=f"DMARC record: {raw.get('dmarc_record', 'p=none')}",
                source=", ".join(asset.sources),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                recommendation="Consider moving DMARC policy toward quarantine or reject once monitoring confirms legitimate senders are covered.",
                tags=["weak_dmarc_policy"],
                score_impact=WEAK_DMARC_NONE_SCORE,
            )
        )

    if not spf_present:
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="No SPF record found",
                description=f"No SPF TXT record ('v=spf1') was found for {asset.value}.",
                asset=asset.value,
                evidence="No v=spf1 TXT record returned by public DNS lookup.",
                source=", ".join(asset.sources),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                recommendation="Publish an SPF record listing authorized sending sources.",
                tags=["no_spf"],
                score_impact=NO_SPF_SCORE,
            )
        )

    return findings


def _score_certificate_asset(asset: Asset) -> list[Finding]:
    findings: list[Finding] = []
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    if raw.get("expired"):
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="Certificate appears expired",
                description=f"A certificate associated with {asset.value} appears expired based on indexed data.",
                asset=asset.value,
                evidence="Certificate transparency / index metadata indicates expiry.",
                source=", ".join(asset.sources),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                recommendation="Confirm certificate status and renew if the service is still in use.",
                tags=["expired_certificate"],
                score_impact=EXPIRED_CERT_SCORE,
            )
        )
    elif raw.get("expiring_within_30_days"):
        findings.append(
            Finding(
                company_name=asset.company_name,
                title="Certificate expiring soon",
                description=f"A certificate associated with {asset.value} appears to expire within 30 days.",
                asset=asset.value,
                evidence="Certificate transparency / index metadata indicates near-term expiry.",
                source=", ".join(asset.sources),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                recommendation="Schedule certificate renewal ahead of expiry.",
                tags=["expiring_certificate"],
                score_impact=CERT_EXPIRING_SOON_SCORE,
            )
        )
    return findings


def generate_findings(assets: list[Asset]) -> list[Finding]:
    """Generate cautiously-worded findings for every meaningful scoring event."""
    findings: list[Finding] = []
    for asset in assets:
        if asset.asset_type == AssetType.SERVICE:
            findings.extend(_score_service_asset(asset))
        elif asset.asset_type == AssetType.SUBDOMAIN:
            findings.extend(_score_subdomain_asset(asset))
        elif asset.asset_type == AssetType.EMAIL_SECURITY:
            findings.extend(_score_email_security_asset(asset))
        elif asset.asset_type == AssetType.CERTIFICATE:
            findings.extend(_score_certificate_asset(asset))

    logger.info(f"Generated {len(findings)} finding(s) from {len(assets)} asset(s)")
    return findings


def _rating_for_score(score: int) -> Rating:
    if score <= 30:
        return Rating.LOW
    if score <= 60:
        return Rating.MEDIUM
    if score <= 85:
        return Rating.HIGH
    return Rating.PRIORITY_LEAD


def score_company(
    company_name: str, domain: str, findings: list[Finding], cap_score: int = 100
) -> CompanyScore:
    """Roll up findings for one company into a capped total score + rating."""
    total = sum(f.score_impact for f in findings)
    total = max(0, min(total, cap_score))

    high_interest_count = sum(
        1 for f in findings if f.severity in (Severity.HIGH, Severity.CRITICAL_INTEREST)
    )
    rating = _rating_for_score(total)

    if not findings:
        summary = (
            f"No notable passive exposure indicators were identified for {domain} "
            "based on the sources queried in this run."
        )
    else:
        summary = (
            f"{len(findings)} finding(s) identified for {domain}, including "
            f"{high_interest_count} high-interest item(s). Overall passive exposure "
            f"score: {total}/100 ({rating.value})."
        )

    return CompanyScore(
        company_name=company_name,
        domain=domain,
        total_score=total,
        rating=rating,
        finding_count=len(findings),
        high_interest_count=high_interest_count,
        summary=summary,
    )
