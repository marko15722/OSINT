"""Generates the per-company Markdown exposure report."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, BaseLoader

from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, CompanyScore, Finding, TargetOrganization
from passive_osint.utils import ensure_dir, safe_filename

logger = get_logger(__name__)

DISCLAIMER = (
    "This report was generated using only passive publicly available information "
    "sources. No intrusive testing, scanning, exploitation, login attempts, or "
    "active vulnerability validation was performed."
)

REPORT_TEMPLATE = """\
# Passive External Exposure Summary: {{ target.company_name }}

## Disclaimer

{{ disclaimer }}

## Executive Summary

- Assets discovered: **{{ assets|length }}**
- Findings of interest: **{{ findings|length }}**
- High-interest findings: **{{ score.high_interest_count }}**
- Overall lead rating: **{{ score.rating.value | upper }}** ({{ score.total_score }}/100)

{{ score.summary }}

{% if is_demo %}
> **Note:** This report was generated in DEMO MODE using synthetic sample data.
> No real external queries were performed for this company.
{% endif %}

## Publicly Visible Assets

{% if assets %}
| Value | Type | IPs | Sources | Tags |
|---|---|---|---|---|
{% for a in assets -%}
| {{ a.value }} | {{ a.asset_type.value }} | {{ a.ip_addresses | join(", ") if a.ip_addresses else "-" }} | {{ a.sources | join(", ") }} | {{ a.tags | join(", ") if a.tags else "-" }} |
{% endfor %}
{% else %}
No publicly visible assets were discovered from the sources queried in this run.
{% endif %}

## Findings of Interest

{% if findings %}
{% for f in findings %}
### {{ loop.index }}. {{ f.title }}

- **Severity:** {{ f.severity.value }}
- **Confidence:** {{ f.confidence.value }}
- **Asset:** {{ f.asset }}
- **Evidence:** {{ f.evidence }}
- **Source:** {{ f.source }}

**Why it matters:** {{ f.description }}

**Recommended next step:** {{ f.recommendation }}

{% endfor %}
{% else %}
No findings were generated for this company based on the sources queried in this run.
{% endif %}

## Email and Domain Security Posture

{% if email_assets %}
{% for e in email_assets %}
- **Domain:** {{ e.value }}
  - SPF present: {{ e.raw.get("spf_present", "unknown") }}
  - DMARC present: {{ e.raw.get("dmarc_present", "unknown") }}
  - DMARC policy: {{ e.raw.get("dmarc_policy", "n/a") }}
{% endfor %}
{% else %}
No email security (SPF/DMARC) data was available for this domain in this run.
{% endif %}

## Recommended Next Steps

- Confirm asset ownership for all items listed above.
- Verify whether each exposure is intended and properly documented.
- Review patch level of any internet-facing remote access or database services.
- Enforce multi-factor authentication (MFA) on all remote access portals.
- Review firewall restrictions for services that do not need to be public.
- Improve DMARC/SPF policy where gaps were identified.
- Authorize a formal, hands-on assessment before any deeper technical testing.

## Passive Sources Used

{% for s in sources_used %}
- {{ s }}
{% endfor %}

## Confidence and Limitations

- Passive data can be stale relative to the target's current configuration.
- Third-party indexes (Shodan, Censys, VirusTotal, certificate transparency) may be incomplete.
- Findings in this report are indicators, not confirmed vulnerabilities.
- Formal, hands-on validation requires explicit authorization from the target organization.
"""


def _build_env() -> Environment:
    env = Environment(loader=BaseLoader(), trim_blocks=True, lstrip_blocks=True)
    return env


def render_report_markdown(
    target: TargetOrganization,
    assets: list[Asset],
    findings: list[Finding],
    score: CompanyScore,
    sources_used: list[str],
    is_demo: bool = False,
) -> str:
    env = _build_env()
    template = env.from_string(REPORT_TEMPLATE)
    email_assets = [a for a in assets if a.asset_type.value == "email_security"]
    return template.render(
        target=target,
        assets=assets,
        findings=findings,
        score=score,
        sources_used=sources_used,
        email_assets=email_assets,
        disclaimer=DISCLAIMER,
        is_demo=is_demo,
    )


def write_report(
    reports_dir: str,
    target: TargetOrganization,
    assets: list[Asset],
    findings: list[Finding],
    score: CompanyScore,
    sources_used: list[str],
    is_demo: bool = False,
) -> Path:
    ensure_dir(reports_dir)
    content = render_report_markdown(target, assets, findings, score, sources_used, is_demo)
    filename = f"{safe_filename(target.company_name)}_report.md"
    path = Path(reports_dir) / filename
    path.write_text(content, encoding="utf-8")
    logger.info(f"Wrote {path}")
    return path
