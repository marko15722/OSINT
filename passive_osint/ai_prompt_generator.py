"""Generates an AI-ready prompt file and a conservative outreach email draft
for each company. Neither of these calls an LLM directly — they produce
Markdown that a human (or a separate LLM call) can use as-is."""

from __future__ import annotations

import json
from pathlib import Path

from passive_osint.logging_setup import get_logger
from passive_osint.models import Asset, CompanyScore, Finding, TargetOrganization
from passive_osint.report_generator import DISCLAIMER
from passive_osint.utils import ensure_dir, safe_filename

logger = get_logger(__name__)

AI_INSTRUCTIONS = """\
You are writing a professional passive OSINT external exposure summary.

Rules:
- Do not invent findings.
- Do not claim exploitation.
- Do not claim confirmed vulnerabilities.
- Use cautious wording.
- Mention that all data came from passive public sources.
- Produce an executive-friendly summary.
- Produce a technical appendix.
- Produce a short outreach email.
"""


def build_ai_prompt(
    target: TargetOrganization,
    assets: list[Asset],
    findings: list[Finding],
    score: CompanyScore,
    sources_used: list[str],
) -> str:
    structured = {
        "company_name": target.company_name,
        "domain": target.domain,
        "score": score.total_score,
        "rating": score.rating.value,
        "findings": [json.loads(f.model_dump_json()) for f in findings],
        "assets": [json.loads(a.model_dump_json()) for a in assets],
        "sources": sources_used,
        "confidence_notes": [
            "Passive data can be stale.",
            "Third-party indexes may be incomplete.",
            "Findings are indicators, not confirmed vulnerabilities.",
            "Formal validation requires authorization.",
        ],
        "disclaimer": DISCLAIMER,
    }

    data_block = json.dumps(structured, indent=2, default=str)

    return (
        f"# AI Prompt Input: {target.company_name}\n\n"
        f"```json\n{data_block}\n```\n\n"
        f"## Instructions\n\n{AI_INSTRUCTIONS}"
    )


def write_ai_prompt(
    reports_dir: str,
    target: TargetOrganization,
    assets: list[Asset],
    findings: list[Finding],
    score: CompanyScore,
    sources_used: list[str],
) -> Path:
    ensure_dir(reports_dir)
    content = build_ai_prompt(target, assets, findings, score, sources_used)
    filename = f"{safe_filename(target.company_name)}_ai_prompt.md"
    path = Path(reports_dir) / filename
    path.write_text(content, encoding="utf-8")
    logger.info(f"Wrote {path}")
    return path


def build_outreach_email(
    target: TargetOrganization,
    score: CompanyScore,
    sender_name: str,
    sender_company: str,
    sender_email: str,
) -> str:
    return f"""\
Subject: Public external exposure review for {target.company_name}

Hello,

We are {sender_company}, an IT and cybersecurity services provider. During a \
passive review of publicly available internet data, we noticed a few \
indicators associated with {target.company_name} that may be worth reviewing \
from an external exposure perspective.

We did not perform any intrusive testing, scanning, login attempts, or \
exploitation. The observations are based only on public sources such as \
certificate transparency logs, DNS records, and internet exposure indexes.

If useful, we can provide a short external exposure review and help validate \
whether these publicly visible services are intended, patched, and properly \
protected.

Kind regards,
{sender_name}
{sender_company}
{sender_email}
"""


def write_outreach_email(
    reports_dir: str,
    target: TargetOrganization,
    score: CompanyScore,
    sender_name: str,
    sender_company: str,
    sender_email: str,
) -> Path:
    ensure_dir(reports_dir)
    content = build_outreach_email(target, score, sender_name, sender_company, sender_email)
    filename = f"{safe_filename(target.company_name)}_outreach_email.md"
    path = Path(reports_dir) / filename
    path.write_text(content, encoding="utf-8")
    logger.info(f"Wrote {path}")
    return path
