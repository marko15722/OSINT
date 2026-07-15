#!/usr/bin/env python3
"""passive-osint-lead-radar CLI entry point.

Usage:
    python main.py --input targets.csv --mode demo
    python main.py --input targets.csv --mode real
    python main.py --input targets.csv --mode real --output-dir output --reports-dir reports
    python main.py --input targets.csv --mode demo --company-limit 5

This tool is strictly passive. See README.md for the full safety and
legal boundaries.
"""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

from passive_osint.ai_prompt_generator import write_ai_prompt, write_outreach_email
from passive_osint.collectors.censys_collector import CensysCollector
from passive_osint.collectors.crtsh import CrtShCollector
from passive_osint.collectors.demo_collector import DemoCollector
from passive_osint.collectors.dns_collector import DnsCollector
from passive_osint.collectors.shodan_collector import ShodanCollector
from passive_osint.collectors.virustotal_collector import VirusTotalCollector
from passive_osint.config import AppConfig, load_config
from passive_osint.logging_setup import get_logger, setup_logging
from passive_osint.models import Asset, AssetType, CompanyScore, Finding, TargetOrganization
from passive_osint.normalizer import normalize_assets
from passive_osint.report_generator import write_report
from passive_osint.scoring import generate_findings, score_company
from passive_osint.storage import write_json, write_run_summary
from passive_osint.utils import ensure_dir

logger = get_logger("main")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="passive-osint-lead-radar",
        description="Strictly passive OSINT lead/exposure radar for cybersecurity business development.",
    )
    parser.add_argument("--input", required=True, help="Path to the input targets CSV file.")
    parser.add_argument(
        "--mode",
        choices=["demo", "real"],
        default=None,
        help="demo = synthetic sample data, no API calls. real = live passive API/collector calls.",
    )
    parser.add_argument("--output-dir", default="output", help="Directory for JSON output files.")
    parser.add_argument("--reports-dir", default="reports", help="Directory for Markdown reports.")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml.")
    parser.add_argument("--env-file", default=".env", help="Path to .env file.")
    parser.add_argument(
        "--company-limit", type=int, default=None, help="Only process the first N companies."
    )
    parser.add_argument("--debug", action="store_true", help="Enable debug logging.")
    return parser.parse_args(argv)


def load_targets(csv_path: str) -> list[TargetOrganization]:
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Input CSV not found: {csv_path}")

    targets: list[TargetOrganization] = []
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if not row.get("company_name") or not row.get("domain"):
                logger.warning(f"Skipping row with missing company_name/domain: {row}")
                continue
            targets.append(
                TargetOrganization(
                    company_name=row["company_name"].strip(),
                    domain=row["domain"].strip(),
                    country=(row.get("country") or "").strip() or None,
                    industry=(row.get("industry") or "").strip() or None,
                    notes=(row.get("notes") or "").strip() or None,
                )
            )
    return targets


def build_real_collectors(config: AppConfig) -> list:
    """Build the real-mode collector chain. crt.sh and DNS need no keys;
    the API-backed collectors self-report as unconfigured if keys are missing."""
    crtsh = CrtShCollector(
        timeout=config.request_timeout_seconds,
        delay_seconds=config.rate_limits.crtsh_delay_seconds,
    )
    shodan = ShodanCollector(
        api_key=config.shodan_api_key,
        timeout=config.request_timeout_seconds,
        delay_seconds=config.rate_limits.shodan_delay_seconds,
    )
    censys = CensysCollector(
        api_id=config.censys_api_id,
        api_secret=config.censys_api_secret,
        timeout=config.request_timeout_seconds,
        delay_seconds=config.rate_limits.censys_delay_seconds,
    )
    virustotal = VirusTotalCollector(
        api_key=config.virustotal_api_key,
        timeout=config.request_timeout_seconds,
        delay_seconds=config.rate_limits.virustotal_delay_seconds,
    )
    return [crtsh, shodan, censys, virustotal]


def collect_for_target_real(
    target: TargetOrganization, config: AppConfig, warnings: list[str]
) -> list[Asset]:
    assets: list[Asset] = []
    collectors = build_real_collectors(config)

    for collector in collectors:
        if not collector.is_configured():
            msg = f"[WARN] {collector.name} not configured. Skipping {collector.name} collector."
            logger.warning(msg)
            warnings.append(msg)
            continue
        assets.extend(collector.safe_collect(target))

    # DNS collector runs last and needs to know about subdomains crt.sh found,
    # so known/discovered names are resolved but nothing is brute forced.
    known_names = [a.value for a in assets if a.asset_type in (AssetType.SUBDOMAIN, AssetType.DOMAIN)]
    dns_collector = DnsCollector(
        timeout=config.request_timeout_seconds,
        delay_seconds=config.rate_limits.dns_delay_seconds,
        known_names=known_names,
    )
    assets.extend(dns_collector.safe_collect(target))

    return assets


def run(args: argparse.Namespace) -> int:
    config = load_config(args.config, args.env_file)
    mode = args.mode or config.default_mode
    setup_logging(debug=args.debug)

    logger.info(f"Loading targets from {args.input}")
    try:
        targets = load_targets(args.input)
    except FileNotFoundError as exc:
        logger.error(str(exc))
        return 1

    if args.company_limit:
        targets = targets[: args.company_limit]
    targets = targets[: config.max_targets_per_run]

    if not targets:
        logger.error("No valid targets found in input CSV.")
        return 1

    ensure_dir(args.output_dir)
    ensure_dir(args.reports_dir)

    started_at = datetime.now(timezone.utc)
    warnings: list[str] = []

    all_normalized_assets: list[Asset] = []
    all_findings: list[Finding] = []
    all_scores: list[CompanyScore] = []

    demo_collector = DemoCollector()

    for target in targets:
        logger.info(f"Processing {target.company_name} ({target.domain})")

        if mode == "demo":
            raw_assets = demo_collector.collect(target)
            sources_used = ["demo (synthetic sample data)"]
        else:
            raw_assets = collect_for_target_real(target, config, warnings)
            sources_used = sorted({s for a in raw_assets for s in a.sources}) or ["none (all collectors skipped)"]

        normalized = normalize_assets(raw_assets)
        findings = generate_findings(normalized)
        score = score_company(target.company_name, target.domain, findings, config.cap_score)

        logger.info(f"Generated {len(findings)} findings for {target.company_name}")

        all_normalized_assets.extend(normalized)
        all_findings.extend(findings)
        all_scores.append(score)

        write_report(
            args.reports_dir, target, normalized, findings, score, sources_used, is_demo=(mode == "demo")
        )
        write_ai_prompt(args.reports_dir, target, normalized, findings, score, sources_used)
        if config.reporting.include_outreach_email:
            write_outreach_email(
                args.reports_dir,
                target,
                score,
                config.reporting.sender_name,
                config.reporting.sender_company,
                config.reporting.sender_email,
            )

    write_json(args.output_dir, "normalized_assets.json", all_normalized_assets)
    write_json(args.output_dir, "findings.json", all_findings)
    write_json(args.output_dir, "company_scores.json", all_scores)
    write_run_summary(
        args.output_dir,
        mode=mode,
        companies_processed=len(targets),
        total_assets=len(all_normalized_assets),
        total_findings=len(all_findings),
        warnings=warnings,
        started_at=started_at,
    )

    logger.info("Run complete.")
    logger.info(
        "This tool is passive-only: no scanning, exploitation, or intrusive testing was performed."
    )
    return 0


def main() -> None:
    args = parse_args()
    sys.exit(run(args))


if __name__ == "__main__":
    main()
