from passive_osint.models import (
    Asset,
    AssetType,
    CompanyScore,
    Confidence,
    Finding,
    Rating,
    Severity,
    TargetOrganization,
)
from passive_osint.report_generator import render_report_markdown


def test_report_generation_creates_expected_sections():
    target = TargetOrganization(company_name="Acme Co", domain="acme.com")
    assets = [
        Asset(
            company_name="Acme Co",
            root_domain="acme.com",
            asset_type=AssetType.SUBDOMAIN,
            value="vpn.acme.com",
            sources=["crt.sh"],
        )
    ]
    findings = [
        Finding(
            company_name="Acme Co",
            title="Exposed RDP (3389)",
            description="desc",
            asset="vpn.acme.com:3389",
            evidence="evidence",
            source="shodan",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            recommendation="rec",
            score_impact=40,
        )
    ]
    score = CompanyScore(
        company_name="Acme Co",
        domain="acme.com",
        total_score=40,
        rating=Rating.MEDIUM,
        finding_count=1,
        high_interest_count=1,
        summary="Test summary",
    )

    report = render_report_markdown(target, assets, findings, score, ["crt.sh"])

    assert "# Passive External Exposure Summary: Acme Co" in report
    assert "## Disclaimer" in report
    assert "No intrusive testing" in report
    assert "## Executive Summary" in report
    assert "## Publicly Visible Assets" in report
    assert "## Findings of Interest" in report
    assert "Exposed RDP (3389)" in report
    assert "## Email and Domain Security Posture" in report
    assert "## Recommended Next Steps" in report
    assert "## Passive Sources Used" in report
    assert "## Confidence and Limitations" in report
