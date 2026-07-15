from passive_osint.models import Asset, AssetType
from passive_osint.scoring import generate_findings, score_company


def _service_asset(**overrides) -> Asset:
    defaults = dict(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.SERVICE,
        value="vpn.acme.com:3389",
        ports=[3389],
        sources=["shodan"],
    )
    defaults.update(overrides)
    return Asset(**defaults)


def _email_asset(**overrides) -> Asset:
    defaults = dict(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.EMAIL_SECURITY,
        value="acme.com",
        sources=["dns"],
        raw={"spf_present": True, "dmarc_present": True, "dmarc_policy": "none"},
    )
    defaults.update(overrides)
    return Asset(**defaults)


def test_scoring_flags_risky_port():
    asset = _service_asset(ports=[3389])
    findings = generate_findings([asset])
    assert any("RDP" in f.title for f in findings)
    assert any(f.score_impact == 40 for f in findings)


def test_scoring_flags_database_port():
    asset = _service_asset(ports=[3306], value="db.acme.com:3306")
    findings = generate_findings([asset])
    assert any("MySQL" in f.title for f in findings)


def test_scoring_flags_weak_dmarc():
    asset = _email_asset()
    findings = generate_findings([asset])
    assert any("Weak DMARC" in f.title for f in findings)
    assert any(f.score_impact == 15 for f in findings)


def test_scoring_flags_missing_dmarc():
    asset = _email_asset(raw={"spf_present": True, "dmarc_present": False, "dmarc_policy": None})
    findings = generate_findings([asset])
    assert any("Missing DMARC" in f.title for f in findings)
    assert any(f.score_impact == 20 for f in findings)


def test_company_score_caps_at_100():
    assets = [_service_asset(ports=[3389, 445, 1433], value=f"host{i}.acme.com:1") for i in range(5)]
    all_findings = []
    for a in assets:
        all_findings.extend(generate_findings([a]))
    score = score_company("Acme Co", "acme.com", all_findings, cap_score=100)
    assert score.total_score <= 100


def test_company_score_rating_thresholds():
    findings = generate_findings([_service_asset(ports=[3389])])  # 40 points
    score = score_company("Acme Co", "acme.com", findings)
    assert score.rating.value == "medium"
