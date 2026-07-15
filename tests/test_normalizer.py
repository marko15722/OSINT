from passive_osint.models import Asset, AssetType
from passive_osint.normalizer import normalize_assets


def test_normalizer_deduplicates_subdomains_across_sources():
    a1 = Asset(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.SUBDOMAIN,
        value="VPN.Acme.com",
        sources=["crt.sh"],
        tags=["certificate_transparency"],
    )
    a2 = Asset(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.SUBDOMAIN,
        value="vpn.acme.com.",
        sources=["shodan"],
        tags=["shodan_indexed"],
    )

    result = normalize_assets([a1, a2])

    assert len(result) == 1
    merged = result[0]
    assert merged.value == "vpn.acme.com"
    assert set(merged.sources) == {"crt.sh", "shodan"}
    assert set(merged.tags) == {"certificate_transparency", "shodan_indexed"}


def test_normalizer_keeps_distinct_assets_separate():
    a1 = Asset(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.SUBDOMAIN,
        value="vpn.acme.com",
        sources=["crt.sh"],
    )
    a2 = Asset(
        company_name="Acme Co",
        root_domain="acme.com",
        asset_type=AssetType.SUBDOMAIN,
        value="mail.acme.com",
        sources=["crt.sh"],
    )

    result = normalize_assets([a1, a2])
    assert len(result) == 2
