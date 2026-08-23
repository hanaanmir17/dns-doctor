"""Real, live-network integration tests for app/dns_ops.py.

These actually query public DNS infrastructure for well-known, stable
domains. They are marked with `network` so they can be filtered out in
network-restricted environments, e.g.:

    pytest -m "not network"

but should be run for real whenever network access is available, since they
are the only tests that prove real DNS resolution (via dnspython) actually
works end to end.
"""

import pytest

from app import dns_ops

pytestmark = pytest.mark.network


def test_query_a_record_for_google_returns_results():
    results = dns_ops.query_record("google.com", "A")
    assert isinstance(results, list)
    assert len(results) > 0


def test_query_ns_record_for_google_returns_results():
    results = dns_ops.query_record("google.com", "NS")
    assert len(results) > 0
    assert all(isinstance(ns, str) for ns in results)


def test_resolve_all_for_google_has_a_and_mx():
    result = dns_ops.resolve_all("google.com")
    assert len(result["A"]) > 0
    assert len(result["MX"]) > 0
    # MX entries should be parsed into priority/exchange dicts.
    assert "priority" in result["MX"][0]
    assert "exchange" in result["MX"][0]


def test_resolve_all_for_cloudflare_has_ns():
    result = dns_ops.resolve_all("cloudflare.com")
    assert len(result["NS"]) > 0


def test_compare_resolvers_returns_all_three_and_all_nonempty_a():
    comparison = dns_ops.compare_resolvers("cloudflare.com")
    assert set(comparison.keys()) == {"Google (8.8.8.8)", "Cloudflare (1.1.1.1)", "System Default"}
    for resolver_name, data in comparison.items():
        assert len(data["A"]) > 0, f"{resolver_name} returned no A records for cloudflare.com"


def test_query_against_specific_resolver_ip_google_dns():
    # Explicitly exercise the resolver_ip parameter against Google's resolver.
    results = dns_ops.query_record("google.com", "A", resolver_ip="8.8.8.8")
    assert len(results) > 0


def test_query_against_specific_resolver_ip_cloudflare_dns():
    results = dns_ops.query_record("google.com", "A", resolver_ip="1.1.1.1")
    assert len(results) > 0


def test_nxdomain_raises_dns_query_error_with_nxdomain_kind():
    bogus_domain = "this-domain-should-not-exist-dnsdoctor-test.invalid"
    with pytest.raises(dns_ops.DNSQueryError) as excinfo:
        dns_ops.query_record(bogus_domain, "A")
    assert excinfo.value.kind == "nxdomain"


def test_full_pipeline_for_google_produces_findings_without_crashing():
    """End-to-end smoke test: real resolution -> parsing -> findings, using
    a real, well-known domain, wired together the same way routes.py does."""
    from app.findings import generate_findings

    domain = "google.com"
    records = dns_ops.resolve_all(domain)
    records.pop("_errors", None)
    resolver_comparison = dns_ops.compare_resolvers(domain)
    spf = dns_ops.parse_spf(records.get("TXT", []))

    try:
        dmarc_txt = dns_ops.query_record(f"_dmarc.{domain}", "TXT")
    except dns_ops.DNSQueryError:
        dmarc_txt = []
    dmarc = dns_ops.parse_dmarc(dmarc_txt)

    dkim = dns_ops.check_dkim_selectors(domain)

    data = {
        "records": records,
        "resolver_comparison": resolver_comparison,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
    }
    findings = generate_findings(data)
    assert isinstance(findings, list)
    # google.com has a real SPF record; a real SPF record should be found.
    assert spf["found"] is True
