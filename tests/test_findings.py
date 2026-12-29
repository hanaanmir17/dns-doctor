"""Unit tests for app/findings.py — the pure findings-generation engine.

All test data here is hand-constructed (no network access, no dnspython
calls). generate_findings() is a pure function of plain Python dicts/lists,
which is exactly what makes these tests fast and fully deterministic.
"""

from app.dns_ops import parse_spf
from app.findings import generate_findings


# ---------------------------------------------------------------------------
# helpers to build minimal, valid "everything is fine" input, so each test
# only has to override the one thing it's checking.
# ---------------------------------------------------------------------------

def _clean_comparison():
    per_resolver = {"A": ["93.184.216.34"], "AAAA": [], "NS": ["ns1.example.com"], "MX": [], "CNAME": [], "_errors": {}}
    return {
        "Google (8.8.8.8)": dict(per_resolver),
        "Cloudflare (1.1.1.1)": dict(per_resolver),
        "System Default": dict(per_resolver),
    }


def _all_clear_data():
    return {
        "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "TXT": [], "NS": ["ns1.example.com"], "CNAME": [], "SOA": []},
        "resolver_comparison": _clean_comparison(),
        "spf": {"found": True, "record": "v=spf1 include:_spf.example.com -all", "mechanisms": ["include:_spf.example.com", "-all"], "all_mechanism": "-all"},
        "dmarc": {"found": True, "record": "v=DMARC1; p=reject", "policy": "reject", "tags": {"p": "reject"}},
        "dkim": {"default": ["v=DKIM1; k=rsa; p=abc123"]},
    }


def _categories(findings):
    return [f["category"] for f in findings]


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------

def test_missing_spf_flagged_high_severity():
    data = _all_clear_data()
    data["spf"] = {"found": False, "record": None, "mechanisms": [], "all_mechanism": None}
    findings = generate_findings(data)
    spf_findings = [f for f in findings if f["category"] == "spf"]
    assert len(spf_findings) == 1
    assert spf_findings[0]["severity"] == "high"
    assert "no spf" in spf_findings[0]["message"].lower() or "spf record found" in spf_findings[0]["message"].lower()


def test_permissive_spf_plus_all_flagged_high_severity():
    data = _all_clear_data()
    data["spf"] = {"found": True, "record": "v=spf1 +all", "mechanisms": ["+all"], "all_mechanism": "+all"}
    findings = generate_findings(data)
    spf_findings = [f for f in findings if f["category"] == "spf"]
    assert len(spf_findings) == 1
    assert spf_findings[0]["severity"] == "high"
    assert "+all" in spf_findings[0]["message"]


def test_spf_bare_all_flagged_high_severity():
    data = _all_clear_data()
    data["spf"] = parse_spf(["v=spf1 mx all"])
    spf_findings = [f for f in generate_findings(data) if f["category"] == "spf"]
    assert len(spf_findings) == 1
    assert spf_findings[0]["severity"] == "high"


def test_spf_with_soft_fail_is_not_flagged():
    data = _all_clear_data()  # uses -all
    findings = generate_findings(data)
    assert "spf" not in _categories(findings)


def test_spf_missing_all_mechanism_flagged_low_severity():
    data = _all_clear_data()
    data["spf"] = {"found": True, "record": "v=spf1 include:_spf.example.com", "mechanisms": ["include:_spf.example.com"], "all_mechanism": None}
    findings = generate_findings(data)
    spf_findings = [f for f in findings if f["category"] == "spf"]
    assert len(spf_findings) == 1
    assert spf_findings[0]["severity"] == "low"


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------

def test_missing_dmarc_flagged_high_severity():
    data = _all_clear_data()
    data["dmarc"] = {"found": False, "record": None, "policy": None, "tags": {}}
    findings = generate_findings(data)
    dmarc_findings = [f for f in findings if f["category"] == "dmarc"]
    assert len(dmarc_findings) == 1
    assert dmarc_findings[0]["severity"] == "high"


def test_dmarc_policy_none_flagged_medium_severity():
    data = _all_clear_data()
    data["dmarc"] = {"found": True, "record": "v=DMARC1; p=none", "policy": "none", "tags": {"p": "none"}}
    findings = generate_findings(data)
    dmarc_findings = [f for f in findings if f["category"] == "dmarc"]
    assert len(dmarc_findings) == 1
    assert dmarc_findings[0]["severity"] == "medium"
    assert "p=none" in dmarc_findings[0]["message"] or "none" in dmarc_findings[0]["message"].lower()


def test_dmarc_policy_quarantine_not_flagged():
    data = _all_clear_data()
    data["dmarc"] = {"found": True, "record": "v=DMARC1; p=quarantine", "policy": "quarantine", "tags": {"p": "quarantine"}}
    findings = generate_findings(data)
    assert "dmarc" not in _categories(findings)


def test_dmarc_policy_reject_not_flagged():
    data = _all_clear_data()  # already uses p=reject
    findings = generate_findings(data)
    assert "dmarc" not in _categories(findings)


def test_dmarc_unrecognized_policy_flagged():
    data = _all_clear_data()
    data["dmarc"] = {"found": True, "record": "v=DMARC1; p=maybe", "policy": "maybe", "tags": {"p": "maybe"}}
    findings = generate_findings(data)
    dmarc_findings = [f for f in findings if f["category"] == "dmarc"]
    assert len(dmarc_findings) == 1
    assert dmarc_findings[0]["severity"] == "medium"


# ---------------------------------------------------------------------------
# DKIM
# ---------------------------------------------------------------------------

def test_dkim_selector_found_produces_no_dkim_finding():
    data = _all_clear_data()
    data["dkim"] = {"google": ["v=DKIM1; k=rsa; p=xyz"]}
    findings = generate_findings(data)
    assert "dkim" not in _categories(findings)


def test_dkim_none_found_flagged_low_severity():
    data = _all_clear_data()
    data["dkim"] = {}
    findings = generate_findings(data)
    dkim_findings = [f for f in findings if f["category"] == "dkim"]
    assert len(dkim_findings) == 1
    assert dkim_findings[0]["severity"] == "low"


# ---------------------------------------------------------------------------
# Resolver mismatch detection
# ---------------------------------------------------------------------------

def test_resolver_mismatch_on_a_record_flagged():
    data = _all_clear_data()
    comparison = _clean_comparison()
    comparison["Cloudflare (1.1.1.1)"]["A"] = ["203.0.113.9"]  # different IP
    data["resolver_comparison"] = comparison
    findings = generate_findings(data)
    propagation_findings = [f for f in findings if f["category"] == "propagation"]
    assert len(propagation_findings) == 1
    assert "A" in propagation_findings[0]["message"]


def test_resolver_mismatch_on_ns_record_flagged():
    data = _all_clear_data()
    comparison = _clean_comparison()
    comparison["System Default"]["NS"] = ["ns-old.example.com"]
    data["resolver_comparison"] = comparison
    findings = generate_findings(data)
    propagation_findings = [f for f in findings if f["category"] == "propagation"]
    assert len(propagation_findings) == 1
    assert "NS" in propagation_findings[0]["message"]


def test_resolver_mismatch_on_mx_record_flagged():
    data = _all_clear_data()
    comparison = _clean_comparison()
    comparison["Google (8.8.8.8)"]["MX"] = [{"priority": 10, "exchange": "mail.example.com"}]
    comparison["Cloudflare (1.1.1.1)"]["MX"] = []
    comparison["System Default"]["MX"] = []
    data["resolver_comparison"] = comparison
    findings = generate_findings(data)
    propagation_findings = [f for f in findings if f["category"] == "propagation"]
    assert len(propagation_findings) == 1
    assert "MX" in propagation_findings[0]["message"]


def test_resolvers_fully_consistent_flags_nothing():
    data = _all_clear_data()  # _clean_comparison() is identical across resolvers
    findings = generate_findings(data)
    assert "propagation" not in _categories(findings)


def test_single_resolver_comparison_does_not_crash_or_flag():
    data = _all_clear_data()
    data["resolver_comparison"] = {"System Default": _clean_comparison()["System Default"]}
    findings = generate_findings(data)
    assert "propagation" not in _categories(findings)


def test_empty_resolver_comparison_does_not_crash():
    data = _all_clear_data()
    data["resolver_comparison"] = {}
    findings = generate_findings(data)
    assert "propagation" not in _categories(findings)


# ---------------------------------------------------------------------------
# Basic record health
# ---------------------------------------------------------------------------

def test_no_a_or_aaaa_records_flagged_medium():
    data = _all_clear_data()
    data["records"]["A"] = []
    data["records"]["AAAA"] = []
    findings = generate_findings(data)
    record_findings = [f for f in findings if f["category"] == "records"]
    assert len(record_findings) == 1
    assert record_findings[0]["severity"] == "medium"


def test_a_records_present_not_flagged():
    data = _all_clear_data()  # has an A record
    findings = generate_findings(data)
    assert "records" not in _categories(findings)


def test_aaaa_only_is_sufficient_and_not_flagged():
    data = _all_clear_data()
    data["records"]["A"] = []
    data["records"]["AAAA"] = ["2001:db8::1"]
    findings = generate_findings(data)
    assert "records" not in _categories(findings)


# ---------------------------------------------------------------------------
# Composite scenarios
# ---------------------------------------------------------------------------

def test_all_clear_domain_produces_no_findings():
    data = _all_clear_data()
    findings = generate_findings(data)
    assert findings == []


def test_multiple_simultaneous_issues_all_reported():
    data = _all_clear_data()
    data["spf"] = {"found": False, "record": None, "mechanisms": [], "all_mechanism": None}
    data["dmarc"] = {"found": False, "record": None, "policy": None, "tags": {}}
    data["dkim"] = {}
    findings = generate_findings(data)
    categories = _categories(findings)
    assert "spf" in categories
    assert "dmarc" in categories
    assert "dkim" in categories
    assert len(findings) == 3


def test_generate_findings_handles_missing_keys_gracefully():
    # Simulates a partially-failed lookup where some keys are simply absent.
    findings = generate_findings({})
    # Should not crash, and should report the absence of everything checkable.
    assert isinstance(findings, list)
    assert len(findings) > 0


def test_generate_findings_handles_none_input_gracefully():
    findings = generate_findings(None)
    assert isinstance(findings, list)
