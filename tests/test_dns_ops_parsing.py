"""Unit tests for the pure parsing helpers in app/dns_ops.py (parse_spf,
parse_dmarc). These take plain lists of TXT strings and do no network I/O,
so they run instantly and deterministically anywhere.
"""

from app.dns_ops import parse_spf, parse_dmarc


# ---------------------------------------------------------------------------
# parse_spf
# ---------------------------------------------------------------------------

def test_parse_spf_finds_record_among_other_txt_records():
    txts = ["some-verification-code=abc123", "v=spf1 include:_spf.example.com ~all"]
    result = parse_spf(txts)
    assert result["found"] is True
    assert result["record"] == "v=spf1 include:_spf.example.com ~all"


def test_parse_spf_not_found_when_no_spf_txt_present():
    txts = ["some-verification-code=abc123", "another-record"]
    result = parse_spf(txts)
    assert result["found"] is False
    assert result["record"] is None
    assert result["mechanisms"] == []
    assert result["all_mechanism"] is None


def test_parse_spf_empty_list():
    result = parse_spf([])
    assert result["found"] is False


def test_parse_spf_extracts_mechanisms():
    result = parse_spf(["v=spf1 ip4:192.0.2.0/24 include:_spf.google.com ~all"])
    assert "ip4:192.0.2.0/24" in result["mechanisms"]
    assert "include:_spf.google.com" in result["mechanisms"]


def test_parse_spf_detects_plus_all():
    result = parse_spf(["v=spf1 a mx +all"])
    assert result["all_mechanism"] == "+all"


def test_parse_spf_treats_bare_all_as_plus_all():
    # RFC 7208 section 4.6.2: a mechanism with no qualifier defaults to "+".
    result = parse_spf(["v=spf1 a mx all"])
    assert result["all_mechanism"] == "+all"


def test_parse_spf_detects_soft_fail_all():
    result = parse_spf(["v=spf1 a mx ~all"])
    assert result["all_mechanism"] == "~all"


def test_parse_spf_detects_hard_fail_all():
    result = parse_spf(["v=spf1 a mx -all"])
    assert result["all_mechanism"] == "-all"


def test_parse_spf_no_all_mechanism():
    result = parse_spf(["v=spf1 a mx"])
    assert result["found"] is True
    assert result["all_mechanism"] is None


def test_parse_spf_is_case_insensitive_on_prefix():
    result = parse_spf(["V=SPF1 a mx -all"])
    assert result["found"] is True


# ---------------------------------------------------------------------------
# parse_dmarc
# ---------------------------------------------------------------------------

def test_parse_dmarc_finds_record():
    txts = ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
    result = parse_dmarc(txts)
    assert result["found"] is True
    assert result["policy"] == "reject"


def test_parse_dmarc_not_found():
    result = parse_dmarc(["some other txt record"])
    assert result["found"] is False
    assert result["policy"] is None


def test_parse_dmarc_empty_list():
    result = parse_dmarc([])
    assert result["found"] is False


def test_parse_dmarc_parses_multiple_tags():
    txts = ["v=DMARC1; p=quarantine; pct=50; rua=mailto:agg@example.com; ruf=mailto:forensic@example.com"]
    result = parse_dmarc(txts)
    assert result["tags"]["pct"] == "50"
    assert result["tags"]["rua"] == "mailto:agg@example.com"
    assert result["tags"]["ruf"] == "mailto:forensic@example.com"


def test_parse_dmarc_policy_none():
    result = parse_dmarc(["v=DMARC1; p=none"])
    assert result["policy"] == "none"
