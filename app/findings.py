"""
findings.py
-----------
Pure "diagnosis" logic for DNS Doctor.

generate_findings() takes a plain-Python dict describing everything DNS
Doctor resolved for a domain (records, resolver comparison, parsed SPF,
parsed DMARC, discovered DKIM selectors) and returns a list of finding
dicts describing concrete, plain-language problems.

Nothing in this module performs DNS lookups or any other I/O, which is what
makes it possible to unit test every branch with hand-built fake data and no
network access at all.

Each finding is a dict shaped like:
    {
        "severity": "high" | "medium" | "low",
        "category": "spf" | "dmarc" | "dkim" | "propagation" | "records",
        "message": "human readable explanation",
    }

An empty list means "nothing worth flagging" (the all-clear case).
"""


def _check_spf(spf):
    findings = []
    spf = spf or {}

    if not spf.get("found"):
        findings.append({
            "severity": "high",
            "category": "spf",
            "message": (
                "No SPF record found — anyone can send email pretending to be "
                "from this domain, and receiving mail servers have no way to "
                "check whether the sender was authorized."
            ),
        })
        return findings

    all_mechanism = (spf.get("all_mechanism") or "").lower()
    if all_mechanism == "+all":
        findings.append({
            "severity": "high",
            "category": "spf",
            "message": (
                "SPF record uses '+all', which explicitly allows ANY server "
                "on the internet to send mail as this domain — this defeats "
                "the purpose of SPF."
            ),
        })
    elif not all_mechanism:
        findings.append({
            "severity": "low",
            "category": "spf",
            "message": (
                "SPF record has no 'all' mechanism at the end, so its "
                "handling of unlisted senders is undefined by the record "
                "itself."
            ),
        })

    return findings


def _check_dmarc(dmarc):
    findings = []
    dmarc = dmarc or {}

    if not dmarc.get("found"):
        findings.append({
            "severity": "high",
            "category": "dmarc",
            "message": (
                "No DMARC record found — emails can be spoofed without "
                "detection, and there is no reporting to alert the domain "
                "owner about abuse."
            ),
        })
        return findings

    policy = (dmarc.get("policy") or "").lower()
    if policy == "none":
        findings.append({
            "severity": "medium",
            "category": "dmarc",
            "message": (
                "DMARC policy is 'p=none' — spoofed emails are only "
                "monitored/reported, not blocked or quarantined by receiving "
                "mail servers."
            ),
        })
    elif policy not in ("quarantine", "reject"):
        findings.append({
            "severity": "medium",
            "category": "dmarc",
            "message": (
                f"DMARC record is missing a recognized policy tag "
                f"(found p={dmarc.get('policy')!r})."
            ),
        })

    return findings


def _check_dkim(dkim):
    findings = []
    if not dkim:
        findings.append({
            "severity": "low",
            "category": "dkim",
            "message": (
                "No DKIM records found at common selectors (default, google, "
                "selector1, selector2, k1). This does not prove DKIM is "
                "absent — selectors can be custom — but it could not be "
                "confirmed automatically."
            ),
        })
    return findings


def _normalize_value(value):
    """Make a resolved record value hashable/comparable (MX records are
    dicts, everything else is already a plain string)."""
    if isinstance(value, dict):
        return tuple(sorted(value.items()))
    return value


def _check_resolver_consistency(comparison):
    findings = []
    comparison = comparison or {}
    if len(comparison) < 2:
        return findings

    record_types = set()
    for resolver_data in comparison.values():
        record_types.update(k for k in resolver_data.keys() if not k.startswith("_"))

    for rtype in sorted(record_types):
        value_sets = set()
        for resolver_data in comparison.values():
            values = resolver_data.get(rtype) or []
            value_sets.add(frozenset(_normalize_value(v) for v in values))
        if len(value_sets) > 1:
            findings.append({
                "severity": "medium",
                "category": "propagation",
                "message": (
                    f"{rtype} records differ between resolvers — possible "
                    f"DNS propagation delay, or a misconfigured/split "
                    f"authoritative answer."
                ),
            })

    return findings


def _check_records(records):
    findings = []
    records = records or {}
    if not records.get("A") and not records.get("AAAA"):
        findings.append({
            "severity": "medium",
            "category": "records",
            "message": (
                "No A or AAAA records found — the domain does not resolve "
                "to any IP address, so the site is unreachable by name."
            ),
        })
    return findings


def generate_findings(data):
    """Given the assembled DNS Doctor result dict for a domain, return a
    list of finding dicts describing concrete issues. Returns an empty list
    when nothing worth flagging was found.

    Expected shape of `data` (all keys optional/defensive):
        {
            "records": {"A": [...], "AAAA": [...], ...},
            "resolver_comparison": {"Google (8.8.8.8)": {...}, ...},
            "spf": {"found": bool, "all_mechanism": str|None, ...},
            "dmarc": {"found": bool, "policy": str|None, ...},
            "dkim": {"default": [...], ...},
        }
    """
    data = data or {}
    findings = []
    findings.extend(_check_records(data.get("records")))
    findings.extend(_check_resolver_consistency(data.get("resolver_comparison")))
    findings.extend(_check_spf(data.get("spf")))
    findings.extend(_check_dmarc(data.get("dmarc")))
    findings.extend(_check_dkim(data.get("dkim")))
    return findings
