"""HTTP routes for DNS Doctor. Orchestrates real DNS lookups (app/dns_ops.py)
and hands the results to the pure findings engine (app/findings.py)."""

import re

from flask import Blueprint, render_template, request

from . import dns_ops
from .findings import generate_findings

bp = Blueprint("main", __name__)

# Loose but sane hostname validation: labels of letters/digits/hyphens,
# separated by dots, 2+ char TLD. Good enough to reject obvious garbage
# input before it ever reaches a DNS resolver.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def _clean_domain(raw):
    """Strip scheme/path/whitespace from user input and lower-case it."""
    domain = (raw or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]  # drop an accidental port
    return domain


@bp.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@bp.route("/check", methods=["GET"])
def check():
    domain = _clean_domain(request.args.get("domain", ""))

    if not domain:
        return render_template("index.html", error="Please enter a domain name.")

    if not _DOMAIN_RE.match(domain):
        return render_template(
            "index.html",
            error=f"'{domain}' doesn't look like a valid domain name (example: example.com).",
            domain=domain,
        )

    query_errors = {}

    # 1. Core record set, resolved via the system's default resolver.
    records = dns_ops.resolve_all(domain)
    record_errors = records.pop("_errors", {})
    query_errors.update(record_errors)

    # 2. Same domain, multiple resolvers, side by side.
    resolver_comparison = dns_ops.compare_resolvers(domain)

    # 3. SPF: parsed straight out of the TXT records we already fetched.
    spf = dns_ops.parse_spf(records.get("TXT", []))

    # 4. DMARC: separate lookup against _dmarc.<domain>.
    try:
        dmarc_txt = dns_ops.query_record(f"_dmarc.{domain}", "TXT")
    except dns_ops.DNSQueryError as exc:
        dmarc_txt = []
        if exc.kind != "nxdomain":  # a missing _dmarc subdomain is normal, not an error
            query_errors["DMARC"] = str(exc)
    dmarc = dns_ops.parse_dmarc(dmarc_txt)

    # 5. DKIM: guess a handful of common selectors.
    dkim = dns_ops.check_dkim_selectors(domain)

    result = {
        "domain": domain,
        "records": records,
        "resolver_comparison": resolver_comparison,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "errors": query_errors,
    }
    result["findings"] = generate_findings(result)

    domain_missing = record_errors.get("A", "").find("NXDOMAIN") != -1 and not records.get("AAAA")

    return render_template("results.html", result=result, domain_missing=domain_missing)
