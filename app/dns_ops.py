"""
dns_ops.py
----------
All real DNS resolution logic for DNS Doctor.

Every function that talks to the network takes an explicit `resolver_ip`
argument, so the exact same code path can be pointed at Google's resolver,
Cloudflare's resolver, or the machine's own system resolver (resolver_ip=None).
That makes it trivial to compare results across resolvers and to swap in a
different server in tests.

Parsing helpers (parse_spf, parse_dmarc) are pure functions: given a list of
TXT record strings, they return a plain dict describing what was found. They
do no network I/O and are fully deterministic, so they are covered directly
by unit tests without needing a live DNS server.
"""

import dns.resolver
import dns.exception


DEFAULT_TIMEOUT = 5.0

# Record types shown in the main "resolve everything" panel.
RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]

# Record types checked when comparing resolvers against each other.
COMPARISON_RECORD_TYPES = ["A", "AAAA", "NS", "MX", "CNAME"]

# Public resolvers used for the side-by-side comparison. None means "use
# whatever DNS server this machine is already configured to use".
PUBLIC_RESOLVERS = {
    "Google (8.8.8.8)": "8.8.8.8",
    "Cloudflare (1.1.1.1)": "1.1.1.1",
    "System Default": None,
}

# Common DKIM selector names worth guessing, since there is no DNS record
# that lists which selectors a domain actually uses.
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1"]


class DNSQueryError(Exception):
    """Raised for a recognized, expected DNS failure.

    `kind` is a short machine-readable tag (nxdomain, timeout,
    no_nameservers, unknown) so callers can react without string-matching
    the message.
    """

    def __init__(self, message, kind="unknown"):
        super().__init__(message)
        self.kind = kind


def _make_resolver(resolver_ip=None, timeout=DEFAULT_TIMEOUT):
    """Build a dns.resolver.Resolver pointed at resolver_ip, or the system
    default resolver if resolver_ip is None."""
    resolver = dns.resolver.Resolver(configure=(resolver_ip is None))
    if resolver_ip:
        resolver.nameservers = [resolver_ip]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


def _strip_trailing_dot(name):
    """Strip the trailing root dot from a DNS name, but leave the root name
    itself (".") intact — used by RFC 7505 null MX records, for example."""
    return name if name == "." else name.rstrip(".")


def _format_rdata(record_type, rdata):
    """Convert one dnspython rdata object into a plain, JSON/template
    friendly Python value."""
    if record_type == "MX":
        return {"priority": int(rdata.preference), "exchange": _strip_trailing_dot(str(rdata.exchange))}
    if record_type == "TXT":
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    if record_type == "SOA":
        return {
            "mname": _strip_trailing_dot(str(rdata.mname)),
            "rname": _strip_trailing_dot(str(rdata.rname)),
            "serial": rdata.serial,
            "refresh": rdata.refresh,
            "retry": rdata.retry,
            "expire": rdata.expire,
            "minimum": rdata.minimum,
        }
    if record_type in ("CNAME", "NS") and hasattr(rdata, "target"):
        return _strip_trailing_dot(str(rdata.target))
    return _strip_trailing_dot(str(rdata))


def query_record(name, record_type, resolver_ip=None, timeout=DEFAULT_TIMEOUT):
    """Query one record type for `name` against one resolver.

    Returns a list of formatted results (possibly empty if the name exists
    but has no records of that type). Raises DNSQueryError for NXDOMAIN,
    timeouts, and other resolution failures so callers can distinguish
    "no such domain" from "no such record type".
    """
    resolver = _make_resolver(resolver_ip, timeout)
    try:
        answer = resolver.resolve(name, record_type, raise_on_no_answer=False)
        if answer.rrset is None:
            return []
        return [_format_rdata(record_type, rdata) for rdata in answer]
    except dns.resolver.NXDOMAIN:
        raise DNSQueryError(f"'{name}' does not exist (NXDOMAIN)", kind="nxdomain")
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NoNameservers as exc:
        raise DNSQueryError(f"No nameservers could answer for '{name}': {exc}", kind="no_nameservers")
    except dns.exception.Timeout:
        raise DNSQueryError(f"DNS query for '{name}' ({record_type}) timed out", kind="timeout")
    except Exception as exc:  # pragma: no cover - defensive catch-all
        raise DNSQueryError(f"Unexpected DNS error for '{name}' ({record_type}): {exc}", kind="unknown")


def resolve_all(domain, resolver_ip=None, timeout=DEFAULT_TIMEOUT):
    """Resolve every record type in RECORD_TYPES for `domain` against one
    resolver. Never raises: per-type failures are collected under the
    "_errors" key instead, so one bad record type doesn't blow up the whole
    lookup.
    """
    results = {}
    errors = {}
    for rtype in RECORD_TYPES:
        try:
            results[rtype] = query_record(domain, rtype, resolver_ip, timeout)
        except DNSQueryError as exc:
            results[rtype] = []
            errors[rtype] = str(exc)
    results["_errors"] = errors
    return results


def compare_resolvers(domain, resolvers=None, timeout=DEFAULT_TIMEOUT):
    """Look up the same domain against several resolvers so results can be
    compared side by side. Returns {resolver_name: {record_type: [...], "_errors": {...}}}.
    """
    resolvers = resolvers or PUBLIC_RESOLVERS
    comparison = {}
    for name, ip in resolvers.items():
        record_data = {}
        errors = {}
        for rtype in COMPARISON_RECORD_TYPES:
            try:
                record_data[rtype] = query_record(domain, rtype, ip, timeout)
            except DNSQueryError as exc:
                record_data[rtype] = []
                errors[rtype] = str(exc)
        record_data["_errors"] = errors
        comparison[name] = record_data
    return comparison


def check_dkim_selectors(domain, resolver_ip=None, selectors=None, timeout=DEFAULT_TIMEOUT):
    """Probe a handful of common DKIM selector names. Returns a dict of
    {selector: [txt records]} for every selector that actually resolved to
    something. Selectors that don't exist are simply omitted (NXDOMAIN for a
    guessed selector is expected, not an error worth surfacing).
    """
    selectors = selectors or DKIM_SELECTORS
    found = {}
    for selector in selectors:
        fqdn = f"{selector}._domainkey.{domain}"
        try:
            txt_records = query_record(fqdn, "TXT", resolver_ip, timeout)
        except DNSQueryError:
            continue
        if txt_records:
            found[selector] = txt_records
    return found


def parse_spf(txt_records):
    """Pure parser: find and break down an SPF record from a list of TXT
    strings. No network I/O.

    Returns:
        {
            "found": bool,
            "record": str or None,
            "mechanisms": list[str],
            "all_mechanism": str or None,   # e.g. "+all", "-all", "~all", "?all"
        }
    """
    spf_record = None
    for txt in txt_records or []:
        if txt.strip().lower().startswith("v=spf1"):
            spf_record = txt.strip()
            break

    if spf_record is None:
        return {"found": False, "record": None, "mechanisms": [], "all_mechanism": None}

    parts = spf_record.split()
    mechanisms = parts[1:]
    all_mechanism = None
    for mechanism in mechanisms:
        if mechanism.lstrip("+-~?").lower() == "all":
            # A mechanism with no qualifier defaults to "+" (RFC 7208, 4.6.2),
            # so a bare "all" is just as permissive as "+all".
            has_qualifier = mechanism[0] in "+-~?"
            all_mechanism = mechanism if has_qualifier else f"+{mechanism}"

    return {
        "found": True,
        "record": spf_record,
        "mechanisms": mechanisms,
        "all_mechanism": all_mechanism,
    }


def parse_dmarc(txt_records):
    """Pure parser: find and break down a DMARC record from a list of TXT
    strings (as returned by querying _dmarc.<domain>). No network I/O.

    Returns:
        {
            "found": bool,
            "record": str or None,
            "policy": str or None,   # "none" | "quarantine" | "reject"
            "tags": dict,            # all key=value tags, lower-cased keys
        }
    """
    dmarc_record = None
    for txt in txt_records or []:
        if txt.strip().lower().startswith("v=dmarc1"):
            dmarc_record = txt.strip()
            break

    if dmarc_record is None:
        return {"found": False, "record": None, "policy": None, "tags": {}}

    tags = {}
    for chunk in dmarc_record.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        tags[key.strip().lower()] = value.strip()

    return {
        "found": True,
        "record": dmarc_record,
        "policy": tags.get("p"),
        "tags": tags,
    }
