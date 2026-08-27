# DNS Doctor

[![Portfolio Projects](https://img.shields.io/badge/Portfolio-Projects-2088FF?style=flat-square&logo=github&logoColor=white)](https://github.com/users/hanaanmir17/projects/2)
[![CI](https://github.com/hanaanmir17/dns-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/hanaanmir17/dns-doctor/actions/workflows/ci.yml)

A real-time DNS health-checking web tool. Point it at any domain and it runs
live DNS queries — no mocked or canned data — to resolve core records,
compare answers across multiple public resolvers, and audit the domain's
email-authentication setup (SPF / DKIM / DMARC), then explains any problems
it finds in plain language.

## Description

DNS Doctor was built as a hands-on demonstration of DNS troubleshooting: the
same kind of investigation a support engineer does when a customer reports
"my email is going to spam" or "my site works for me but not for them."
Instead of trusting a single answer, it queries the domain against Google's
resolver (8.8.8.8), Cloudflare's resolver (1.1.1.1), and the local system
resolver at the same time, and flags any disagreement between them — a
common symptom of DNS propagation delay or misconfigured authoritative
servers.

## Features

- Resolves **A, AAAA, MX (with priority), TXT, NS, CNAME, and SOA** records
  for any domain, using real DNS queries via `dnspython`.
- **Multi-resolver comparison**: queries the same domain against Google,
  Cloudflare, and the system's default resolver side by side, and flags any
  record type where the answers differ.
- **Email authentication audit**:
  - **SPF** — locates the `v=spf1` TXT record, parses its mechanisms, and
    flags a missing record or an overly permissive `+all`.
  - **DMARC** — looks up `_dmarc.<domain>`, parses the policy tag, and flags
    a missing record or a weak `p=none` policy.
  - **DKIM** — probes common selector names (`default`, `google`,
    `selector1`, `selector2`, `k1`) at `<selector>._domainkey.<domain>` and
    reports any that resolve.
- **Findings summary**: a plain-language list of concrete issues (e.g. "No
  DMARC record found — emails can be spoofed without detection"), generated
  by a pure, fully unit-tested function that is completely decoupled from
  the DNS lookups themselves.
- Graceful handling of NXDOMAIN, timeouts, and missing records — the app
  reports a clear message instead of crashing.

## Tech Stack

- **Python 3.11**
- **Flask** — web framework and routing
- **dnspython** — real DNS resolution against arbitrary nameservers
- **Tailwind CSS** (via CDN) — dashboard UI
- **pytest** — test suite
- **Docker** — containerized deployment
- **GitHub Actions** — CI

## Project Structure

```
dns-doctor/
├── app/
│   ├── __init__.py        # Flask application factory
│   ├── dns_ops.py         # All real DNS resolution logic (parameterized by resolver IP)
│   ├── findings.py        # Pure findings-generation logic (no I/O)
│   ├── routes.py          # HTTP routes, wires dns_ops -> findings -> templates
│   └── templates/
│       ├── base.html
│       ├── index.html
│       └── results.html
├── tests/
│   ├── test_dns_ops_parsing.py      # Pure SPF/DMARC parsing tests (no network)
│   ├── test_findings.py             # Pure findings-engine tests (no network)
│   └── test_dns_ops_integration.py  # Real DNS queries, marked `network`
├── .github/workflows/ci.yml
├── requirements.txt
├── requirements-dev.txt
├── Dockerfile
├── run.py
└── LICENSE
```

## Setup Instructions

```bash
git clone <this-repo>
cd dns-doctor
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

python run.py
# Visit http://localhost:5000
```

### Run with Docker

```bash
docker build -t dns-doctor .
docker run -p 5000:5000 dns-doctor
```

## How Email Authentication Works (Plain Language)

Email has no built-in way to stop someone from typing any "From" address
they want. SPF, DKIM, and DMARC are three DNS-based mechanisms that were
layered on top of email to close that gap:

- **SPF (Sender Policy Framework)**: A TXT record on the domain that lists
  which mail servers are allowed to send email claiming to be from that
  domain. A receiving mail server checks the sending server's IP against
  this list. No SPF record means there's no list at all — anyone can claim
  to send as that domain.

- **DKIM (DomainKeys Identified Mail)**: The sending mail server digitally
  signs each outgoing message with a private key. The matching public key is
  published in DNS at `<selector>._domainkey.<domain>`. The receiving server
  fetches that public key and verifies the signature, proving the message
  wasn't altered in transit and really came from a server holding the
  private key.

- **DMARC (Domain-based Message Authentication, Reporting & Conformance)**:
  Ties SPF and DKIM together and tells receiving mail servers what to do
  when a message fails both — `p=none` (do nothing, just report), `p=quarantine`
  (send to spam), or `p=reject` (refuse the message outright). Without a
  DMARC record, even a domain with SPF and DKIM configured has no enforced
  policy, so spoofed mail may still land in an inbox.

Together, a domain with strong SPF, DKIM, and a DMARC policy of
`quarantine` or `reject` is well protected against being impersonated in
phishing emails.

## Running Tests

```bash
pip install -r requirements-dev.txt

# Fast, offline tests only (findings engine + SPF/DMARC parsing):
pytest tests/test_findings.py tests/test_dns_ops_parsing.py -v

# Everything, including real DNS lookups against live public resolvers:
pytest -v

# Skip the real-network tests (useful on a network-restricted machine):
pytest -m "not network" -v
```

## Author

**Hanaan Mir**
