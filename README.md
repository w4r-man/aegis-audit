# Aegis Audit

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Mode](https://img.shields.io/badge/Audit%20Mode-Passive%20%26%20Non--Intrusive-orange)

**Aegis Audit** is a modular, passive Web and API security auditing tool built in Python. It combines automated security posture checks, JavaScript/API reconnaissance, AI-assisted OWASP risk triage with dynamic model fallback, and executive HTML/PDF report generation.

---

## Core Capabilities

- **Passive Web Security Scanner (`src/scanners/web_scanner.py`)**
  - Audits essential HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
  - Detects server and technology stack disclosure (`Server`, `X-Powered-By`, etc.).
  - Inspects SSL/TLS protocol version, certificate issuer, and expiration countdown.
  - Tests for CORS misconfigurations (arbitrary `Origin` reflection combined with `Access-Control-Allow-Credentials`).
- **API, JavaScript & Cookie Auditor (`src/scanners/api_js_scanner.py`)**
  - Checks session cookies for missing `Secure`, `HttpOnly`, and `SameSite` attributes.
  - Parses same-domain JavaScript bundles to discover hidden API routes (`/api/`, `/graphql`, `/auth/`) and masked hardcoded secret patterns.
  - Probes high-value paths (`robots.txt`, `security.txt`, `openapi.json`, `swagger.json`, `.env`, `.git/config`) with built-in Soft-404 filtering.
- **AI Security Triage Engine (`src/ai/analyzer.py`)**
  - Uses OpenRouter with **automatic dynamic fallback** across free LLM endpoints to prevent rate-limit failures.
  - Maps technical scan output to **OWASP Top 10** categories, assigns a risk score (`0-100`), writes an executive summary, and proposes concrete remediation configurations.
- **Executive Reporting (`src/reporting/report_generator.py`)**
  - Exports structured `JSON`, XSS-safe `Jinja2` `HTML` reports (print-ready), and optional `PDF` documents via `WeasyPrint`.
  - See an example output in [`docs/sample_report.html`](docs/sample_report.html).

---

## Project Architecture

```text
aegis-audit/
├── src/
│   ├── scanners/
│   │   ├── web_scanner.py       # Headers, TLS/SSL, and CORS auditing
│   │   └── api_js_scanner.py    # Cookies, JS endpoints/secrets, exposed paths
│   ├── ai/
│   │   └── analyzer.py          # OpenRouter AI triage with dynamic model fallback
│   └── reporting/
│       ├── template.html        # Executive HTML/print-PDF template
│       └── report_generator.py  # Jinja2 + WeasyPrint report engine
├── docs/
│   └── sample_report.html       # Sample generated client report
├── reports/                     # Local output directory (git-ignored)
├── main.py                      # CLI entry point (single, batch, offline modes)
├── .env.example                 # Environment variable template
└── requirements.txt
