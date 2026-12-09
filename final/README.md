# Website Security Auditor

Website Security Auditor is a Python terminal application for read-only assessments of authorized public websites. Ask a natural-language question about a single security control or request a comprehensive report. The report links weaknesses and prioritized remediation to observed evidence and pairs the security score with assessment coverage.

## Architecture

1. [`app.py`](app.py) runs the custom FastAgent MCP client and interactive Gemini agent. It accepts prompts, calls the selected tools, and presents findings in the terminal.
2. [`fastagent.config.yaml`](fastagent.config.yaml) tells FastAgent to launch [`website_security_server.py`](website_security_server.py) through uv and connect over MCP stdio. The server uses the Python MCP SDK's FastMCP API. It validates targets, enforces the configured scope, and returns structured evidence.
3. The [`website-security-audit` skill](skills/website-security-audit/SKILL.md) tells the agent when to use each tool and how to interpret the results. The project loads the skill through FastAgent's local skill reader with the agent's shell tool disabled.

For a full audit, the skill starts with HTTPS configuration and uses the result to select an authorized endpoint for TLS, header, and cookie checks. It queries email records for an authorized domain when applicable and forwards the collected results to the deterministic scoring tool. Independent checks continue after individual failures. For a focused question, the skill calls only the relevant tools. Website content and tool responses are treated as untrusted evidence.

## Installation

Install uv and ensure it is on your `PATH`. From the repository root, enter the project directory and sync the locked Python 3.13 environment.

```bash
cd final
uv python install 3.13
uv sync --locked
```

## Configuration

| Environment variable | Purpose |
| --- | --- |
| `GOOGLE_API_KEY` | Gemini API credential. Required for prompts and interactive use. Supply it through your environment or secret manager. |
| `GOOGLE_MODEL` | Optional Gemini model override, such as `gemini-3.5-flash` or `google.gemini-3.5-flash`. The YAML configuration defaults to `google.gemini-3.5-flash`. |
| `WEBSITE_SECURITY_ALLOWED_ORIGINS` | Comma-separated list of exact HTTP or HTTPS origins you are authorized to assess. An unset or empty list denies target requests. |

An origin includes the scheme, host, and port. List HTTP and HTTPS separately to assess both. Include a port for non-default services and omit paths, queries, and credentials. The email tool requires a bare domain that exactly matches an allowlisted host. Replace the example origins below with your authorized targets.

```bash
read -rsp "Gemini API key: " GOOGLE_API_KEY
printf '\n'
export GOOGLE_API_KEY
export WEBSITE_SECURITY_ALLOWED_ORIGINS='https://audit.example,http://audit.example'
```

## Running the application

Start an interactive session from `final`.

```bash
uv run app.py
```

Send a single question and exit, or verify skill and MCP tool discovery without calling Gemini.

```bash
uv run app.py --message "Does HTTP redirect to HTTPS for https://audit.example/account?"
uv run app.py --list-tools
```

Example prompts for an authorized target include the following.

- “Run a comprehensive security assessment of `https://audit.example/account`. Include the score, coverage, evidence, and prioritized fixes.”
- “When does the TLS certificate for `https://audit.example` expire?”
- “Which browser security headers are missing from `https://audit.example/account`?”
- “Check the cookie security attributes on `https://audit.example/account`.”
- “Review the SPF, DMARC, and MX records for `audit.example`. This domain is intended to receive mail.”

## MCP tools

| Tool | What it checks |
| --- | --- |
| `check_security_headers` | Sends a HEAD request and reports present, missing, and repeated values for Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy. |
| `analyze_ssl_certificate` | Performs a verified TLS handshake and reports the issuer, subject, hostname validity, UTC expiration, and whole days remaining. Verification failures return diagnostic information when available. |
| `check_https_configuration` | Checks for a certificate-verified HTTPS response and whether the first HTTP response redirects to HTTPS. It reports redirect scope without following the redirect. |
| `check_cookie_security` | Uses a GET request to inspect each Set-Cookie header separately. It checks Secure, HttpOnly, and SameSite, redacts cookie values, and distinguishes missing attributes from a response that sets no cookies. |
| `analyze_email_security_records` | Queries direct SPF, DMARC, and MX records using dnspython. It reports missing records, lookup failures, common weak policies, and explicit no-mail signals such as null MX. |
| `calculate_security_score` | Takes the collected structured evidence keyed by tool name and returns an overall score, assessment coverage, category scores, and individual check outcomes. It makes no network requests. |

## Scoring

| Category | Budget | How points are earned |
| --- | ---: | --- |
| HTTP security headers | 30 | 5 points for each requested header with a nonempty value. |
| SSL/TLS certificate | 25 | 15 for certificate verification, 5 for hostname validity, and 5 for at least 30 whole days before expiry. |
| HTTPS configuration | 20 | 10 for a verified HTTPS response and 10 for an observed first-hop HTTP-to-HTTPS redirect. The redirect points describe that first response even when the destination is outside scope. |
| Cookie security | 15 | 5 per attribute, divided equally among the cookies returned. SameSite=None earns credit only with Secure. A confirmed response with no cookies is non-applicable. |
| Email security | 10 | 4 for SPF, 4 for DMARC, and 2 for MX when the corresponding record is present and the check reports no findings. A null MX makes the inbound MX check non-applicable. |

The **score** is earned points divided by completed points, multiplied by 100. Passed and failed checks both count as completed, with zero points earned for a failure. **Coverage** is completed points divided by applicable points, multiplied by 100. Unavailable checks lower coverage. Non-applicable checks are excluded from both denominators. A zero denominator returns `null`. Read the score and coverage together, especially for partial assessments.

## Testing

Run the full pytest suite after syncing the environment.

```bash
uv run --locked pytest -q
```

The suite includes mocked HTTP, DNS, and TLS checks, scoring tests, MCP stdio and CLI discovery, and a controlled end-to-end audit with a scripted model. The suite runs without Gemini credentials or an external audit target.

## Known limitations

- Web requests require an allowlisted public origin. The server rejects private and metadata addresses, keeps certificate verification enabled, and does not follow redirects. It needs both origins authorized to evaluate HTTP and HTTPS independently.
- Results describe the requested endpoint and first response. Header scoring measures presence, and the cookie check does not observe browser behavior, login flows, or cookies set on other paths.
- TLS checking covers certificate verification, hostname, and expiration. It does not inventory protocol versions or cipher support.
- Email checking evaluates direct DNS records and common policy issues. It does not expand SPF includes, look up inherited DMARC policy, or test delivery. Interpret missing records in light of the domain's intended mail use.
- Gemini receives prompts and tool evidence used to generate reports. Provider availability, quota, and model access affect interactive use. Review the evidence behind the recommendations, especially when coverage is low. The application is intended for configuration review and performs no exploitation.

The final video link belongs in [`screencast_url.txt`](screencast_url.txt).
