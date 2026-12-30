# VulnLens

> ⚠️ **For educational and authorized security testing only.**

## Disclaimer
VulnLens is built for learning and for testing applications **you own or have explicit written permission to test**. Scanning systems without authorization is illegal in many countries. The author is not responsible for misuse or any damage caused by this tool. By using it, you agree you are solely responsible for your actions.

## Responsible use
- Only scan your own apps, local test environments, or targets you have written permission for.
- Do not use the POST-form option on production systems.
- Found a vulnerability in someone else's site? Report it to them responsibly. Don't exploit it.


A live, **defensive** web vulnerability scanner with a streaming UI. Point it at an app **you own**, watch the scan run in real time, and get a fix suggestion for every finding.

> Only scan systems you own or have written permission to test. Unauthorized scanning is illegal in most countries.

## What it checks
- Reflected XSS (harmless canary payload)
- Error-based SQL injection (single-quote probe, looks for DB error text)
- Open redirects
- Missing security headers (CSP, HSTS, X-Frame-Options, etc.)
- Weak cookie flags (Secure / HttpOnly / SameSite)
- CORS misconfiguration (reflected origin + credentials)
- Exposed files (`.env`, `.git/HEAD`, `phpinfo.php`, `server-status`, `.DS_Store`)
- Version disclosure (`Server`, `X-Powered-By`)

- POST forms without an anti-CSRF token (passive check, nothing is submitted)

- JSON report export (`POST /api/report`, and a `report` summary in the final scan event)
- Stored XSS canary check, authenticated scans via session cookie, PDF export (`POST /api/report/pdf`)

## Built-in safety
- **Ownership check**: localhost/private IPs are allowed; any public site must serve a token file at `/.well-known/vulnlens-<token>.txt`.
- Safe canary payloads only. No data extraction, no destructive payloads.
- GET only by default; POST forms need an explicit opt-in checkbox.
- Rate limited (0.2s between requests) and limited to 30 pages.
- Server binds to `127.0.0.1` only.

## Run
```bash
pip install -r requirements.txt
python server.py
# open http://127.0.0.1:8000
```

Optional AI explanations of findings (risk in plain language + code fix):
```bash
export ANTHROPIC_API_KEY=your_key
```

## Project layout
- `scanner.py`: scan engine (async, streams events)
- `server.py`: FastAPI app, Server-Sent Events for the live log
- `ai.py`: optional AI explainer

- `report.py`: JSON report builder (severity counts + findings)

- `tests/`: tests for report export and the CSRF-token check (`python -m pytest tests/`)
- `static/index.html`: UI

## Roadmap
- [x] CSRF-token checks
- [x] Stored XSS canary check (POST opt-in, re-GET verification)
- [x] Authenticated scans (session cookie input)
- [x] JSON report export
- [x] PDF report export (`POST /api/report/pdf`, dependency-free)
- [x] Expanded database error signatures (`signatures.py`)
- [x] Plugin-style check registry (`checks.py`, `GET /api/checks`)
- [ ] Scheduled re-scans with diff alerts
- [ ] SARIF export for CI tools

Educational use only: only scan systems you own or have explicit written permission to test.

## License
MIT. See the LICENSE file. Provided for educational and defensive security purposes.

## Who this is for

- Developers who want to sanity-check their own web app before shipping
- Students learning web application security with a tool that explains every finding

## Related projects

More security tools by the same author: [LogSentry](https://github.com/Krishi-dev02/logsentry) (SSH attack detection), [AetherSOC](https://github.com/Krishi-dev02/AetherSOC) (local AI SOC), [SilverTongue](https://github.com/Krishi-dev02/Silvertongue) (LLM security lab).

## Educational use

Built for learning how common web vulnerabilities are detected. Only scan websites you own or have explicit permission to test.

## Reading a scan report

Findings are grouped by severity, so start with the highest-severity items and work down. The JSON export (`POST /api/report`) carries the same severity counts and findings in machine-readable form, which makes it easy to diff two scans of your own app and confirm a fix actually landed. Re-scan after every fix — a finding disappearing from the report is the proof, not just the code change.
