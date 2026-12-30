"""VulnLens core: an authorized, non-destructive web vulnerability scanner.

Safety design:
  * Scans only targets you control: localhost/private IPs, or a site where you
    placed a verification token file at /.well-known/vulnlens-<token>.txt
  * Safe canary payloads only (no data extraction, no destructive payloads)
  * GET-only by default; POST forms need an explicit opt-in
  * Rate limited and page-limited
"""
import asyncio
import ipaddress
import re
import socket
from urllib.parse import urljoin, urlparse, urlencode, parse_qsl, urlunparse

import httpx
from bs4 import BeautifulSoup

UA = "VulnLens/0.1 (authorized security scan)"

from signatures import SQL_ERRORS, detect_sql_error
from stored_xss import is_stored_unescaped, make_canary, stored_payload

REDIRECT_PARAMS = {
    "next", "url", "redirect", "redirect_url", "return", "return_url",
    "returnto", "goto", "dest", "destination", "continue", "target",
}

# (path, validator(response) -> bool, title)
SENSITIVE_FILES = [
    ("/.env", lambda r: "=" in r.text and "<html" not in r.text[:300].lower(), "Environment file (.env) exposed"),
    ("/.git/HEAD", lambda r: r.text.strip().startswith("ref:"), "Git repository exposed"),
    ("/phpinfo.php", lambda r: "phpinfo()" in r.text, "phpinfo() page exposed"),
    ("/server-status", lambda r: "Apache Server Status" in r.text, "Apache server-status exposed"),
    ("/.DS_Store", lambda r: r.content[:4] == b"\x00\x00\x00\x01", ".DS_Store file exposed"),
]

FIXES = {
    "xss": "Escape output for its context (HTML, attribute, JS) using your framework's auto-escaping, and add a Content-Security-Policy.",
    "sqli": "Use parameterized queries / prepared statements or an ORM. Never build SQL by string concatenation. Hide DB errors from users.",
    "redirect": "Only redirect to an allow-list of paths/domains, or use relative paths. Never redirect to a raw user-supplied URL.",
    "headers": "Set the missing security header in your web server or app middleware.",
    "cookies": "Set Secure, HttpOnly and SameSite on session cookies.",
    "files": "Remove the file from the web root and block it in your server config. Rotate any secrets it contained.",
    "cors": "Never reflect arbitrary Origins with credentials. Use an explicit allow-list.",
    "info": "Hide version banners (Server, X-Powered-By) in your server config.",

    "csrf": "Add a per-session anti-CSRF token to every state-changing form and verify it server-side; also set SameSite=Lax or Strict on session cookies.",
}


# Field names that suggest a form carries an anti-CSRF token.

CSRF_FIELD_HINTS = ("csrf", "xsrf", "authenticity_token", "_token", "requestverificationtoken")


def form_has_csrf_token(form) -> bool:
    """True if a BeautifulSoup <form> has a hidden anti-CSRF token field."""

    for inp in form.find_all("input"):
        name = (inp.get("name") or "").lower()
        if any(hint in name for hint in CSRF_FIELD_HINTS):
            return True
    return False


def _is_private_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not (ip.is_loopback or ip.is_private):
            return False
    return True


class Scanner:
    def __init__(self, target: str, token: str, test_post: bool = False,
                 max_pages: int = 30, delay: float = 0.2,
                 session_cookie: str = ""):
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        self.target = target.rstrip("/")
        self.origin = f"{urlparse(self.target).scheme}://{urlparse(self.target).netloc}"
        self.host = urlparse(self.target).hostname or ""
        self.token = token
        self.test_post = test_post
        self.max_pages = max_pages
        self.delay = delay
        self._seen = set()

        # Authenticated scans: cookie for an app you own / may test.
        self.session_cookie = session_cookie.strip()
        self.findings = []

    # ---------- helpers ----------
    @staticmethod
    def _ev(kind, **kw):
        return {"type": kind, **kw}

    def _finding(self, key, severity, title, url, detail, fix_key, evidence=""):
        if key in self._seen:
            return None
        self._seen.add(key)
        event = self._ev(
            "finding", severity=severity, title=title, url=url,
            detail=detail, fix=FIXES[fix_key], evidence=evidence[:300],
        )
        self.findings.append(event)
        return event

    async def _req(self, client, method, url, **kw):
        await asyncio.sleep(self.delay)
        try:
            return await client.request(method, url, **kw)
        except httpx.HTTPError:
            return None

    # ---------- authorization ----------
    async def authorize(self, client):
        if _is_private_host(self.host):
            return True, "Local/private target: allowed (make sure it's your own)."
        url = f"{self.origin}/.well-known/vulnlens-{self.token}.txt"
        r = await self._req(client, "GET", url)
        if r is not None and r.status_code == 200 and self.token in r.text:
            return True, "Ownership verified via token file."
        return False, f"Ownership not verified. Create {url} containing exactly the token."

    # ---------- main ----------
    async def run(self):
        async with httpx.AsyncClient(
            headers={"User-Agent": UA, **({"Cookie": self.session_cookie} if self.session_cookie else {})},
            timeout=10, follow_redirects=True, verify=True
        ) as client:
            ok, msg = await self.authorize(client)
            yield self._ev("log", message=msg)
            if not ok:
                yield self._ev("done", error=True, report=self.report())
                return

            yield self._ev("log", message="Checking security headers, cookies and CORS...")
            async for e in self.check_passive(client):
                yield e

            yield self._ev("log", message="Looking for exposed sensitive files...")
            async for e in self.check_files(client):
                yield e

            yield self._ev("log", message=f"Crawling (max {self.max_pages} pages)...")
            points = []
            async for e in self.crawl(client, points):
                yield e
            yield self._ev("log", message=f"Found {len(points)} injection point(s) to test.")

            for method, url, params in points:
                for name in params:
                    yield self._ev("log", message=f"Testing parameter '{name}' on {url}")
                    async for e in self.test_param(client, method, url, params, name):
                        yield e
                    async for e in self.check_stored_xss(client, method, url, params, name):
                        yield e
            yield self._ev("done", error=False, report=self.report())

    def report(self) -> dict:
        """JSON-serializable summary of the scan so far (for export)."""

        from report import build_report

        return build_report(self.target, self.findings)

    # ---------- checks ----------
    async def check_passive(self, client):
        r = await self._req(client, "GET", self.target)
        if r is None:
            yield self._ev("log", message="Target unreachable.")
            return
        h = {k.lower(): v for k, v in r.headers.items()}
        csp = h.get("content-security-policy", "")
        wanted = [
            ("content-security-policy", "Missing Content-Security-Policy", "Medium"),
            ("x-content-type-options", "Missing X-Content-Type-Options", "Low"),
            ("referrer-policy", "Missing Referrer-Policy", "Low"),
        ]
        if "frame-ancestors" not in csp:
            wanted.append(("x-frame-options", "Clickjacking protection missing", "Medium"))
        if self.origin.startswith("https"):
            wanted.append(("strict-transport-security", "Missing HSTS header", "Medium"))
        for hdr, title, sev in wanted:
            if hdr not in h:
                f = self._finding(("hdr", hdr), sev, title, self.target,
                                  f"The response has no '{hdr}' header.", "headers")
                if f:
                    yield f

        for hdr in ("server", "x-powered-by"):
            if re.search(r"\d+\.\d+", h.get(hdr, "")):
                f = self._finding(("info", hdr), "Low", "Version disclosure", self.target,
                                  f"'{hdr}' reveals: {h[hdr]}", "info", h[hdr])
                if f:
                    yield f

        for c in r.headers.get_list("set-cookie"):
            name = c.split("=", 1)[0]
            low = c.lower()
            missing = [a for a in ("httponly", "samesite") if a not in low]
            if self.origin.startswith("https") and "secure" not in low:
                missing.append("secure")
            if missing:
                f = self._finding(("cookie", name), "Medium", f"Cookie '{name}' weak flags",
                                  self.target, "Missing: " + ", ".join(missing), "cookies")
                if f:
                    yield f

        evil = "https://evil.example"
        r2 = await self._req(client, "GET", self.target, headers={"Origin": evil})
        if r2 is not None:
            acao = r2.headers.get("access-control-allow-origin", "")
            creds = r2.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao == evil and creds:
                f = self._finding(("cors",), "High", "CORS reflects any origin with credentials",
                                  self.target, "Any website can read authenticated responses.", "cors", acao)
                if f:
                    yield f

    async def check_files(self, client):
        for path, validator, title in SENSITIVE_FILES:
            r = await self._req(client, "GET", self.origin + path, follow_redirects=False)
            if r is not None and r.status_code == 200 and validator(r):
                f = self._finding(("file", path), "High", title, self.origin + path,
                                  "Publicly reachable and looks real.", "files", r.text[:80])
                if f:
                    yield f

    async def crawl(self, client, points):
        queue, visited, seen_points = [self.target], set(), set()
        while queue and len(visited) < self.max_pages:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            r = await self._req(client, "GET", url)
            if r is None or "html" not in r.headers.get("content-type", ""):
                continue
            yield self._ev("log", message=f"Crawled {url}")
            self._add_point("GET", url, dict(parse_qsl(urlparse(url).query)), points, seen_points)
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                nxt = urljoin(url, a["href"]).split("#")[0]
                if nxt.startswith(self.origin) and nxt not in visited:
                    queue.append(nxt)
            for form in soup.find_all("form"):
                method = (form.get("method") or "get").upper()
                if method == "POST" and not self.test_post:
                    continue
                action = urljoin(url, form.get("action") or url)
                if not action.startswith(self.origin):
                    continue
                params = {}
                for inp in form.find_all(["input", "textarea", "select"]):
                    n = inp.get("name")
                    if n and inp.get("type") not in ("submit", "button", "file", "password"):
                        params[n] = inp.get("value") or "1"
                self._add_point(method, action.split("?")[0], params, points, seen_points)

    @staticmethod
    def _add_point(method, url, params, points, seen):
        base = urlunparse(urlparse(url)._replace(query="", fragment=""))
        key = (method, base, tuple(sorted(params)))
        if params and key not in seen:
            seen.add(key)
            points.append((method, base, params))

    async def _send(self, client, method, url, params):
        if method == "GET":
            return await self._req(client, "GET", url, params=params)
        return await self._req(client, "POST", url, data=params)

    async def test_param(self, client, method, url, params, name):
        base = await self._send(client, method, url, params)
        base_text = base.text if base is not None else ""

        # Reflected XSS: harmless canary with markup characters
        canary = "vl" + self.token[:6]
        payload = f'{canary}"\'<vl>'
        r = await self._send(client, method, url, {**params, name: payload})
        if r is not None and "html" in r.headers.get("content-type", "") and payload in r.text:
            f = self._finding(("xss", url, name), "High", "Reflected XSS", url,
                              f"Parameter '{name}' is echoed back without escaping.", "xss", payload)
            if f:
                yield f

        # Error-based SQL injection: single quote and look for DB error text
        r = await self._send(client, method, url, {**params, name: params[name] + "'"})
        if r is not None:
            hit = detect_sql_error(r.text)
            m = SQL_ERRORS.search(r.text)
            if hit and not SQL_ERRORS.search(base_text):
                f = self._finding(("sqli", url, name), "Critical", "Possible SQL injection", url,
                                  f"A single quote in '{name}' triggered a {hit[0]} database error.",
                                  "sqli", m.group(0))
                if f:
                    yield f

        # Open redirect
        if name.lower() in REDIRECT_PARAMS:
            target = "https://example.org/vl"
            r = await self._req(client, "GET" if method == "GET" else "POST", url,
                                **({"params": {**params, name: target}} if method == "GET"
                                   else {"data": {**params, name: target}}),
                                follow_redirects=False)
            if r is not None and r.status_code in (301, 302, 303, 307, 308) \
                    and urlparse(r.headers.get("location", "")).netloc == "example.org":
                f = self._finding(("redir", url, name), "Medium", "Open redirect", url,
                                  f"'{name}' lets attackers send users to any site.",
                                  "redirect", r.headers.get("location"))
                if f:
                    yield f

    async def check_stored_xss(self, client, method, url, params, name):
        """POST a harmless canary, then re-GET the page: if it returns
        unescaped later, it was stored. Only for apps you own."""
        if method != "POST":
            return
        canary = make_canary(self.token)
        await self._send(client, method, url, {**params, name: stored_payload(canary)})
        r = await self._req(client, "GET", url)
        if r is not None and is_stored_unescaped(r.text, canary):
            f = self._finding(("stored-xss", url, name), "High", "Stored XSS", url,
                              f"Parameter '{name}' was stored and shown back unescaped.",
                              "xss", stored_payload(canary))
            if f:
                yield f
