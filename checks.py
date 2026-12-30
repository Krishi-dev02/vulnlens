"""Plugin-style registry of VulnLens checks.

New checks register here with metadata; the UI/API can list them and
users can see exactly what a scan will (and will not) do.
Educational use only: only scan systems you own or may test.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str
    description: str
    requires_post_opt_in: bool = False

_REGISTRY: dict[str, Check] = {}

def register(check: Check) -> Check:
    if check.id in _REGISTRY:
        raise ValueError(f"Duplicate check id: {check.id}")
    _REGISTRY[check.id] = check
    return check

def all_checks() -> list[dict]:
    return [vars(c) for c in _REGISTRY.values()]

def get_check(check_id: str):
    return _REGISTRY.get(check_id)

for _c in [
    Check("reflected-xss", "Reflected XSS", "High", "Harmless canary echoed unescaped"),
    Check("stored-xss", "Stored XSS", "High", "Canary stored and shown back unescaped", True),
    Check("sqli", "Error-based SQL injection", "Critical", "Single-quote probe, DB error signatures"),
    Check("open-redirect", "Open redirect", "Medium", "Redirect parameter to external site"),
    Check("security-headers", "Missing security headers", "Medium", "CSP, HSTS, frame protection"),
    Check("cookie-flags", "Weak cookie flags", "Medium", "Secure / HttpOnly / SameSite"),
    Check("cors", "CORS misconfiguration", "High", "Reflected origin with credentials"),
    Check("exposed-files", "Exposed sensitive files", "High", ".env, .git/HEAD, phpinfo and more"),
    Check("csrf-token", "POST form without CSRF token", "Medium", "Passive form inspection", True),
    Check("version-disclosure", "Version disclosure", "Low", "Server / X-Powered-By banners"),
]:
    register(_c)
