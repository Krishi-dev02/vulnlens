"""Stored-XSS canary detection helpers for VulnLens.

Educational use only: only scan systems you own or have explicit
written permission to test. The canary is a harmless marker string;
nothing is executed and no data is extracted.
"""

def make_canary(token: str) -> str:
    return "vlstored" + "".join(c for c in token if c.isalnum())[:8]

def stored_payload(canary: str) -> str:
    return f'{canary}"\'<vl>'

def is_stored_unescaped(page_text: str, canary: str) -> bool:
    """True if the payload came back later, still unescaped (stored XSS)."""
    return stored_payload(canary) in (page_text or "")

def is_stored_escaped(page_text: str, canary: str) -> bool:
    text = page_text or ""
    return canary in text and not is_stored_unescaped(text, canary)
