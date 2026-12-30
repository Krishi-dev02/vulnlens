import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from stored_xss import make_canary, stored_payload, is_stored_unescaped, is_stored_escaped

def test_canary_and_payload():
    c = make_canary("abc123!!xyz")
    assert c.startswith("vlstored") and "!" not in c
    assert stored_payload(c) in f"<div>{stored_payload(c)}</div>"

def test_unescaped_is_stored_xss():
    c = make_canary("tok12345")
    assert is_stored_unescaped(f"comment: {stored_payload(c)}", c)
    assert not is_stored_escaped(f"comment: {stored_payload(c)}", c)

def test_escaped_is_safe():
    c = make_canary("tok12345")
    page = f"comment: {c}&quot;&#x27;&lt;vl&gt;"
    assert is_stored_escaped(page, c) and not is_stored_unescaped(page, c)
