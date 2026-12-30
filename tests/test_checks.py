import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import checks

def test_builtin_checks_registered():
    ids = {c["id"] for c in checks.all_checks()}
    assert {"reflected-xss", "stored-xss", "sqli", "csrf-token"} <= ids
    assert checks.get_check("sqli").severity == "Critical"
    assert checks.get_check("nope") is None

def test_duplicate_registration_rejected():
    try:
        checks.register(checks.Check("sqli", "x", "Low", "y"))
        assert False, "should have raised"
    except ValueError:
        pass
