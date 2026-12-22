"""Tests for JSON report export and the passive CSRF-token check."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from bs4 import BeautifulSoup

from report import build_report, report_to_json
from scanner import form_has_csrf_token

FINDINGS = [
    {"type": "finding", "severity": "High", "title": "Reflected XSS",
     "url": "http://127.0.0.1/search", "detail": "echoed", "fix": "escape",
     "evidence": "vl123"},
    {"type": "finding", "severity": "Medium", "title": "POST form without anti-CSRF token",
     "url": "http://127.0.0.1/transfer", "detail": "no token", "fix": "add token",
     "evidence": ""},
    {"type": "finding", "severity": "High", "title": "CORS reflects any origin",
     "url": "http://127.0.0.1/", "detail": "reflected", "fix": "allow-list",
     "evidence": "https://evil.example"},
]


def test_build_report_counts_and_fields():
    report = build_report("http://127.0.0.1", FINDINGS)
    assert report["total_findings"] == 3
    assert report["by_severity"] == {"Critical": 0, "High": 2, "Medium": 1, "Low": 0}
    assert report["target"] == "http://127.0.0.1"
    assert "type" not in report["findings"][0]  # internal event field stripped


def test_report_to_json_round_trip():
    parsed = json.loads(report_to_json(build_report("http://127.0.0.1", FINDINGS)))
    assert parsed["findings"][1]["title"].startswith("POST form")


def _form(html):
    return BeautifulSoup(html, "html.parser").find("form")


def test_csrf_token_detected():
    form = _form('<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="x"></form>')
    assert form_has_csrf_token(form) is True


def test_csrf_token_missing():
    form = _form('<form method="post"><input name="amount"><input type="submit"></form>')
    assert form_has_csrf_token(form) is False
