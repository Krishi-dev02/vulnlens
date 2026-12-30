import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pdf_report import build_pdf_report

REPORT = {"target": "http://127.0.0.1:8000", "generated_at": "2026-12-30",
          "total_findings": 1, "by_severity": {"High": 1},
          "findings": [{"severity": "High", "title": "Reflected XSS (test)",
                        "url": "http://127.0.0.1/?q=1", "detail": "Echoed back.",
                        "fix": "Escape output.", "evidence": "x"}]}

def test_pdf_header_and_content():
    pdf = build_pdf_report(REPORT)
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    assert b"Reflected XSS" in pdf and b"Educational use only" in pdf

def test_empty_report():
    pdf = build_pdf_report({"target": "x", "findings": []})
    assert pdf.startswith(b"%PDF")
