"""JSON report export for VulnLens scan findings."""

import json
from collections import Counter
from datetime import datetime, timezone

SEVERITIES = ("Critical", "High", "Medium", "Low")


def build_report(target: str, findings: list[dict]) -> dict:
    """Build a JSON-serializable report from finding events.

    Only the public fields of each finding are kept, so the report is safe
    to save or share with whoever owns the scanned app.
    """
    clean = [
        {
            "severity": f.get("severity", ""),
            "title": f.get("title", ""),
            "url": f.get("url", ""),
            "detail": f.get("detail", ""),
            "fix": f.get("fix", ""),
            "evidence": f.get("evidence", ""),
        }
        for f in findings
    ]
    counts = Counter(f["severity"] for f in clean)
    return {
        "tool": "VulnLens",
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(clean),
        "by_severity": {sev: counts.get(sev, 0) for sev in SEVERITIES},
        "findings": clean,
    }


def report_to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)
