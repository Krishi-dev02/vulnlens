"""Dependency-free PDF report export for VulnLens findings.

Educational use only: only scan systems you own or have explicit
written permission to test.
"""

def _esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

def _wrap(text: str, width: int = 95):
    lines = []
    for raw in str(text).splitlines() or [""]:
        while len(raw) > width:
            cut = raw.rfind(" ", 0, width) or width
            lines.append(raw[:cut]); raw = raw[cut:].lstrip()
        lines.append(raw)
    return lines

def build_pdf_report(report: dict) -> bytes:
    """Render a build_report() dict as a simple multi-page PDF (bytes)."""
    lines = ["VulnLens scan report", f"Target: {report.get('target','')}",
             f"Generated: {report.get('generated_at','')}",
             f"Total findings: {report.get('total_findings',0)}",
             "By severity: " + ", ".join(f"{k}={v}" for k, v in report.get("by_severity", {}).items()),
             "", "Educational use only - only scan systems you own.", ""]
    for i, f in enumerate(report.get("findings", []), 1):
        lines += [f"{i}. [{f.get('severity','')}] {f.get('title','')}",
                  f"   URL: {f.get('url','')}"]
        lines += ["   " + x for x in _wrap(f.get("detail", ""))]
        lines += ["   Fix: " + x for x in _wrap(f.get("fix", ""))]
        lines.append("")
    pages = [lines[i:i+45] for i in range(0, len(lines), 45)] or [[]]
    objects, offsets = [], []
    def add(body: bytes):
        objects.append(body); return len(objects)
    font_id = 3 + 2 * len(pages)
    kids = " ".join(f"{3 + 2*i} 0 R" for i in range(len(pages)))
    add(b"<< /Type /Catalog /Pages 2 0 R >>")
    add(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    for page in pages:
        content = ["BT /F1 11 Tf 50 790 Td 14 TL"]
        for line in page:
            content.append(f"({_esc(line)}) Tj T*")
        content.append("ET")
        stream = "\n".join(content).encode("latin-1", "replace")
        add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
            f"/Contents {len(objects)+2} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>".encode())
        add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out = bytearray(b"%PDF-1.4\n")
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return bytes(out)
