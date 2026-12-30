"""VulnLens web UI + live streaming API. Run locally: python server.py"""
import json
import secrets
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

from ai import explain
from checks import all_checks
from pdf_report import build_pdf_report
from report import build_report
from scanner import Scanner

app = FastAPI(title="VulnLens")
STATIC = Path(__file__).parent / "static"


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/checks")
def list_checks():
    """What this scanner checks (educational use; own apps only)."""
    return {"checks": all_checks()}


@app.get("/api/token")
def token():
    return {"token": secrets.token_hex(8)}


@app.get("/api/scan")
async def scan(target: str, token: str, test_post: bool = False, session_cookie: str = ""):
    scanner = Scanner(target, token, test_post=test_post, session_cookie=session_cookie)

    async def stream():
        async for ev in scanner.run():
            yield f"data: {json.dumps(ev)}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream")


class ExplainReq(BaseModel):
    findings: list[dict]
    stack: str = "unknown"


class ReportReq(BaseModel):

    target: str

    findings: list[dict]


@app.post("/api/report")
def report_endpoint(req: ReportReq):
    """Downloadable JSON report for a finished scan."""

    return JSONResponse(
        build_report(req.target, req.findings),
        headers={"Content-Disposition": 'attachment; filename="vulnlens-report.json"'},
    )


@app.post("/api/report/pdf")
def report_pdf_endpoint(req: ReportReq):
    """Downloadable PDF report (educational use; scan only your own apps)."""
    return Response(build_pdf_report(build_report(req.target, req.findings)),
                    media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="vulnlens-report.pdf"'})


@app.post("/api/explain")
def explain_endpoint(req: ExplainReq):
    return {"text": explain(req.findings, req.stack)}


if __name__ == "__main__":
    import uvicorn

    # Bound to localhost on purpose: don't expose this scanner publicly.
    uvicorn.run(app, host="127.0.0.1", port=8000)
