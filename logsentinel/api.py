"""HTTP API: upload a log file, get the findings back as JSON or HTML.

Run locally with:  uvicorn logsentinel.api:app --reload
"""
from __future__ import annotations

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse

from . import __version__
from .detectors import run_all
from .parsers import parse_lines
from .report import summarise, to_html

MAX_BYTES = 5 * 1024 * 1024

app = FastAPI(
    title="Log Sentinel",
    version=__version__,
    description="Upload SSH (auth.log) or web access logs and get back the suspicious activity they contain.",
)


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse("/docs")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


async def _analyse(file: UploadFile, year: int | None):
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than 5 MB.")
    if not data.strip():
        raise HTTPException(status_code=400, detail="File is empty.")
    parsed = parse_lines(data.decode("utf-8", errors="replace").splitlines(), year=year)
    if not parsed.events:
        raise HTTPException(status_code=422, detail="No SSH or web access log lines were recognised.")
    findings = run_all(parsed.events)
    return summarise(parsed.events, findings, parsed.skipped), findings


@app.post("/analyse")
async def analyse(
    file: UploadFile = File(..., description="auth.log or access.log, up to 5 MB"),
    year: int | None = Query(None, description="Year for syslog lines, which carry no year"),
) -> dict:
    summary, findings = await _analyse(file, year)
    return {"summary": summary, "findings": [f.to_dict() for f in findings]}


@app.post("/analyse/html", response_class=HTMLResponse)
async def analyse_html(file: UploadFile = File(...), year: int | None = Query(None)) -> str:
    summary, findings = await _analyse(file, year)
    return to_html(summary, findings)
