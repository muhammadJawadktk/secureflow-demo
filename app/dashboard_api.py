"""Dashboard routes mounted on the ADK FastAPI app.

GET  /dashboard          the dashboard page
GET  /api/runs           every pipeline run with events, attempts, gates, PR
GET  /api/findings       backlog summary by type and severity
POST /api/run/{id}       start the pipeline on a finding in the background
"""
from __future__ import annotations

import asyncio
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from app.core import runlog
from app.core.findings import load_all

router = APIRouter()
PAGE = Path(__file__).parent / "static" / "dashboard.html"
_tasks: set[asyncio.Task] = set()
# Manual baseline for comparison: GitHub's Copilot Autofix beta data, median 1.5 h per alert fixed by hand.
MANUAL_BASELINE_MIN = 90


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard() -> str:
    return PAGE.read_text(encoding="utf-8")


@router.get("/api/runs")
def runs() -> list[dict]:
    return runlog.all_runs()


@router.get("/api/findings")
def findings() -> dict:
    allf = load_all()
    fixed = {r["finding"]["finding_id"] for r in runlog.all_runs() if r.get("status") == "fixed"}
    open_ = [f for fid, f in allf.items() if fid not in fixed]
    return {
        "total": len(allf), "fixed": len(fixed),
        "open_by_severity": Counter(f.severity for f in open_),
        "open_by_type": Counter(f.finding_type for f in open_),
        "manual_baseline_min": MANUAL_BASELINE_MIN,
        "demo": ["SF-0018", "SF-0043", "SF-0101", "SF-0363", "SF-AGENT-001", "SF-AGENT-002"],
        "ids": sorted(allf),
    }


@router.post("/api/run/{finding_id}")
async def start(finding_id: str) -> dict:
    if finding_id not in load_all():
        raise HTTPException(404, f"unknown finding {finding_id}")
    from app.run import run_finding
    t = asyncio.create_task(run_finding(finding_id))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return {"started": finding_id}
