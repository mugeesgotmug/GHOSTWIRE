"""
server.py
---------
Turns the CLI framework into a small web app:

  GET  /                 -> serves site/index.html (the live scan UI)
  POST /api/scan         -> runs the real agent (target -> IntelligenceReport), returns JSON
  GET  /api/scan/stream  -> Server-Sent Events version: streams tool-call progress, then the final report
  GET  /api/health       -> basic liveness check (also confirms which API keys are configured)

This calls the SAME agent.run_agent() used by the CLI -- it makes real
outbound calls to VirusTotal / AbuseIPDB / WHOIS / DNS / HIBP (whichever
keys are configured) and to the Claude API. Nothing here is mocked.

Run locally:
    uvicorn server:app --reload --port 8000

Deploy: see README.md "Deploying the live site" section.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import queue
import threading
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

load_dotenv()

import agent as agent_module  # noqa: E402  (import after load_dotenv on purpose)
from tools.models import classify_target  # noqa: E402

logger = logging.getLogger("server")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="GHOSTWIRE API")

# Same-origin by default (frontend is served from this app). Loosen only
# if you're hosting the frontend somewhere else and know what you're doing.
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ALLOW_ORIGINS", "*").split(","),
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

SITE_DIR = Path(__file__).parent / "site"

# Very small in-memory rate limiter: N scans per IP per window. This is a
# public-facing form hitting metered/rate-limited third-party APIs and the
# Claude API, so an unlimited endpoint is a real cost/abuse risk.
_RATE_LIMIT = int(os.getenv("SCAN_RATE_LIMIT_PER_HOUR", "10"))
_scan_log: dict[str, list[float]] = {}
_scan_log_lock = threading.Lock()


def _check_rate_limit(client_ip: str) -> None:
    import time
    now = time.time()
    window_start = now - 3600
    with _scan_log_lock:
        history = [t for t in _scan_log.get(client_ip, []) if t > window_start]
        if len(history) >= _RATE_LIMIT:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again later.")
        history.append(now)
        _scan_log[client_ip] = history


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    max_turns: int = Field(default=8, ge=1, le=15)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "anthropic_configured": bool(os.getenv("ANTHROPIC_API_KEY")),
        "virustotal_configured": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        "abuseipdb_configured": bool(os.getenv("ABUSEIPDB_API_KEY")),
        "hibp_configured": bool(os.getenv("HIBP_API_KEY")),
    }


@app.post("/api/scan")
def scan(req: ScanRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    _check_rate_limit(client_ip)

    target_type = classify_target(req.target)
    if target_type.value == "unknown":
        raise HTTPException(status_code=400, detail="Couldn't classify that as an IP, domain, email, or username.")

    try:
        report = agent_module.run_agent(req.target, max_turns=req.max_turns)
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))

    return json.loads(report.model_dump_json())


@app.get("/api/scan/stream")
def scan_stream(target: str, max_turns: int = 8):
    """
    Server-Sent Events endpoint: streams {type: tool_started|tool_finished|
    report_submitted|report|error, ...} lines as the scan progresses, so the
    frontend can show live tool-by-tool status instead of one long spinner.
    """
    target_type = classify_target(target)
    if target_type.value == "unknown":
        def bad():
            yield f"data: {json.dumps({'type': 'error', 'message': 'Unrecognized target format.'})}\n\n"
        return StreamingResponse(bad(), media_type="text/event-stream")

    if not os.getenv("ANTHROPIC_API_KEY"):
        def no_key():
            yield f"data: {json.dumps({'type': 'error', 'message': 'Server is missing ANTHROPIC_API_KEY.'})}\n\n"
        return StreamingResponse(no_key(), media_type="text/event-stream")

    event_q: "queue.Queue" = queue.Queue()
    SENTINEL = object()

    def worker():
        try:
            def on_event(evt):
                event_q.put(evt)

            report = agent_module.run_agent(target, max_turns=max_turns, on_event=on_event)
            event_q.put({"type": "report", "report": json.loads(report.model_dump_json())})
        except Exception as e:  # noqa: BLE001
            logger.exception("Scan worker failed")
            event_q.put({"type": "error", "message": str(e)})
        finally:
            event_q.put(SENTINEL)

    threading.Thread(target=worker, daemon=True).start()

    def gen():
        while True:
            evt = event_q.get()
            if evt is SENTINEL:
                break
            yield f"data: {json.dumps(evt, default=str)}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/")
def index():
    index_path = SITE_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="site/index.html not found")
    return FileResponse(index_path)


# Serve anything else in site/ (css/js/images if you split them out later)
if SITE_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(SITE_DIR)), name="static")
