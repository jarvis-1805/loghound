"""LogHound local web server: analysis jobs, grounded chat, reports."""

from __future__ import annotations

import threading
import traceback
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app import analyzer, report
from app.log_parser import parse_log

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="LogHound")

_jobs: dict[str, dict] = {}
_active_lock = threading.Lock()
_state_lock = threading.Lock()
_last: dict | None = None


class AnalyzeRequest(BaseModel):
    path: str


class ChatRequest(BaseModel):
    message: str
    history: list[dict] = []


def _clean_history(history: list[dict]) -> list[dict]:
    cleaned = []
    for turn in history[-8:]:
        role = turn.get("role")
        content = str(turn.get("content", ""))[:4000]
        if role in ("user", "assistant") and content.strip():
            cleaned.append({"role": role, "content": content})
    return cleaned


def _run_job(job_id: str, path: str) -> None:
    global _last
    job = _jobs[job_id]
    try:
        job["progress"] = "Parsing log file..."
        profile = parse_log(path)
        job["progress"] = f"Parsed {profile['total_lines']:,} lines. Contacting model..."
        analysis = analyzer.analyze(profile, progress=lambda message: job.__setitem__("progress", message))
        job["progress"] = "Writing text report..."
        report_path = report.write_report(profile, analysis)
        result = {"profile": profile, "analysis": analysis, "report_path": report_path}
        with _state_lock:
            _last = result
        job["result"] = result
        job["status"] = "done"
    except Exception as exc:
        job["error"] = f"{type(exc).__name__}: {exc}"
        job["status"] = "error"
        traceback.print_exc()
    finally:
        _active_lock.release()


@app.post("/api/analyze")
def start_analysis(request: AnalyzeRequest):
    if not _active_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="An analysis is already running")
    job_id = uuid.uuid4().hex[:12]
    _jobs[job_id] = {"status": "running", "progress": "Starting...", "result": None, "error": None}
    try:
        threading.Thread(target=_run_job, args=(job_id, request.path), daemon=True).start()
    except Exception:
        _active_lock.release()
        raise
    return {"job_id": job_id}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str):
    job = _jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Unknown job")
    return job


@app.get("/api/report/{job_id}")
def get_report(job_id: str):
    job = _jobs.get(job_id)
    if not job or job["status"] != "done":
        raise HTTPException(status_code=404, detail="Report not ready")
    report_path = Path(job["result"]["report_path"])
    return FileResponse(report_path, filename=report_path.name, media_type="text/plain")


@app.post("/api/chat")
def chat(request: ChatRequest):
    with _state_lock:
        context = _last
    if context is None:
        raise HTTPException(status_code=400, detail="No analysis yet - run an analysis first")
    message = request.message.strip()
    if not message:
        raise HTTPException(status_code=400, detail="Message is empty")
    try:
        reply = analyzer.chat(
            message,
            _clean_history(request.history),
            context["profile"],
            context["analysis"]["summary"],
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"reply": reply}


@app.get("/api/health")
def health():
    return analyzer.check_health()


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")


app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000)
