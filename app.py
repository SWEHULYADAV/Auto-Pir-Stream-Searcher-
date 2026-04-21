"""
AntiPiracy Evidence Collector — Single Entry Point

Usage:
    python app.py            # start web server + GUI (default)
    python app.py --cli      # interactive CLI mode
    python app.py --port 9000
    python app.py --reload   # dev auto-reload
"""

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, BackgroundTasks, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from modules.config import settings
from modules.models import EvidenceRequest, BatchRequest, EvidenceRecord, JobStatus
from modules.evidence_orchestrator import collect_with_retry as collect_evidence_for_url
from modules.report_generator import generate_evidence_report, generate_batch_summary_report
from modules.notifier import ws_manager, notify_job_update
from modules.storage import ensure_domain_result_dirs, get_domain_reports_dir, save_cluster_analysis
from modules.preset_store import list_presets, save_preset, get_preset
from modules.cluster_analyzer import analyze_clusters

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

evidence_store: dict[str, list[EvidenceRecord]] = {}
job_store: dict[str, JobStatus] = {}
_running_tasks: dict[str, asyncio.Task] = {}
# Hard lock for /evidence/collect so multi-tab/multi-click cannot run two
# interactive single collections at the same time.
_single_collect_lock = asyncio.Lock()
# Actual bind host used by uvicorn; populated in main() so the security warning reports
# the real listening interface (uvicorn binds to args.host, not settings.host).
_runtime_bind_host: str = ""


# ── SSRF guard for user-supplied URLs ───────────────────────────────────────
# Rejects schemes other than http(s), cloud metadata endpoints, and any URL whose
# hostname resolves to a private/loopback/link-local/reserved IP range.
_METADATA_HOSTS = frozenset({
    "169.254.169.254",                 # AWS / Azure IMDS
    "fd00:ec2::254",                   # AWS IMDSv6
    "metadata.google.internal",        # GCP
    "metadata.azure.com",              # Azure
    "100.100.100.200",                 # Alibaba
})

def _is_safe_public_url(url: str) -> tuple[bool, str]:
    """Return (is_safe, reason). Used to reject SSRF payloads at the API edge."""
    try:
        parsed = urlparse((url or "").strip())
    except Exception:
        return False, "malformed URL"
    if parsed.scheme not in ("http", "https"):
        return False, f"unsupported scheme: {parsed.scheme!r}"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing host"
    if host in _METADATA_HOSTS:
        return False, "cloud metadata endpoint blocked"
    # Block direct IP-literal pointing at private ranges before any DNS trip.
    try:
        addr = ipaddress.ip_address(host)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return False, f"blocked IP range: {host}"
    except ValueError:
        pass
    # DNS-resolve hostname and reject any private-range answer. A host that cannot be
    # resolved is allowed through — piracy DNS is notoriously flaky and the browser
    # path will fail closed on its own.
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = info[4][0]
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
                    return False, f"host resolves to blocked IP: {ip}"
            except ValueError:
                continue
    except socket.gaierror:
        pass
    return True, ""


@asynccontextmanager
async def lifespan(app: FastAPI):
    Path(settings.results_dir).mkdir(parents=True, exist_ok=True)
    Path("static").mkdir(parents=True, exist_ok=True)
    logger.info("AntiPiracy Evidence Collector started")

    # Print per-role LLM capability summary so user sees immediately whether
    # their configured models can do web-search and vision.
    try:
        from modules.llm_capabilities import detect, recommended_grounded_models
        roles = [
            ("research", settings.research_llm_model or settings.llm_model),
            ("navigation", settings.nav_llm_model or settings.llm_model),
            ("verify", settings.verify_llm_model or settings.llm_model),
            ("planner", getattr(settings, "planner_llm_model", None) or settings.nav_llm_model or settings.llm_model),
        ]
        logger.info("─── LLM capability matrix ──────────────────────────────")
        any_needs_grounding = False
        any_needs_vision = False
        for role, model in roles:
            if not model:
                logger.info(f"  {role:<11}: (disabled)")
                continue
            c = detect(model)
            gs = f"search={c.grounded_backend or 'NO'}"
            vs = f"vision={'YES' if c.vision else 'NO'}"
            logger.info(f"  {role:<11}: {model}  [{gs}, {vs}]")
            if role == "research" and not c.grounded_search:
                any_needs_grounding = True
            if role == "verify" and not c.vision:
                any_needs_vision = True
        if any_needs_grounding:
            logger.warning(
                "⚠ Research model cannot run live web search. "
                "It will use training knowledge (knowledge cutoff applies) + "
                "DuckDuckGo fallback. To enable grounded research, set "
                "RESEARCH_LLM_MODEL to one of: "
                + "; ".join(recommended_grounded_models())
            )
        if any_needs_vision:
            logger.warning(
                "⚠ Verify model cannot process images. "
                "Stream screenshots will fall back to text-only and "
                "visual matches_target will be CANNOT_DETERMINE. Set "
                "VERIFY_LLM_MODEL to a vision-capable model for visual proof."
            )
        logger.info("────────────────────────────────────────────────────────")
    except Exception as _cap_e:
        logger.debug(f"Capability summary skipped: {_cap_e}")

    # Warn when running without auth on a non-loopback interface. `_runtime_bind_host`
    # is set in main() and reflects the actual uvicorn bind (which may differ from
    # settings.host when --host is passed on the CLI).
    bind_host = _runtime_bind_host or settings.host
    if not settings.api_token and bind_host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "⚠ SECURITY WARNING: API_TOKEN is not set but server is bound to %s. "
            "All API endpoints are publicly accessible. Set API_TOKEN in .env for production use.",
            bind_host,
        )
    yield
    logger.info("Shutting down")


app = FastAPI(
    title="AntiPiracy Evidence Collector",
    description=(
        "Digital evidence collection tool for copyright infringement documentation. "
        "Generates court-ready reports for ISP blocking orders under Indian Copyright Act §65A."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory="static"), name="static")
# Results directory is NOT mounted publicly — served via authenticated /files/ endpoint below.
# (Previously mounted at /screenshots which exposed WHOIS, stream URLs, and forensic data publicly.)


# ── API Token authentication middleware ──────────────────────────────────────
# Activated only when API_TOKEN is set in .env.
# Exempt: health check, UI static files, WebSocket upgrades.
_AUTH_EXEMPT_PREFIXES = ("/static/", "/", "/ws")

@app.middleware("http")
async def _token_auth_middleware(request: Request, call_next):
    if settings.api_token:
        path = request.url.path
        exempt = path in ("/", "/health") or any(path.startswith(p) for p in ("/static/", "/ws"))
        if not exempt:
            token = request.headers.get("X-API-Token", "")
            if token != settings.api_token:
                return JSONResponse({"detail": "Unauthorized — set X-API-Token header"}, status_code=401)
    return await call_next(request)


# ── Authenticated evidence file serving ─────────────────────────────────────
@app.get("/files/{file_path:path}", summary="Serve evidence file (authenticated)")
async def serve_evidence_file(file_path: str):
    """Serve files from results_dir with path traversal protection."""
    results_root = Path(settings.results_dir).resolve()
    try:
        requested = (results_root / file_path).resolve(strict=False)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid path")
    # Proper containment check — rejects sibling dirs like "resultsX/.." and symlink escapes.
    try:
        requested.relative_to(results_root)
    except ValueError:
        raise HTTPException(status_code=403, detail="Access denied")
    if not requested.exists() or not requested.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(str(requested))


@app.get("/", include_in_schema=False)
async def root():
    return FileResponse("static/index.html")


def _sanitize_case_id(raw: str | None) -> str:
    """Strip path-traversal chars; auto-generate if blank."""
    if not raw or not raw.strip():
        return f"CASE-{uuid.uuid4().hex[:8].upper()}"
    safe = re.sub(r"[^A-Za-z0-9\-_]", "_", raw.strip())[:64]
    return safe or f"CASE-{uuid.uuid4().hex[:8].upper()}"


def _validate_identity_fields(req: EvidenceRequest) -> list[str]:
    """
    Enforce minimum target identity before starting collection.
    Sports/live workflows are very sensitive to missing event + participants.
    """
    ct = (req.content_type or "sports").strip().lower()
    sport = (req.sport or "").strip()
    event = (req.event or "").strip()
    teams = (req.teams or "").strip()
    missing: list[str] = []
    # Mandatory for all content types in this UI: category + title + identifiers.
    if not sport:
        missing.append("sport/category")
    if not event:
        missing.append("event/title")
    if not teams:
        missing.append("teams/participants/identifiers")
    # Extra guard for sports: do not accept generic fallback description.
    if ct == "sports" and (req.content_description or "").strip().lower() == "stream evidence":
        if "event/title" not in missing:
            missing.append("event/title")
        if "teams/participants/identifiers" not in missing:
            missing.append("teams/participants/identifiers")
    return missing


@app.post("/evidence/collect", response_model=EvidenceRecord, summary="Collect evidence for one URL")
async def collect_single(req: EvidenceRequest):
    case_id = _sanitize_case_id(req.case_id)

    # Single-run guard: prevent overlapping interactive collections in the same
    # process. Without this, users can trigger a second /evidence/collect while
    # the first is still navigating, which causes confusing mixed progress.
    running_case_ids = [cid for cid, task in _running_tasks.items() if task and not task.done()]
    if _single_collect_lock.locked() or running_case_ids:
        raise HTTPException(
            status_code=409,
            detail=(
                "Another collection is already in progress: "
                + (", ".join(running_case_ids[:3]) if running_case_ids else "active run")
                + ". Wait for it to finish or stop it before starting a new one."
            ),
        )

    missing = _validate_identity_fields(req)
    if missing:
        raise HTTPException(
            status_code=400,
            detail=(
                "Mandatory fields missing: " + ", ".join(missing) +
                ". Fill Content Identity before starting collection."
            ),
        )

    safe, reason = _is_safe_public_url(req.suspected_url)
    if not safe:
        raise HTTPException(status_code=400, detail=f"Refused suspected_url: {reason}")

    async with _single_collect_lock:
        task = asyncio.current_task()
        if task:
            _running_tasks[case_id] = task
        try:
            record = await collect_evidence_for_url(
                url=req.suspected_url,
                case_id=case_id,
                content_description=req.content_description,
                rights_holder=req.rights_holder,
                enforcement_officer=req.enforcement_officer,
                preset_name=req.preset_name,
                save_as_preset=req.save_preset,
                screenshots_dir="screenshots",
                headed_mode=req.headed_mode,
                content_type=req.content_type,
            )
        except asyncio.CancelledError:
            logger.info(f"[{case_id}] Collection cancelled by user")
            raise HTTPException(status_code=499, detail=f"Collection cancelled: {case_id}")
        finally:
            _running_tasks.pop(case_id, None)

    evidence_store.setdefault(case_id, []).append(record)
    try:
        case_records = evidence_store.get(case_id, [])
        if len(case_records) >= 2:
            analysis = analyze_clusters(case_records)
            save_cluster_analysis(analysis, case_id, record.suspected_url)
    except Exception as e:
        logger.warning(f"[{case_id}] Cluster analysis save failed: {e}")
    return record


@app.post("/evidence/cancel/{case_id}", summary="Cancel an in-progress evidence collection")
async def cancel_collection(case_id: str):
    task = _running_tasks.get(case_id)
    if task and not task.done():
        task.cancel()
        return {"status": "cancelled", "case_id": case_id}
    return {"status": "not_running", "case_id": case_id}


@app.post("/evidence/batch", response_model=dict, summary="Batch evidence collection (async)")
async def collect_batch(req: BatchRequest, background_tasks: BackgroundTasks):
    # Drop obviously unsafe URLs up-front so the batch doesn't silently attempt SSRF.
    safe_urls: list[str] = []
    rejected: list[dict] = []
    for u in req.urls:
        ok, reason = _is_safe_public_url(u)
        if ok:
            safe_urls.append(u)
        else:
            rejected.append({"url": u, "reason": reason})
    if not safe_urls:
        raise HTTPException(status_code=400, detail={"message": "No safe URLs in batch", "rejected": rejected})
    req.urls = safe_urls

    job_id = str(uuid.uuid4())
    job = JobStatus(
        job_id=job_id,
        status="pending",
        total=len(req.urls),
        completed=0,
    )
    job_store[job_id] = job
    background_tasks.add_task(_run_batch_job, job_id, req)
    return {
        "job_id": job_id,
        "total_urls": len(req.urls),
        "status": "pending",
        "rejected": rejected,
    }


async def _run_batch_job(job_id: str, req: BatchRequest):
    job = job_store[job_id]
    job.status = "running"
    await notify_job_update(job_id, "running", f"Processing {len(req.urls)} URLs")

    records: list[EvidenceRecord] = []
    case_id = _sanitize_case_id(req.case_id)

    # Controlled concurrency — configurable via BATCH_CONCURRENCY in .env
    semaphore = asyncio.Semaphore(settings.batch_concurrency)

    async def _process_url(url: str) -> EvidenceRecord | None:
        async with semaphore:
            try:
                record = await collect_evidence_for_url(
                    url=url,
                    case_id=case_id,
                    content_description=req.content_description,
                    rights_holder=req.rights_holder,
                    enforcement_officer=req.enforcement_officer,
                    screenshots_dir="screenshots",
                    content_type=getattr(req, "content_type", "sports"),
                )
                job.completed += 1
                await notify_job_update(
                    job_id,
                    "running",
                    f"[{job.completed}/{len(req.urls)}] Collected: {url[:60]} — infringing={record.infringing_content_visible}",
                )
                return record
            except Exception as e:
                logger.error(f"Batch job {job_id}: error on {url}: {e}")
                await notify_job_update(job_id, "running", f"Error on {url}: {e}")
                return None

    gathered = await asyncio.gather(*[_process_url(url) for url in req.urls], return_exceptions=False)
    records = [r for r in gathered if r is not None]

    evidence_store.setdefault(case_id, []).extend(records)
    try:
        if records:
            analysis = analyze_clusters(evidence_store.get(case_id, []))
            save_cluster_analysis(analysis, case_id, records[0].suspected_url)
    except Exception as e:
        logger.warning(f"[{case_id}] Batch cluster analysis save failed: {e}")
    job.status = "completed"
    job.records = records
    await notify_job_update(
        job_id,
        "completed",
        f"Done. {len(records)} URLs processed, "
        f"{sum(1 for r in records if r.infringing_content_visible)} infringing confirmed.",
    )
    logger.info(f"Batch job {job_id} completed: {len(records)} records")


@app.get("/jobs/{job_id}", response_model=JobStatus, summary="Get batch job status")
async def get_job_status(job_id: str):
    if job_id not in job_store:
        raise HTTPException(status_code=404, detail="Job not found")
    return job_store[job_id]


@app.get("/jobs/{job_id}/stream", summary="SSE real-time job progress")
async def stream_job_events(job_id: str):
    if job_id not in job_store:
        raise HTTPException(status_code=404, detail="Job not found")

    async def event_gen():
        job = job_store[job_id]
        yield f"data: {json.dumps({'status': job.status, 'completed': job.completed, 'total': job.total}, default=str)}\n\n"

        last = job.completed
        while job_store[job_id].status in ("pending", "running"):
            await asyncio.sleep(1)
            job = job_store[job_id]
            if job.completed != last:
                payload = {
                    "status": job.status,
                    "completed": job.completed,
                    "total": job.total,
                }
                yield f"data: {json.dumps(payload, default=str)}\n\n"
                last = job.completed

        final = job_store[job_id]
        yield f"data: {json.dumps({'status': final.status, 'completed': final.completed, 'total': final.total}, default=str)}\n\n"

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.websocket("/ws/{job_id}")
async def websocket_endpoint(websocket: WebSocket, job_id: str, token: str = ""):
    # Validate API token for WebSocket upgrades (middleware doesn't cover WS).
    # Token accepted via ?token= query-param (browsers can't set custom headers on WS).
    if settings.api_token and token != settings.api_token:
        await websocket.close(code=4401, reason="Unauthorized")
        return
    await ws_manager.connect(job_id, websocket)
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if msg.get("event") == "decision_response":
                prompt_id = str(msg.get("prompt_id") or "").strip()
                choice = str(msg.get("choice") or "").strip()
                if prompt_id:
                    ws_manager.resolve_decision(job_id, prompt_id, choice)
    except WebSocketDisconnect:
        ws_manager.disconnect(job_id, websocket)


@app.get("/evidence/{case_id}", response_model=list[EvidenceRecord], summary="Get all records for a case")
async def get_evidence(case_id: str):
    if case_id not in evidence_store:
        raise HTTPException(status_code=404, detail="Case not found")
    return evidence_store[case_id]


@app.get("/presets", summary="List saved match presets")
async def get_presets():
    return [p.model_dump(mode="json") for p in list_presets()]


@app.get("/presets/{name}", summary="Get one saved match preset")
async def get_one_preset(name: str):
    preset = get_preset(name)
    if not preset:
        raise HTTPException(status_code=404, detail="Preset not found")
    return preset.model_dump(mode="json")


@app.post("/presets", summary="Save a reusable match preset")
async def create_preset(payload: dict):
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Preset name is required")
    preset = save_preset(
        name=name,
        sport=payload.get("sport", ""),
        event=payload.get("event", ""),
        teams=payload.get("teams", ""),
        rights_holder=payload.get("rights_holder", ""),
        enforcement_officer=payload.get("enforcement_officer", ""),
        content_description=payload.get("content_description", ""),
        web_context=payload.get("web_context", ""),
        keywords=payload.get("keywords"),
        content_type=payload.get("content_type", "sports"),
    )
    return preset.model_dump(mode="json")


@app.get("/reports/{case_id}/pdf", summary="Download individual PDF report for latest record")
async def download_individual_pdf(case_id: str, url_index: int = -1):
    if case_id not in evidence_store or not evidence_store[case_id]:
        raise HTTPException(status_code=404, detail="No evidence found for case")

    records = evidence_store[case_id]
    try:
        record = records[url_index]
    except IndexError:
        raise HTTPException(status_code=400, detail=f"url_index {url_index} out of range (0–{len(records)-1})")
    output_dir = str(get_domain_reports_dir(record.suspected_url))
    ensure_domain_result_dirs(record.suspected_url)
    pdf_path = generate_evidence_report(record, output_dir=output_dir)

    return FileResponse(
        path=pdf_path,
        media_type="application/pdf",
        filename=os.path.basename(pdf_path),
    )


@app.get("/reports/{case_id}/batch", summary="Download batch summary PDF for all URLs in case")
async def download_batch_pdf(case_id: str):
    if case_id not in evidence_store or not evidence_store[case_id]:
        raise HTTPException(status_code=404, detail="No evidence found for case")

    records = evidence_store[case_id]
    output_dir = str(get_domain_reports_dir(records[0].suspected_url))
    ensure_domain_result_dirs(records[0].suspected_url)
    pdf_path = generate_batch_summary_report(records, case_id, output_dir=output_dir)

    return FileResponse(
        path=pdf_path,
        media_type="application/pdf",
        filename=os.path.basename(pdf_path),
    )


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cases_in_memory": len(evidence_store),
        "jobs_in_memory": len(job_store),
    }


def main():
    parser = argparse.ArgumentParser(
        prog="app.py",
        description="AntiPiracy Evidence Collector",
    )
    parser.add_argument("--cli", action="store_true", help="Run interactive CLI mode")
    parser.add_argument("--host", default="0.0.0.0", help="Server host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Server port (default: 8000)")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload (dev only)")
    args = parser.parse_args()

    if args.cli:
        from modules.collect import run
        print("\n  AntiPiracy Evidence Collector — CLI Mode")
        print("  ----------------------------------------\n")
        asyncio.run(run())
        return

    import uvicorn
    global _runtime_bind_host
    _runtime_bind_host = args.host
    print("\n  AntiPiracy Evidence Collector — Web Mode")
    print(f"  Open in browser: http://localhost:{args.port}")
    print(f"  API docs:        http://localhost:{args.port}/docs\n")
    uvicorn.run(
        "app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
