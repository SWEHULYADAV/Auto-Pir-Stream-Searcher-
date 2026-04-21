import json
import logging
import asyncio
from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self):
        self.active: dict[str, list[WebSocket]] = {}
        self._decision_waiters: dict[tuple[str, str], asyncio.Future] = {}

    async def connect(self, job_id: str, ws: WebSocket):
        await ws.accept()
        self.active.setdefault(job_id, []).append(ws)

    def disconnect(self, job_id: str, ws: WebSocket):
        if job_id in self.active:
            try:
                self.active[job_id].remove(ws)
            except ValueError:
                pass

    async def send_to_job(self, job_id: str, data: dict):
        if job_id not in self.active:
            return
        dead = []
        for ws in self.active[job_id]:
            try:
                await ws.send_text(json.dumps(data, default=str))
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(job_id, ws)

    def create_decision_waiter(self, job_id: str, prompt_id: str) -> asyncio.Future:
        key = (job_id, prompt_id)
        fut = self._decision_waiters.get(key)
        if fut and not fut.done():
            return fut
        fut = asyncio.get_running_loop().create_future()
        self._decision_waiters[key] = fut
        return fut

    def resolve_decision(self, job_id: str, prompt_id: str, choice: str) -> bool:
        key = (job_id, prompt_id)
        fut = self._decision_waiters.get(key)
        if not fut or fut.done():
            return False
        fut.set_result(choice)
        return True

    def clear_decision_waiter(self, job_id: str, prompt_id: str):
        self._decision_waiters.pop((job_id, prompt_id), None)


ws_manager = ConnectionManager()


async def notify_job_update(job_id: str, status: str, message: str = ""):
    await ws_manager.send_to_job(job_id, {
        "event": "job_update",
        "job_id": job_id,
        "status": status,
        "message": message,
    })


async def notify_live_progress(
    job_id: str,
    stage: str,
    message: str,
    level: str = "info",
    payload: dict | None = None,
):
    await ws_manager.send_to_job(job_id, {
        "event": "progress",
        "job_id": job_id,
        "stage": stage,
        "message": message,
        "level": level,
        "payload": payload or {},
    })


async def notify_stream_match(
    job_id: str,
    stream_url: str,
    confidence: str,
    content_description: str,
    screenshot_path: str | None = None,
):
    """Send immediate WebSocket alert when LLM confirms a matching stream."""
    await ws_manager.send_to_job(job_id, {
        "event": "stream_match",
        "job_id": job_id,
        "stream_url": stream_url,
        "confidence": confidence,
        "content_description": content_description,
        "screenshot_path": screenshot_path,
    })


async def request_user_decision(
    job_id: str,
    stage: str,
    message: str,
    options: list[dict],
    prompt_id: str,
    timeout_seconds: float = 25.0,
    default_choice: str = "continue",
) -> str:
    """
    Ask UI for a run-time decision via websocket popup and wait for response.
    Returns selected choice or default on timeout/error.
    """
    fut = ws_manager.create_decision_waiter(job_id, prompt_id)
    await ws_manager.send_to_job(job_id, {
        "event": "decision_required",
        "job_id": job_id,
        "stage": stage,
        "message": message,
        "prompt_id": prompt_id,
        "options": options,
        "timeout_seconds": timeout_seconds,
        "default_choice": default_choice,
    })
    try:
        choice = await asyncio.wait_for(fut, timeout=timeout_seconds)
        return str(choice or default_choice)
    except Exception:
        return default_choice
    finally:
        ws_manager.clear_decision_waiter(job_id, prompt_id)
