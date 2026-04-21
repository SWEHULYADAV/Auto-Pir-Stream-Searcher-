import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .config import settings
from .models import MatchPreset


def _preset_path() -> Path:
    path = Path(settings.results_dir) / "_presets" / "match_presets.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("{}", encoding="utf-8")
    return path


def _read_all() -> dict:
    path = _preset_path()
    try:
        return json.loads(path.read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}


def _write_all(data: dict) -> None:
    _preset_path().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _extract_keywords(*values: str) -> list[str]:
    joined = " ".join(v for v in values if v)
    tokens = re.findall(r"[A-Za-z0-9+.-]{2,}", joined.lower())
    stop = {"vs", "the", "and", "for", "with", "from", "match", "live"}
    seen: set[str] = set()
    out: list[str] = []
    for token in tokens:
        if token in stop or token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out[:40]


def list_presets() -> list[MatchPreset]:
    rows = _read_all()
    presets = [MatchPreset(**row) for row in rows.values()]
    presets.sort(key=lambda p: p.updated_at, reverse=True)
    return presets


def get_preset(name: str) -> MatchPreset | None:
    rows = _read_all()
    row = rows.get(name)
    return MatchPreset(**row) if row else None


def save_preset(
    name: str,
    sport: str,
    event: str,
    teams: str,
    rights_holder: str,
    enforcement_officer: str,
    content_description: str,
    web_context: str,
    keywords: list[str] | None = None,
    content_type: str = "sports",
) -> MatchPreset:
    now = datetime.now(timezone.utc)
    rows = _read_all()
    existing = rows.get(name, {})
    preset = MatchPreset(
        name=name,
        content_type=content_type,
        sport=sport,
        event=event,
        teams=teams,
        rights_holder=rights_holder,
        enforcement_officer=enforcement_officer,
        content_description=content_description,
        web_context=web_context,
        keywords=keywords if keywords is not None else _extract_keywords(sport, event, teams, rights_holder, web_context),
        created_at=existing.get("created_at", now),
        updated_at=now,
    )
    rows[name] = preset.model_dump(mode="json")
    _write_all(rows)
    return preset
