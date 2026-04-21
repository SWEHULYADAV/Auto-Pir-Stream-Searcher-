import json
import re
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .config import settings
from .models import ForensicProof


def sanitize_domain(value: str) -> str:
    domain = urlparse(value).netloc or value
    domain = domain.strip().lower()
    safe = re.sub(r"[^a-z0-9._-]+", "_", domain)
    return safe.strip("._-") or "unknown-domain"


def get_domain_results_dir(url: str) -> Path:
    return Path(settings.results_dir) / sanitize_domain(url)


def get_domain_screenshots_dir(url: str) -> Path:
    return get_domain_results_dir(url) / "screenshots"


def get_domain_reports_dir(url: str) -> Path:
    return get_domain_results_dir(url) / "reports"


def ensure_domain_result_dirs(url: str) -> tuple[Path, Path, Path]:
    domain_dir = get_domain_results_dir(url)
    screenshots_dir = domain_dir / "screenshots"
    reports_dir = domain_dir / "reports"
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    return domain_dir, screenshots_dir, reports_dir


def relative_results_path(path: str | Path) -> str:
    return Path(path).resolve().relative_to(Path(settings.results_dir).resolve()).as_posix()


def calculate_sha256(path: str | Path) -> str:
    """Calculate SHA-256 hash of a file for forensic integrity."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def _coerce_path(value: str | Path | None) -> Path | None:
    if not value:
        return None
    p = Path(value)
    return p if p.is_absolute() else Path.cwd() / p


def _collect_case_artifact_paths(report_data: dict, url: str, case_id: str) -> list[Path]:
    _, _, reports_dir = ensure_domain_result_dirs(url)
    paths: list[Path] = []
    seen: set[Path] = set()

    def _add(path_like: str | Path | None) -> None:
        p = _coerce_path(path_like)
        if not p or not p.exists() or not p.is_file() or p in seen:
            return
        seen.add(p)
        paths.append(p)

    for shot in report_data.get("screenshots", []) or []:
        _add(shot.get("filepath"))

    for svr in report_data.get("stream_verification_results", []) or []:
        _add(svr.get("screenshot_path"))
        for p in svr.get("screenshot_paths", []) or []:
            _add(p)

    for srv in report_data.get("isp_evidence_vault", []) or []:
        for p in srv.get("screenshots", []) or []:
            _add(p)

    try:
        notes = json.loads(report_data.get("notes") or "{}")
    except Exception:
        notes = {}
    _add(notes.get("desktop_screenshot_path"))

    for p in (
        reports_dir / f"traceroute_{case_id}.json",
        reports_dir / f"cluster_analysis_{case_id}.json",
        reports_dir / f"cluster_analysis_{case_id}.txt",
    ):
        _add(p)

    return paths


def _build_case_manifest(report_data: dict, url: str, case_id: str) -> list[dict]:
    manifest: list[dict] = []
    for file_path in _collect_case_artifact_paths(report_data, url, case_id):
        try:
            entry = ForensicProof(
                filename=relative_results_path(file_path),
                sha256_hash=calculate_sha256(file_path),
                timestamp=datetime.now(timezone.utc),
                file_type=file_path.suffix.lstrip(".") or "binary",
            )
            manifest.append(entry.model_dump(mode="json"))
        except Exception:
            pass
    return manifest


def _write_manifest_sidecar(manifest: list[dict], case_id: str, reports_dir: Path) -> None:
    manifest_path = reports_dir / f"manifest_{case_id}.json"
    manifest_path.write_text(
        json.dumps(
            {
                "case_id": case_id,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "artifacts": manifest,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def refresh_case_manifest(case_id: str, url: str) -> None:
    _, _, reports_dir = ensure_domain_result_dirs(url)
    report_path = reports_dir / f"report_{case_id}.json"
    if not report_path.exists():
        return
    try:
        report_data = json.loads(report_path.read_text(encoding="utf-8"))
        manifest = _build_case_manifest(report_data, url, case_id)
        report_data["forensic_manifest"] = manifest
        report_path.write_text(
            json.dumps(report_data, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        _write_manifest_sidecar(manifest, case_id, reports_dir)
    except Exception:
        pass


def save_record_json(record, url: str) -> str:
    _, _, reports_dir = ensure_domain_result_dirs(url)
    report_data = record.model_dump(mode="json")
    manifest = _build_case_manifest(report_data, url, record.case_id)
    record.forensic_manifest = [ForensicProof(**m) for m in manifest]
    report_data["forensic_manifest"] = manifest
    output_path = reports_dir / f"report_{record.case_id}.json"
    output_path.write_text(
        json.dumps(report_data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    _write_manifest_sidecar(manifest, record.case_id, reports_dir)
    # Remove partial/crash-recovery file
    partial_path = reports_dir / f"report_{record.case_id}_partial.json"
    try:
        partial_path.unlink(missing_ok=True)
    except Exception:
        pass
    return str(output_path.resolve())


def save_partial_record(record, url: str) -> None:
    """Save a partial record to disk to prevent data loss on crash."""
    _, _, reports_dir = ensure_domain_result_dirs(url)
    output_path = reports_dir / f"report_{record.case_id}_partial.json"
    try:
        data = record.model_dump(mode="json")
        output_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        pass


def save_cluster_analysis(analysis: dict, case_id: str, url: str) -> tuple[str, str]:
    _, _, reports_dir = ensure_domain_result_dirs(url)
    json_path = reports_dir / f"cluster_analysis_{case_id}.json"
    txt_path = reports_dir / f"cluster_analysis_{case_id}.txt"
    json_path.write_text(
        json.dumps(analysis, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    clusters = analysis.get("clusters", [])
    lines = [
        "INFRASTRUCTURE CLUSTER ANALYSIS",
        f"Case ID: {case_id}",
        f"Clusters found: {len(clusters)}",
        f"Clustered domains: {analysis.get('clustered_count', 0)}",
        f"Singletons: {analysis.get('singleton_count', 0)}",
        "",
    ]
    for idx, cluster in enumerate(clusters, 1):
        lines.append(
            f"[{idx}] {cluster.get('confidence','?')} | {cluster.get('signal','?')} | "
            f"{cluster.get('domain_count', 0)} domains"
        )
        lines.append(f"    Value    : {cluster.get('signal_value', '—')}")
        lines.append(f"    Summary  : {cluster.get('evidence_summary', '—')}")
        lines.append(f"    Domains  : {', '.join(cluster.get('domains', []))}")
        lines.append("")
    txt_path.write_text("\n".join(lines), encoding="utf-8")
    refresh_case_manifest(case_id, url)
    return str(json_path.resolve()), str(txt_path.resolve())
