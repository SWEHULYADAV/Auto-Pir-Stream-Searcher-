"""
Interactive CLI entry point.

Uses the exact same orchestrator pipeline as the web API so CLI and Web GUI
produce the same evidence flow and data shape.
"""

import asyncio
from datetime import datetime, timezone

from .evidence_orchestrator import collect_with_retry as collect_evidence_for_url


def prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    val = input(f"  {label}{suffix}: ").strip()
    return val or default


def banner(text: str, char: str = "=") -> None:
    width = 62
    print(f"\n{char * width}\n  {text}\n{char * width}")


async def run() -> None:
    banner("AntiPiracy Evidence Collector — Interactive Mode")

    print("\n--- Target Information ---")
    domain = prompt("Target domain / URL (e.g. piratesite.com)")
    print("  Content type options: sports / movie / tv_show / music / event / other")
    content_type = prompt("Content type", "sports")
    _CT_LABELS = {
        "sports":  ("Sport/Category", "Event/Match Name", "Teams/Participants"),
        "movie":   ("Genre",          "Movie Title",       "Cast/Director"),
        "tv_show": ("Genre/Network",  "Show/Series Name",  "Season·Episode"),
        "music":   ("Genre/Label",    "Song/Album/Concert","Artist(s)"),
        "event":   ("Event Category", "Event Name",        "Performers/Speakers"),
    }
    lbl = _CT_LABELS.get(content_type, ("Category", "Title", "Identifiers"))
    sport = prompt(lbl[0])
    event = prompt(lbl[1])
    teams = prompt(lbl[2])
    rights_holder = prompt("Rights holder")
    officer = prompt("Enforcement officer name")
    case_id = prompt(
        "Case ID (leave blank to auto-generate)",
        f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
    )

    url = domain if domain.startswith(("http://", "https://")) else f"https://{domain}"
    content_description = " — ".join([p for p in (sport, event, teams) if p]).strip(" —")

    print(f"\n  Ready to collect evidence from: {url}")
    print("  Press Enter to continue, or Ctrl+C to abort.")
    try:
        input("  → ")
    except (KeyboardInterrupt, EOFError):
        print("\n  Aborted by user.")
        return

    banner("Running Unified Collection Pipeline", "-")
    record = await collect_evidence_for_url(
        url=url,
        case_id=case_id,
        content_description=content_description,
        rights_holder=rights_holder or None,
        enforcement_officer=officer or None,
        screenshots_dir="screenshots",
        content_type=content_type,
    )

    banner("Done", "-")
    print(f"  Case ID            : {record.case_id}")
    print(f"  Final URL          : {record.final_url or record.suspected_url}")
    print(f"  IP Address         : {record.ip_address or '—'}")
    print(f"  Streams Detected   : {len(record.observed_stream_requests)}")
    print(f"  Streams Verified   : {len(record.stream_verification_results)}")
    print(f"  Confirmed Match    : {'YES' if record.confirmed_match else 'NO'}")
    print(f"  Confirmed Stream   : {record.confirmed_stream_url or '—'}")
    print(f"  Screenshots        : {len(record.screenshots)}")
    print()


if __name__ == "__main__":
    asyncio.run(run())
