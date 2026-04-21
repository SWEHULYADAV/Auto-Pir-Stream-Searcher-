"""
Orchestrates the full evidence collection pipeline for a single URL:
  1. Resolve IP, WHOIS, DNS, HTTP headers (parallel)
  2. Browser visit: LLM navigation + network monitoring + iframe exploration
  3. Per-stream LLM verification (play & screenshot each stream)
  4. Assemble EvidenceRecord and save JSON
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

from .models import EvidenceRecord, SslFingerprint, EconomicForensics, IndianNexus, OriginForensics
from .browser_collector import collect_page_evidence
from .metadata_collector import (
    collect_http_headers, collect_whois, collect_dns_records, resolve_ip,
    collect_asn_info, collect_traceroute,
    collect_ssl_fingerprint, collect_header_order_fingerprint,
    collect_asset_subdomain_leaks, collect_dns_history, collect_error_page_fingerprint,
)
from .config import settings
from .storage import ensure_domain_result_dirs, save_record_json, save_partial_record, refresh_case_manifest
from .web_searcher import llm_search_event_context, extract_context_keywords
from .notifier import notify_live_progress, request_user_decision
from .preset_store import get_preset, save_preset

logger = logging.getLogger(__name__)


import re as _re

def _split_content_description(content_description: str) -> tuple[str, str, str]:
    """Split 'Sport — Event — Teams' on any dash variant (em-dash, en-dash, hyphen)."""
    parts = [p.strip() for p in _re.split(r'\s*[—–\-]\s*', content_description, maxsplit=2)]
    sport  = parts[0] if len(parts) > 0 else ""
    event  = parts[1] if len(parts) > 1 else content_description
    teams  = parts[2] if len(parts) > 2 else ""
    return sport, event, teams


def _normalize_url(url: str) -> str:
    """Ensure the URL has a scheme. Respects prefer_http setting."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        scheme = "http" if settings.prefer_http else "https"
        url = f"{scheme}://{url}"
    return url


def _build_economic_forensics(browser_result: dict) -> EconomicForensics | None:
    ef = browser_result.get("economic_forensics", {})
    if not ef:
        return None
    try:
        return EconomicForensics(
            crypto_wallets=ef.get("crypto_wallets", []),
            upi_ids=ef.get("upi_ids", []),
            betting_affiliate_ids=ef.get("betting_affiliate_ids", []),
            ads_tracking_ids=ef.get("ads_tracking_ids", []),
            monetization_notes=ef.get("monetization_notes", ""),
        )
    except Exception:
        return None


def _build_indian_nexus(browser_result: dict) -> IndianNexus | None:
    nx = browser_result.get("indian_nexus", {})
    if not nx:
        return None
    try:
        return IndianNexus(
            telegram_groups=nx.get("telegram_groups", []),
            whatsapp_links=nx.get("whatsapp_links", []),
            social_aliasing=nx.get("social_aliasing", []),
            regional_language_detected=nx.get("regional_language_detected"),
        )
    except Exception:
        return None


def _build_origin_forensics(
    asset_leaks: dict,
    dns_history: dict,
    http_headers,
) -> OriginForensics | None:
    leaks  = asset_leaks.get("findings", []) if asset_leaks else []
    hist   = dns_history.get("historical_ips", []) if dns_history else []
    origin_hdrs = {}
    if http_headers and hasattr(http_headers, "raw_headers"):
        for h in http_headers.raw_headers:
            if h.lower().startswith(("x-origin", "x-backend", "x-real", "x-forwarded", "x-served")):
                origin_hdrs[h] = http_headers.raw_headers[h]
    if not (leaks or hist or origin_hdrs):
        return None
    try:
        return OriginForensics(
            leaked_subdomains=leaks,
            dns_history=hist,
            origin_headers=origin_hdrs,
        )
    except Exception:
        return None


async def _resolve_stream_domains(loop, urls: set[str]) -> dict[str, dict]:
    """
    Resolve a set of stream/CDN domains into a normalized metadata map.
    Keeps the enrichment logic in one place so vault entries and verifier
    entries don't drift apart over time.
    """
    out: dict[str, dict] = {}
    for domain in urls:
        if not domain:
            continue
        try:
            ip_addr = await loop.run_in_executor(None, resolve_ip, domain)
            if ip_addr and not isinstance(ip_addr, Exception):
                out[domain] = {"ip": str(ip_addr)}
        except Exception:
            continue
    return out


async def collect_evidence_for_url(
    url: str,
    case_id: str,
    content_description: str,
    rights_holder: str | None,
    enforcement_officer: str | None,
    preset_name: str | None = None,
    save_as_preset: bool = False,
    screenshots_dir: str = "screenshots",
    headed_mode: bool | None = None,
    skip_live_check: bool | None = None,
    force_http: bool = False,
    content_type: str = "sports",
) -> EvidenceRecord:
    """
    Full pipeline: collect all evidence for one suspected infringing URL.
    Returns a fully-populated EvidenceRecord.
    """
    url = _normalize_url(url)   # ensure https:// is present
    if force_http and url.startswith("https://"):
        url = "http://" + url[8:]
    logger.info(f"[{case_id}] Starting evidence collection for: {url}")
    await notify_live_progress(case_id, "start", f"Starting evidence collection for {url}")
    _, domain_screenshots_dir, _ = ensure_domain_result_dirs(url)

    domain = urlparse(url).netloc
    loop = asyncio.get_running_loop()

    # ── Parallel: IP / WHOIS / DNS / HTTP headers / SSL fingerprint ──────────
    ip_task      = loop.run_in_executor(None, resolve_ip, domain)
    # WHOIS can hang for 30-60s on unresponsive registries — cap at 15s
    whois_task   = asyncio.wait_for(
        loop.run_in_executor(None, collect_whois, domain), timeout=15.0
    )
    dns_task     = loop.run_in_executor(None, collect_dns_records, domain)
    headers_task = collect_http_headers(url, proxy=settings.proxy_url)
    ssl_task     = loop.run_in_executor(None, collect_ssl_fingerprint, domain)

    ip_address, whois_data, dns_records, http_headers, ssl_fp = await asyncio.gather(
        ip_task, whois_task, dns_task, headers_task, ssl_task, return_exceptions=True
    )
    # Sanitise all gather results BEFORE touching them
    if isinstance(ssl_fp,       Exception): logger.debug(   f"SSL fingerprint error: {ssl_fp}");     ssl_fp       = {}
    if isinstance(ip_address,   Exception): logger.warning( f"IP error: {ip_address}");              ip_address   = None
    if isinstance(whois_data,   Exception): logger.warning( f"WHOIS error: {whois_data}");           whois_data   = None
    if isinstance(dns_records,  Exception): logger.warning( f"DNS error: {dns_records}");            dns_records  = {}
    if isinstance(http_headers, Exception): logger.warning( f"HTTP error: {http_headers}");          http_headers = None

    # Wrap ssl_fp dict into SslFingerprint model (if valid)
    ssl_dna_model: SslFingerprint | None = None
    if ssl_fp and isinstance(ssl_fp, dict) and ssl_fp.get("hostname"):
        try:
            ssl_dna_model = SslFingerprint(**{
                k: v for k, v in ssl_fp.items()
                if k in SslFingerprint.model_fields
            })
        except Exception as _e:
            logger.debug(f"SslFingerprint model build failed: {_e}")

    # ── CHECKPOINT 1: Metadata partial save (crash recovery) ──────────────
    record = EvidenceRecord(
        case_id=case_id,
        suspected_url=url,
        content_description=content_description,
        rights_holder=rights_holder,
        enforcement_officer=enforcement_officer,
        collected_at=datetime.now(timezone.utc),
        ip_address=str(ip_address) if ip_address else None,
        whois=whois_data if not isinstance(whois_data, Exception) else None,
        dns_records=dns_records if isinstance(dns_records, dict) else {},
        http_headers=http_headers if not isinstance(http_headers, Exception) else None,
        ssl_dna=ssl_dna_model,
    )
    save_partial_record(record, url)

    # ── ASN/ISP intelligence + origin leak forensics ─────────────────────────
    asn_info: dict = {}
    asset_subdomain_leaks: dict = {}
    dns_history_forensics: dict = {}
    error_page_fingerprint: dict = {}
    if ip_address:
        asn_info = await collect_asn_info(ip_address)
        # Traceroute is slow (30-90s) — runs in background after record is saved.
        # Saves to a supplementary file: reports/traceroute_{case_id}.json
        _, _, reports_dir = ensure_domain_result_dirs(url)
        async def _bg_traceroute():
            hops = await collect_traceroute(ip_address)
            if hops:
                import json as _json
                tr_path = reports_dir / f"traceroute_{case_id}.json"
                tr_path.write_text(
                    _json.dumps({"case_id": case_id, "target_ip": ip_address, "hops": hops}, indent=2),
                    encoding="utf-8",
                )
                refresh_case_manifest(case_id, url)
                logger.info(f"[{case_id}] Traceroute saved: {len(hops)} hops → {tr_path}")
        asyncio.create_task(_bg_traceroute())

    forensic_results = await asyncio.gather(
        collect_asset_subdomain_leaks(url, str(ip_address) if ip_address else None),
        collect_dns_history(domain),
        collect_error_page_fingerprint(url),
        return_exceptions=True,
    )
    asset_subdomain_leaks, dns_history_forensics, error_page_fingerprint = forensic_results
    if isinstance(asset_subdomain_leaks, Exception):
        logger.debug(f"[{case_id}] asset leak scan failed: {asset_subdomain_leaks}")
        asset_subdomain_leaks = {}
    if isinstance(dns_history_forensics, Exception):
        logger.debug(f"[{case_id}] dns history scan failed: {dns_history_forensics}")
        dns_history_forensics = {}
    if isinstance(error_page_fingerprint, Exception):
        logger.debug(f"[{case_id}] error page fingerprint failed: {error_page_fingerprint}")
        error_page_fingerprint = {}

    if dns_history_forensics.get("rate_limited"):
        await notify_live_progress(
            case_id,
            "metadata",
            "External DNS intelligence source rate-limited — forensic DNS history is partial, not fully complete",
            "warn",
            payload={"dns_history_status": dns_history_forensics.get("source_statuses", {})},
        )

    await notify_live_progress(case_id, "metadata", f"Metadata collected for {domain}" + (
        f" | ASN: {asn_info.get('asn', '')} / {asn_info.get('isp', '')}" if asn_info else ""
    ))

    # ── Build target_info with all fields the LLM navigator needs ────────────
    sport, event, teams = _split_content_description(content_description)
    preset = get_preset(preset_name) if preset_name else None
    if preset:
        sport = sport or preset.sport
        event = event or preset.event
        teams = teams or preset.teams
        rights_holder = rights_holder or preset.rights_holder
        enforcement_officer = enforcement_officer or preset.enforcement_officer
    content_type = (preset.content_type if preset and preset.content_type else content_type) or "sports"
    target_info = {
        "sport":               sport,
        "event":               event,
        "teams":               teams,
        "rights_holder":       rights_holder or "",
        "content_description": content_description,
        "content_type":        content_type,
        "web_context":         preset.web_context if preset else "",   # will be filled by research phase below
        "keywords":            preset.keywords if preset else [],
    }

    # ── Phase 1: LLM Web Research (Gemini Search Grounding) ────────────────
    # Gets: match date/time, official broadcaster, tournament stage,
    # team details — this context makes navigation 10x more accurate
    if preset and preset.web_context:
        logger.info(f"[{case_id}] Using saved preset context: {preset.name}")
        target_info["keywords"] = preset.keywords or extract_context_keywords(
            preset.web_context,
            sport=sport,
            event=event,
            teams=teams,
        )
        await notify_live_progress(case_id, "preset", f"Using saved preset: {preset.name}", "success")
    elif sport or event or teams:
        logger.info(f"[{case_id}] Researching event context: {sport} | {event} | {teams}")
        await notify_live_progress(case_id, "research", f"Researching event context: {sport} | {event} | {teams}")
        # Research-specific model (Gemini preferred — gets live Google Search
        # grounding via googleSearch tool). Falls back to llm_model when unset.
        _research_model = settings.research_llm_model or settings.llm_model
        _research_key = settings.research_llm_api_key or settings.llm_api_key
        _research_base = settings.research_llm_base_url or settings.llm_base_url
        try:
            async def _on_research_api_issue(issue: dict) -> str:
                issue_msg = issue.get("message") or "LLM API issue during research."
                await notify_live_progress(case_id, "research", f"⚠ {issue_msg}", level="warn")
                decision = await request_user_decision(
                    job_id=case_id,
                    stage="research",
                    message=(
                        f"{issue_msg}\n\n"
                        f"Choose: continue with DuckDuckGo fallback or stop this run."
                    ),
                    prompt_id=f"research-api-issue-{case_id}",
                    timeout_seconds=30.0,
                    default_choice="continue_with_fallback",
                    options=[
                        {
                            "id": "continue_with_fallback",
                            "label": "Continue with fallback search",
                            "style": "primary",
                        },
                        {
                            "id": "stop_run",
                            "label": "Stop this run",
                            "style": "danger",
                        },
                    ],
                )
                return decision

            web_context = await llm_search_event_context(
                sport=sport or "sports",
                event=event or content_description,
                teams=teams or "",
                model=_research_model,
                api_key=_research_key or None,
                base_url=_research_base or None,
                content_type=content_type,
                issue_cb=_on_research_api_issue,
            )
            target_info["web_context"] = web_context
            target_info["keywords"] = extract_context_keywords(
                web_context,
                sport=sport,
                event=event,
                teams=teams,
            )
            logger.info(
                f"[{case_id}] Research complete ({len(web_context)} chars):\n"
                + "\n".join(f"  {l}" for l in web_context.splitlines()[:6])
            )
            await notify_live_progress(case_id, "research_done", "Research complete", "success")
        except Exception as e:
            from .web_searcher import _RateLimitError, _ApiIssueStopRequested
            err_str = str(e)
            if isinstance(e, _ApiIssueStopRequested):
                stop_msg = "Collection stopped by user decision after API issue popup."
                logger.warning(f"[{case_id}] {stop_msg}")
                await notify_live_progress(case_id, "research_done", stop_msg, level="warn")
                raise asyncio.CancelledError(stop_msg)
            if isinstance(e, _RateLimitError) or any(k in err_str.lower() for k in ("quota", "resource_exhausted", "429", "rate_limit")):
                msg = (
                    f"⚠ LLM rate limit hit during research — API quota exhausted for model '{_research_model}'. "
                    f"Choose: switch to Gemini Flash now, continue without web context, or stop this run."
                )
                logger.warning(f"[{case_id}] {msg}")
                await notify_live_progress(case_id, "research", msg, level="warn")

                decision = await request_user_decision(
                    job_id=case_id,
                    stage="research",
                    message=msg,
                    prompt_id=f"research-rate-limit-{case_id}",
                    timeout_seconds=30.0,
                    default_choice="continue_without_context",
                    options=[
                        {
                            "id": "switch_to_flash_now",
                            "label": "Switch to Gemini Flash now (recommended)",
                            "style": "primary",
                        },
                        {
                            "id": "continue_without_context",
                            "label": "Continue without web context",
                            "style": "secondary",
                        },
                        {
                            "id": "stop_run",
                            "label": "Stop this run",
                            "style": "danger",
                        },
                    ],
                )

                if decision == "stop_run":
                    stop_msg = "Collection stopped by user decision after research quota popup."
                    logger.warning(f"[{case_id}] {stop_msg}")
                    await notify_live_progress(case_id, "research_done", stop_msg, level="warn")
                    raise asyncio.CancelledError(stop_msg)

                if decision == "switch_to_flash_now":
                    flash_model = "gemini/gemini-2.5-flash"
                    await notify_live_progress(
                        case_id,
                        "research",
                        f"User selected: switch research model to {flash_model} for this run.",
                        level="info",
                    )
                    try:
                        web_context = await llm_search_event_context(
                            sport=sport or "sports",
                            event=event or content_description,
                            teams=teams or "",
                            model=flash_model,
                            api_key=_research_key or None,
                            base_url=_research_base or None,
                            content_type=content_type,
                        )
                        target_info["web_context"] = web_context
                        target_info["keywords"] = extract_context_keywords(
                            web_context,
                            sport=sport,
                            event=event,
                            teams=teams,
                        )
                        logger.info(f"[{case_id}] Research recovered via runtime model switch -> {flash_model}")
                        await notify_live_progress(
                            case_id,
                            "research_done",
                            f"Research complete after runtime switch to {flash_model}",
                            "success",
                        )
                    except Exception as flash_e:
                        logger.warning(f"[{case_id}] Flash runtime retry failed: {flash_e}")
                        await notify_live_progress(
                            case_id,
                            "research_done",
                            "Runtime switch to Gemini Flash failed. Continuing without web context.",
                            "warn",
                        )
                else:
                    await notify_live_progress(
                        case_id,
                        "research_done",
                        "Continuing without web research context (user-selected).",
                        level="warn",
                    )
            else:
                msg = f"Research failed (non-fatal): {err_str[:200]}"
                logger.warning(f"[{case_id}] Web research failed: {e}")
                await notify_live_progress(case_id, "research_done", msg, level="warn")

    # ── Phase 2: Browser evidence collection (navigation + streams + verification) ─
    effective_screenshots_dir = str(
        domain_screenshots_dir if screenshots_dir == "screenshots" else screenshots_dir
    )
    # Pass suspected_url as page_referer so stream_verifier can inject Referer headers
    # (Akamai/CloudFront CDNs validate Referer for token-signed streams)
    target_info["page_referer"] = url
    target_info["suspected_url"] = url
    browser_result = await collect_page_evidence(
        url,
        case_id,
        effective_screenshots_dir,
        target_info=target_info,
        headed_mode=headed_mode,
        skip_live_check=skip_live_check,
    )

    # ── ISP CDN Tracing for Confirmed Streams ────────────────────────────────
    vault = browser_result.get("isp_evidence_vault", [])
    vrs   = browser_result.get("stream_verification_results", [])

    # Trace for Swept Servers
    for srv in vault:
        srv_domains = set()
        for u in srv.stream_urls:
            try:
                srv_domains.add(urlparse(u).netloc)
            except Exception:
                continue
        srv.isp_cdn_metadata.update(await _resolve_stream_domains(loop, srv_domains))

    # Trace for Verified Stream Entries
    for svr in vrs:
        if not svr.stream_url:
            continue
        try:
            d = urlparse(svr.stream_url).netloc
            meta = (await _resolve_stream_domains(loop, {d})).get(d)
            if meta:
                svr.isp_cdn_info = {"domain": d, **meta}
        except Exception:
            continue

    # ── Assemble EvidenceRecord ───────────────────────────────────────────────
    record = EvidenceRecord(
        case_id=case_id,
        suspected_url=url,
        content_description=content_description,
        rights_holder=rights_holder,
        enforcement_officer=enforcement_officer,
        collected_at=datetime.now(timezone.utc),
        whois=whois_data  if not isinstance(whois_data,   Exception) else None,
        http_headers=http_headers if not isinstance(http_headers, Exception) else None,
        screenshots=browser_result.get("screenshots", []),
        ip_address=str(ip_address) if ip_address else None,
        dns_records=dns_records if isinstance(dns_records, dict) else {},
        observed_stream_requests=browser_result.get("observed_stream_requests", []),
        blob_streams_detected=browser_result.get("blob_streams_detected", []),
        iframe_sources=browser_result.get("iframe_sources", []),
        stream_verification_results=browser_result.get("stream_verification_results", []),
        isp_evidence_vault=browser_result.get("isp_evidence_vault", []),
        ssl_dna=ssl_dna_model,
        economic_forensics=_build_economic_forensics(browser_result),
        indian_nexus=_build_indian_nexus(browser_result),
        origin_forensics=_build_origin_forensics(
            asset_subdomain_leaks, dns_history_forensics, http_headers
        ),
        final_url=browser_result.get("final_url", url),
        page_title=browser_result.get("page_title"),
        infringing_content_visible=browser_result.get("infringing_content_visible", False),
        confirmed_match=browser_result.get("confirmed_match", False),
        confirmed_stream_url=browser_result.get("confirmed_stream_url"),
        notes=json.dumps(
            {
                "browser_error": browser_result.get("error", ""),
                "navigation":    browser_result.get("navigation", {}),
                "source_navigation": browser_result.get("source_navigation", {}),
                "iframe_inspection": browser_result.get("iframe_inspection", {}),
                "js_stream_vars": browser_result.get("js_stream_vars", []),
                "dom_blob_search_results": browser_result.get("dom_blob_search_results", []),
                "mse_codecs":    browser_result.get("mse_codecs_detected", []),
                "live_verified_count": browser_result.get("live_verified_count", 0),
                "service_workers": browser_result.get("service_workers_detected", []),
                "desktop_screenshot_captured": browser_result.get("desktop_screenshot_captured", False),
                "desktop_screenshot_path": browser_result.get("desktop_screenshot_path"),
                "player_error": browser_result.get("player_error"),
                "web_context":   target_info.get("web_context", ""),
                # Network forensics (traceroute saved separately: traceroute_{case_id}.json)
                "asn_info":      asn_info,
                "ad_networks":   browser_result.get("ad_networks_detected", []),
                "stream_context_vault": browser_result.get("stream_context_vault", {}),
                "bitrate_forensic": browser_result.get("bitrate_forensic", {}),
                "webrtc_evidence": browser_result.get("webrtc_evidence", []),
                "wasm_evidence":   browser_result.get("wasm_evidence", []),
                "popup_evidence":  browser_result.get("popup_evidence", []),
                "economic_forensics": browser_result.get("economic_forensics", {}),
                "indian_nexus":    browser_result.get("indian_nexus", {}),
                "asset_subdomain_leaks": asset_subdomain_leaks,
                "dns_history_forensics": dns_history_forensics,
                "error_page_fingerprint": error_page_fingerprint,
                "manifest_segment_cdns": browser_result.get("manifest_segment_cdns", []),
                "console_errors": browser_result.get("console_errors", []),
                # TLS/SSL infrastructure fingerprinting
                "ssl_fingerprint": ssl_fp if isinstance(ssl_fp, dict) else {},
                "header_order_fp": collect_header_order_fingerprint(
                    http_headers.raw_headers if http_headers and not isinstance(http_headers, Exception) else {}
                ),
            },
            ensure_ascii=False,
        ),
    )

    # ── Populate matched_stream_urls for the end-user deliverable ─────────────
    # Attribute each verified stream to the server/language/quality button that produced it
    # so the UI can render a clean "Here are your confirmed piracy streams" list, grouped
    # by Server N / Language / Quality (480p/720p/1080p).
    _vault = record.isp_evidence_vault or []
    _url_to_server: dict[str, str] = {}
    for _sev in _vault:
        for _u in (_sev.stream_urls or []):
            _url_to_server.setdefault(_u, _sev.server_name)

    def _infer_quality(u: str) -> str | None:
        low = u.lower()
        for tag in ("2160p", "1440p", "1080p", "720p", "480p", "360p", "240p", "144p", "4k", "uhd", "fhd", "hd", "sd"):
            if tag in low:
                return tag
        return None

    def _infer_language(u: str, server_name: str | None) -> str | None:
        """
        Infer audio language from stream URL + server/label. Most .m3u8 URLs
        don't encode language, so we check three surfaces:
          1. Full-name match   ('english', 'hindi' …)
          2. ISO-639 short tag ('en', 'hi', 'ar' …) as path/filename segment
          3. Common regional slang ('eng', 'hin', 'tam', 'tel' …)
        Returns a normalised capitalised name or None.
        """
        hay = (u + " " + (server_name or "")).lower()

        # 1. Full names
        full_names = (
            "english", "hindi", "arabic", "urdu", "spanish", "tamil", "telugu",
            "bangla", "bengali", "french", "portuguese", "deutsch", "german",
            "italian", "russian", "turkish", "vietnamese", "indonesian",
            "japanese", "korean", "chinese", "thai", "latino", "malayalam",
            "kannada", "marathi", "gujarati", "punjabi", "persian", "farsi",
            "dutch", "swedish", "polish", "greek", "hebrew",
        )
        for tag in full_names:
            if tag in hay:
                return tag.capitalize()

        # 2. & 3. Short codes / slang — match only as a delimited token in
        # the URL path or filename (avoid matching 'en' inside 'enhance' etc.)
        # We check each path segment after the host and the resolved filename.
        code_map = {
            "en": "English", "eng": "English",
            "hi": "Hindi",   "hin": "Hindi",
            "ar": "Arabic",  "ara": "Arabic",
            "ur": "Urdu",    "urd": "Urdu",
            "es": "Spanish", "spa": "Spanish", "esp": "Spanish",
            "ta": "Tamil",   "tam": "Tamil",
            "te": "Telugu",  "tel": "Telugu",
            "bn": "Bengali", "ben": "Bengali", "ban": "Bengali",
            "fr": "French",  "fra": "French",  "fre": "French",
            "pt": "Portuguese", "por": "Portuguese", "pt-br": "Portuguese",
            "de": "German",  "deu": "German",  "ger": "German",
            "it": "Italian", "ita": "Italian",
            "ru": "Russian", "rus": "Russian",
            "tr": "Turkish", "tur": "Turkish",
            "ja": "Japanese", "jpn": "Japanese",
            "ko": "Korean",  "kor": "Korean",
            "zh": "Chinese", "zho": "Chinese", "cmn": "Chinese",
            "th": "Thai",    "tha": "Thai",
            "vi": "Vietnamese", "vie": "Vietnamese",
            "id": "Indonesian", "ind": "Indonesian",
            "ml": "Malayalam", "mal": "Malayalam",
            "kn": "Kannada", "kan": "Kannada",
            "mr": "Marathi", "mar": "Marathi",
            "gu": "Gujarati", "guj": "Gujarati",
            "pa": "Punjabi", "pan": "Punjabi",
            "fa": "Persian", "per": "Persian", "fas": "Persian",
            "nl": "Dutch",   "dut": "Dutch",
            "sv": "Swedish", "swe": "Swedish",
            "pl": "Polish",  "pol": "Polish",
        }
        try:
            parsed = urlparse(u)
            tokens = set()
            # Path tokens — e.g. /hls/en/ch1/index.m3u8 → 'hls','en','ch1','index.m3u8'
            for seg in (parsed.path or "").lower().split("/"):
                if not seg:
                    continue
                tokens.add(seg)
                # Also split on dots / dashes / underscores inside a segment
                # e.g. 'match_eng_hd.m3u8' → 'match', 'eng', 'hd', 'm3u8'
                for sub in _re.split(r"[.\-_]", seg):
                    if sub:
                        tokens.add(sub)
            # Query string tokens — e.g. ?lang=hi&audio=eng
            for kv in (parsed.query or "").lower().split("&"):
                if "=" in kv:
                    _k, _v = kv.split("=", 1)
                    tokens.add(_v.strip())
            # Server/label tokens
            for sub in _re.split(r"[\s/\-_.|]+", (server_name or "").lower()):
                if sub:
                    tokens.add(sub)
            for code, name in code_map.items():
                if code in tokens:
                    return name
        except Exception:
            pass

        return None

    _matched: list[dict] = []
    _review: list[dict] = []
    for _svr in record.stream_verification_results or []:
        _srv_name = _url_to_server.get(_svr.stream_url)
        _entry = {
            "url": _svr.stream_url,
            "player_type": _svr.player_type,
            "server": _srv_name,
            "quality": _infer_quality(_svr.stream_url),
            "language": _infer_language(_svr.stream_url, _srv_name),
            "verdict": _svr.matches_target,
            "confidence": _svr.confidence,
            "screenshot": _svr.screenshot_path,
        }
        if _svr.matches_target in ("YES", "PARTIAL"):
            _matched.append(_entry)
        elif _svr.matches_target == "CANNOT_DETERMINE" and _svr.confidence == "LOW":
            _review.append(_entry)
    record.matched_stream_urls = _matched
    record.review_required_stream_urls = _review

    logger.info(
        f"[{case_id}] Evidence collected — "
        f"streams={len(record.observed_stream_requests)} "
        f"verified={len(record.stream_verification_results)} "
        f"confirmed={record.confirmed_match} "
        f"matched_urls={len(record.matched_stream_urls)} "
        f"review={len(record.review_required_stream_urls)}"
    )
    if save_as_preset and (sport or event or teams):
        preset_saved = save_preset(
            name=preset_name or f"{event or content_description} | {teams or sport}".strip(" |"),
            sport=sport,
            event=event,
            teams=teams,
            rights_holder=rights_holder or "",
            enforcement_officer=enforcement_officer or "",
            content_description=content_description,
            web_context=target_info.get("web_context", ""),
            keywords=target_info.get("keywords", []),
            content_type=content_type,
        )
        await notify_live_progress(case_id, "preset", f"Preset saved: {preset_saved.name}", "success")
    await notify_live_progress(
        case_id,
        "done",
        f"Evidence collected: {len(record.observed_stream_requests)} streams, confirmed={record.confirmed_match}",
        level="success" if record.confirmed_match else "info",
        payload={
            "stream_count": len(record.observed_stream_requests),
            "confirmed": record.confirmed_match,
        },
    )
    save_record_json(record, url)
    return record


# ── Retry strategies ────────────────────────────────────────────────────────
# Ordered from least invasive to most. Each strategy is tried only if the
# previous one found zero streams and no confirmed match.
_RETRY_STRATEGIES: list[dict] = [
    {"headed_mode": None,  "skip_live_check": False, "force_http": False},  # 1. Normal
    {"headed_mode": True,  "skip_live_check": True,  "force_http": False},  # 2. Headed + skip live check
    {"headed_mode": None,  "skip_live_check": False, "force_http": True},   # 3. HTTP fallback
]


async def collect_with_retry(
    url: str,
    case_id: str,
    content_description: str,
    rights_holder: str | None,
    enforcement_officer: str | None,
    preset_name: str | None = None,
    save_as_preset: bool = False,
    screenshots_dir: str = "screenshots",
    headed_mode: bool | None = None,
    content_type: str = "sports",
) -> EvidenceRecord:
    """
    Wraps collect_evidence_for_url with automatic retry across 3 strategies.
    Returns on first strategy that finds streams or a confirmed match.
    Falls through to the last strategy's result if none succeed.
    """
    last_record: EvidenceRecord | None = None
    for attempt, strategy in enumerate(_RETRY_STRATEGIES, start=1):
        effective_headed = headed_mode if headed_mode is not None else strategy["headed_mode"]
        effective_skip   = strategy["skip_live_check"]
        effective_http   = strategy["force_http"]

        if attempt > 1:
            logger.info(
                f"[{case_id}] Retry strategy {attempt}/{len(_RETRY_STRATEGIES)}: "
                f"headed={effective_headed} skip_live={effective_skip} force_http={effective_http}"
            )
            await notify_live_progress(
                case_id,
                "retry",
                f"Strategy {attempt - 1} found no streams — retrying "
                f"(headed={effective_headed}, http={effective_http})",
                "warn",
            )

        try:
            record = await collect_evidence_for_url(
                url=url,
                case_id=case_id,
                content_description=content_description,
                rights_holder=rights_holder,
                enforcement_officer=enforcement_officer,
                preset_name=preset_name,
                save_as_preset=save_as_preset,
                screenshots_dir=screenshots_dir,
                headed_mode=effective_headed,
                skip_live_check=effective_skip,
                force_http=effective_http,
                content_type=content_type,
            )
        except Exception as e:
            logger.warning(f"[{case_id}] Strategy {attempt} raised exception: {e}")
            if last_record:
                return last_record
            raise

        last_record = record
        if record.confirmed_match or record.observed_stream_requests:
            if attempt > 1:
                logger.info(f"[{case_id}] Strategy {attempt} succeeded — streams found")
            return record
        logger.info(f"[{case_id}] Strategy {attempt} found no streams, trying next")

    return last_record  # type: ignore[return-value]
