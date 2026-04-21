from pydantic import BaseModel, HttpUrl
from typing import Optional
from datetime import datetime
from enum import Enum
import hashlib


class EvidenceRequest(BaseModel):
    case_id: Optional[str] = None
    suspected_url: str
    content_description: str        # e.g. "Target event / media description"
    sport: Optional[str] = None
    event: Optional[str] = None
    teams: Optional[str] = None
    rights_holder: Optional[str] = None
    enforcement_officer: Optional[str] = None
    preset_name: Optional[str] = None
    save_preset: bool = False
    additional_urls: list[str] = []
    headed_mode: Optional[bool] = None
    # Content classification — drives research prompt, nav signals, and verification
    content_type: str = "sports"    # sports | movie | tv_show | music | event | other


class MatchPreset(BaseModel):
    name: str
    content_type: str = "sports"    # sports | movie | tv_show | music | event | other
    sport: str = ""                 # category: cricket/football/action/pop/concert/etc.
    event: str = ""                 # title: match name / movie title / show name / song
    teams: str = ""                 # identifiers: teams / cast / artists / episode info
    rights_holder: str = ""
    enforcement_officer: str = ""
    content_description: str = ""
    web_context: str = ""
    keywords: list[str] = []
    created_at: datetime
    updated_at: datetime


class WhoisData(BaseModel):
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiry_date: Optional[str] = None
    registrant_country: Optional[str] = None
    name_servers: list[str] = []
    raw: Optional[str] = None

class SslFingerprint(BaseModel):
    hostname: str
    port: int = 443
    serial_hex: Optional[str] = None
    sha256_fingerprint: Optional[str] = None
    issuer_cn: Optional[str] = None
    san_count: int = 0
    sans: list[str] = []
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    jarm_lite: Optional[str] = None
    header_order_fp: Optional[str] = None

class OriginForensics(BaseModel):
    leaked_subdomains: list[dict] = []
    dns_history: list[dict] = []
    traceroute_hops: list[dict] = []
    error_page_fingerprint: Optional[dict] = None
    origin_headers: dict[str, str] = {}

class EconomicForensics(BaseModel):
    crypto_wallets: list[str] = []
    upi_ids: list[str] = []
    betting_affiliate_ids: list[str] = []
    ads_tracking_ids: list[str] = []
    monetization_notes: str = ""

class IndianNexus(BaseModel):
    telegram_groups: list[str] = []
    whatsapp_links: list[str] = []
    social_aliasing: list[dict] = []
    regional_language_detected: Optional[str] = None

class ForensicProof(BaseModel):
    """SHA-256 manifest of all assets for Section 65B compliance."""
    filename: str
    sha256_hash: str
    timestamp: datetime
    file_type: str


class HttpHeaderData(BaseModel):
    status_code: int
    content_type: Optional[str] = None
    server: Optional[str] = None
    x_powered_by: Optional[str] = None
    cache_control: Optional[str] = None
    cdn_indicators: list[str] = []
    raw_headers: dict = {}


class ObservedNetworkRequest(BaseModel):
    url: str
    domain: str
    method: str
    resource_type: str
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    live_verified: Optional[bool] = None
    live_check_reason: Optional[str] = None
    observed_at: datetime
    notes: Optional[str] = None   # e.g. m3u8 manifest preview, segment CDN list
    # Detection confidence tier: HIGH = manifest/media CT, MEDIUM = stream path,
    # LOW = generic binary or embed-host-only URL.
    detection_confidence: str = "HIGH"
    # Which layer surfaced the URL. Useful for post-mortem and tuning.
    # Values: network | mse | perf | sw | iframe | console | dom | js_var | webrtc | wasm | source_nav
    source: str = "network"


class ScreenshotEvidence(BaseModel):
    filename: str
    filepath: str
    file_hash_sha256: Optional[str] = None   # SHA-256 for chain of custody
    captured_at: datetime
    page_url: str
    page_title: Optional[str] = None
    visible_content_description: Optional[str] = None


class IframeSource(BaseModel):
    """Represents a discovered iframe and its nested chain."""
    src: str                         # iframe src URL
    depth: int = 0                   # nesting level (0 = top-level iframe)
    parent_url: Optional[str] = None
    title: Optional[str] = None
    has_video: bool = False
    inner_stream_urls: list[str] = []
    blob_streams: list[dict] = []    # blob URLs created inside this iframe frame


class StreamVerificationResult(BaseModel):
    """LLM verification result for a single detected stream URL."""
    stream_url: str
    player_type: str = "unknown"     # hls | dash | direct | blob
    isp_cdn_info: Optional[dict] = None  # IP, ASN, Geo info of the CDN hosting this stream
    playing: bool = False
    screenshot_path: Optional[str] = None
    screenshot_paths: list[str] = []
    matches_target: str = "CANNOT_DETERMINE"   # YES | PARTIAL | NO | CANNOT_DETERMINE
    confidence: str = "LOW"          # HIGH | MEDIUM | LOW
    content_description: str = ""
    visual_evidence: str = ""
    source_language: Optional[str] = None # Helpful for classifying sub/dub/local broadcast
    notes: str = ""
    error: Optional[str] = None


class ServerEvidence(BaseModel):
    """Evidence collected from a specific Server/Link/Quality button on a piracy page."""
    server_name: str                 # "Server 1", "Link 3", "HD", etc.
    clicked_at: datetime
    stream_urls: list[str] = []      # Extracted from network requests/iframes for this server
    isp_cdn_metadata: dict[str, dict] = {} # Map of stream URL -> CDN info (IP, ASN, Geo)
    blob_streams: list[dict] = []
    live_streams: list[str] = []     # Subset of stream_urls that responded HTTP 200/206
    screenshots: list[str] = []      # Screenshot paths taken while this server was active
    error: Optional[str] = None


class EvidenceRecord(BaseModel):
    case_id: str
    suspected_url: str
    content_description: str
    rights_holder: Optional[str] = None
    enforcement_officer: Optional[str] = None
    collected_at: datetime
    whois: Optional[WhoisData] = None
    http_headers: Optional[HttpHeaderData] = None
    screenshots: list[ScreenshotEvidence] = []
    ip_address: Optional[str] = None
    dns_records: dict[str, list[str]] = {}   # record type -> list of values
    observed_stream_requests: list[ObservedNetworkRequest] = []
    blob_streams_detected: list[dict] = []   # blob: URLs created via URL.createObjectURL
    iframe_sources: list[IframeSource] = []  # iframe chain: all discovered iframe URLs
    stream_verification_results: list[StreamVerificationResult] = []  # per-stream LLM checks
    isp_evidence_vault: list[ServerEvidence] = []  # Exhaustive Multi-Server Sweep outcomes
    final_url: Optional[str] = None     # After redirects
    page_title: Optional[str] = None
    infringing_content_visible: bool = False
    confirmed_match: bool = False       # True when LLM says YES for at least one stream
    confirmed_stream_url: Optional[str] = None  # Legacy: first matched URL (kept for back-compat)
    # All playable stream URLs that matched the user's requested event/content across every
    # server/language/quality button the sweep hit. This is the deliverable the end-user cares
    # about ("here are the piracy streams for your match/movie") without having to parse the
    # full forensic record.
    matched_stream_urls: list[dict] = []    # [{url, quality, language, server, verdict, confidence}]
    review_required_stream_urls: list[dict] = []  # primary positive but judge UNCERTAIN/DISAGREE
    # --- SUPREME FORENSIC BLOCKS ---
    ssl_dna: Optional[SslFingerprint] = None
    origin_forensics: Optional[OriginForensics] = None
    economic_forensics: Optional[EconomicForensics] = None
    indian_nexus: Optional[IndianNexus] = None
    forensic_manifest: list[ForensicProof] = []
    
    notes: str = ""
    status: str = "collected"           # collected / submitted / actioned


class BatchRequest(BaseModel):
    case_id: Optional[str] = None
    urls: list[str]
    content_description: str
    rights_holder: Optional[str] = None
    enforcement_officer: Optional[str] = None


class JobStatus(BaseModel):
    job_id: str
    status: str                         # pending / running / completed / failed
    total: int = 0
    completed: int = 0
    records: list[EvidenceRecord] = []
    error: Optional[str] = None
