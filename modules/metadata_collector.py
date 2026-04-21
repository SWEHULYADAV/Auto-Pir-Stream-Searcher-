"""
HTTP metadata + WHOIS + ASN/ISP + origin-leak + TLS/SSL forensics evidence collector.
"""

import asyncio
import hashlib
import ipaddress
import json
import logging
import random
import re
import socket
import ssl
import string
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import dns.resolver
import httpx
import whois as python_whois

from .models import WhoisData, HttpHeaderData

logger = logging.getLogger(__name__)

# 25 headers that leak the real origin IP behind Cloudflare / CDN reverse proxies
_ORIGIN_LEAK_HEADERS = [
    "x-original-forwarded-for", "x-served-by",    "x-origin-ip",
    "x-backend-server",          "x-real-ip",       "x-forwarded-for",
    "x-originating-ip",          "x-cluster-client-ip", "x-host",
    "fly-client-ip",             "true-client-ip",  "x-backend-ip",
    "x-upstream",                "x-varnish",       "x-wc-ip",
    "x-proxy-ip",                "x-forwarded-host","x-original-host",
    "x-backend",                 "x-forwarded-server", "x-remote-ip",
    "x-remote-addr",             "x-client-ip",     "fastly-client-ip",
    "cf-connecting-ip",
]

# Known CDN IP prefixes — subdomains resolving to these are NOT origin leaks
_CDN_IP_PREFIXES = (
    # Cloudflare
    "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
    "104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
    "104.28.", "104.29.", "104.30.", "104.31.",
    "172.64.", "172.65.", "172.66.", "172.67.", "172.68.", "172.69.",
    "172.70.", "172.71.",
    "103.21.244.", "103.22.200.", "103.31.4.",
    "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
    "162.158.", "198.41.", "197.234.", "190.93.",
    # Fastly
    "23.235.", "151.101.",
    # Akamai (common blocks)
    "92.122.", "23.32.", "23.50.", "23.64.", "23.79.", "96.6.",
    # Sucuri
    "192.88.134.", "192.88.135.", "185.93.228.", "185.93.229.",
)

# Common subdomains that pirates often forget to put behind CDN
_PROBE_SUBDOMAINS = [
    "api", "dev", "assets", "cdn", "video", "stream", "live", "tv",
    "media", "img", "images", "static", "files", "upload", "uploads",
    "mail", "smtp", "ftp", "cpanel", "whm", "webmail", "admin",
    "panel", "dashboard", "backend", "origin", "direct", "server",
    "ns1", "ns2", "m", "mobile", "app", "wap",
]

_EXT_API_SEMAPHORE = asyncio.Semaphore(3)

_MULTIPART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.in", "org.in", "net.in",
    "co.jp", "com.br", "com.mx",
}


def _is_cdn_ip(ip: str) -> bool:
    return any(ip.startswith(p) for p in _CDN_IP_PREFIXES)


def _effective_apex_domain(host: str) -> str:
    host = host.lower().split(":")[0].strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    last_three = ".".join(parts[-3:])
    if last_two in _MULTIPART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return last_three
    if ".".join(parts[-2:]) in _MULTIPART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return last_three
    return last_two


async def _external_get_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    source: str,
    headers: dict | None = None,
    retries: int = 2,
) -> tuple[str | None, dict]:
    meta = {
        "source": source,
        "ok": False,
        "rate_limited": False,
        "status_code": None,
        "error": None,
        "attempts": 0,
    }
    async with _EXT_API_SEMAPHORE:
        for attempt in range(1, retries + 2):
            meta["attempts"] = attempt
            try:
                resp = await client.get(url, headers=headers)
                meta["status_code"] = resp.status_code
                body = resp.text
                low = body.lower()[:400]
                if resp.status_code == 429 or "rate limit" in low or "too many requests" in low:
                    meta["rate_limited"] = True
                    retry_after = resp.headers.get("retry-after")
                    if attempt <= retries:
                        delay = float(retry_after) if retry_after and retry_after.isdigit() else min(2 * attempt, 6)
                        await asyncio.sleep(delay)
                        continue
                    meta["error"] = f"rate-limited by {source}"
                    return None, meta
                if resp.status_code >= 400:
                    meta["error"] = f"http {resp.status_code} from {source}"
                    return None, meta
                meta["ok"] = True
                return body, meta
            except Exception as e:
                meta["error"] = str(e)[:200]
                if attempt <= retries:
                    await asyncio.sleep(min(2 * attempt, 5))
                    continue
                return None, meta

CDN_HEADERS = [
    "x-cache", "x-amz-cf-id", "x-amz-request-id",
    "cf-ray", "cf-cache-status",
    "x-fastly-request-id", "x-served-by",
    "x-akamai-request-id", "akamai-cache-status",
    "x-cdn", "via",
]

STREAM_CONTENT_TYPES = [
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "video/mp2t",
    "video/mp4",
    "application/octet-stream",
    "video/",
]


async def collect_http_headers(url: str, proxy: str | None = None) -> HttpHeaderData:
    """
    Make a HEAD (then GET) request and capture response headers.
    """
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }

    result = HttpHeaderData(
        status_code=0,
        raw_headers={},
        cdn_indicators=[],
    )

    try:
        client_kwargs = {
            "follow_redirects": True,
            "timeout": 15,
            "verify": False,
        }
        if proxy:
            client_kwargs["proxy"] = proxy

        async with httpx.AsyncClient(
            **client_kwargs,
        ) as client:
            # Try HEAD first (lighter), fall back to GET
            try:
                response = await client.head(url, headers=headers)
            except Exception:
                response = await client.get(url, headers=headers)

            result.status_code = response.status_code
            raw = dict(response.headers)
            result.raw_headers = raw

            result.content_type = raw.get("content-type", "").split(";")[0].strip()
            result.server = raw.get("server")
            result.x_powered_by = raw.get("x-powered-by")
            result.cache_control = raw.get("cache-control")

            # Detect CDN/hosting indicators
            for cdn_header in CDN_HEADERS:
                if cdn_header in raw:
                    result.cdn_indicators.append(f"{cdn_header}: {raw[cdn_header]}")

            # Origin leak detection — find real server IP behind CDN
            leaks = detect_origin_leak(raw)
            for h, v in leaks.items():
                result.cdn_indicators.append(f"⚠ ORIGIN_LEAK {h}: {v}")

            logger.info(f"HTTP headers collected for {url}: {result.status_code}")

    except Exception as e:
        logger.error(f"HTTP header collection failed for {url}: {e}")
        result.status_code = -1
        result.raw_headers = {"error": str(e)}

    return result


def collect_whois(domain: str, timeout: int = 15) -> WhoisData:
    """
    Collect WHOIS registration data for a domain.
    timeout: max seconds to wait (WHOIS can hang 30-60s on unresponsive registrars).
    """
    import concurrent.futures
    result = WhoisData(domain=domain)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _pool:
            _fut = _pool.submit(python_whois.whois, domain)
            try:
                w = _fut.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                result.raw = f"WHOIS lookup timed out after {timeout}s"
                logger.warning(f"WHOIS timeout for {domain} after {timeout}s")
                return result

        result.registrar = str(w.registrar) if w.registrar else None

        # Normalize dates
        if w.creation_date:
            cd = w.creation_date
            if isinstance(cd, list):
                cd = cd[0]
            result.creation_date = str(cd)

        if w.expiration_date:
            ed = w.expiration_date
            if isinstance(ed, list):
                ed = ed[0]
            result.expiry_date = str(ed)

        if w.country:
            result.registrant_country = str(w.country)

        if w.name_servers:
            ns = w.name_servers
            if isinstance(ns, list):
                result.name_servers = [str(n).lower() for n in ns]
            else:
                result.name_servers = [str(ns).lower()]

        result.raw = str(w)
        logger.info(f"WHOIS collected for {domain}")

    except Exception as e:
        logger.error(f"WHOIS failed for {domain}: {e}")
        result.raw = f"WHOIS lookup failed: {e}"

    return result


def collect_dns_records(domain: str) -> dict[str, list[str]]:
    """
    Collect A, AAAA, MX, NS, TXT records for a domain.
    Returns dict of record_type -> list of string values.
    """
    records: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=8)
            records[rtype] = [str(r) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
            pass
        except Exception as e:
            logger.debug(f"DNS {rtype} lookup failed for {domain}: {e}")
    logger.info(f"DNS records collected for {domain}: {list(records.keys())}")
    return records


def resolve_ip(domain: str) -> str | None:
    try:
        ip = socket.gethostbyname(domain)
        logger.info(f"Resolved {domain} -> {ip}")
        return ip
    except Exception as e:
        logger.warning(f"IP resolution failed for {domain}: {e}")
        return None


async def collect_asn_info(ip: str) -> dict:
    """
    Query ip-api.com for ASN / ISP / geo data about an IP address.
    Free API, no key required. Returns forensic metadata dict.
    """
    if not ip:
        return {}
    try:
        if ipaddress.ip_address(ip).is_private:
            return {}
    except ValueError:
        return {}
    try:
        fields = "status,country,countryCode,regionName,city,isp,org,as,asname,hosting"
        # Prefer HTTPS; fall back to plain HTTP only if the TLS endpoint is unreachable
        # (ip-api.com keeps HTTPS behind its paid tier for some regions). Cert verification
        # stays ON for HTTPS; the HTTP fallback is rate-limited and strictly metadata.
        r = None
        try:
            async with httpx.AsyncClient(timeout=8, verify=True) as client:
                r = await client.get(f"https://ip-api.com/json/{ip}?fields={fields}")
        except Exception as https_err:
            logger.debug(f"ip-api HTTPS failed for {ip}: {https_err}; falling back to HTTP")
            async with httpx.AsyncClient(timeout=8) as client:
                r = await client.get(f"http://ip-api.com/json/{ip}?fields={fields}")
        data = r.json()
        if data.get("status") == "success":
            result = {
                "ip": ip,
                "query": ip,
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "countryCode": data.get("countryCode"),
                "region": data.get("regionName"),
                "regionName": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "asn": data.get("as"),
                "as": data.get("as"),
                "asn_name": data.get("asname"),
                "asname": data.get("asname"),
                "is_hosting": data.get("hosting", False),
                "hosting": data.get("hosting", False),
            }
            logger.info(f"ASN info for {ip}: {result.get('asn')} / {result.get('isp')}")
            return result
    except Exception as e:
        logger.debug(f"ASN lookup failed for {ip}: {e}")
    return {}


def detect_origin_leak(raw_headers: dict) -> dict:
    """
    Scan HTTP response headers for headers that leak the real origin IP
    behind Cloudflare or other reverse proxies.

    Returns dict of {header_name: leaked_value} for any found leaks.
    """
    leaks = {}
    for h in _ORIGIN_LEAK_HEADERS:
        val = raw_headers.get(h, "")
        if val and val not in ("", "unknown", "-"):
            import ipaddress
            try:
                ip_obj = ipaddress.ip_address(val)
                if ip_obj.is_private:
                    continue
            except ValueError:
                pass
            # Only report if it looks like an IP or hostname (not generic values)
            if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-z0-9-]{4,}\.[a-z]{2,}", val, re.I):
                leaks[h] = val
                logger.info(f"Origin leak detected: {h} = {val}")
    return leaks


async def collect_traceroute(ip: str, max_hops: int = 15) -> list[dict]:
    """
    Run OS-level traceroute to the target IP and return hop chain.
    """
    hops: list[dict] = []
    try:
        if sys.platform == "win32":
            cmd = ["tracert", "-h", str(max_hops), "-w", "2000", "-d", ip]
        else:
            cmd = ["traceroute", "-m", str(max_hops), "-w", "2", "-n", ip]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        except asyncio.TimeoutError:
            proc.kill()
            return hops

        import re as _re
        for line in stdout.decode(errors="ignore").splitlines():
            ip_match = _re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            hop_match = _re.match(r"\s*(\d+)", line)
            rtt_match = _re.search(r"(\d+(?:\.\d+)?)\s*ms", line)
            if hop_match and ip_match:
                hops.append({
                    "hop": int(hop_match.group(1)),
                    "ip": ip_match.group(1),
                    "rtt_ms": float(rtt_match.group(1)) if rtt_match else None,
                })
        logger.info(f"Traceroute to {ip}: {len(hops)} hops")
    except Exception as e:
        logger.debug(f"Traceroute failed for {ip}: {e}")
    return hops


def collect_ssl_fingerprint(hostname: str, port: int = 443, timeout: int = 8) -> dict:
    """
    Connect via TLS and extract cert serial, SHA-256, SANs, and JARM-lite.
    """
    result: dict = {
        "hostname": hostname, "port": port, "serial_hex": None, "sha256_fingerprint": None,
        "issuer_cn": None, "san_count": 0, "sans": [], "jarm_lite": None,
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    result["sha256_fingerprint"] = hashlib.sha256(der).hexdigest()
                cert = ssock.getpeercert()
                if cert:
                    raw_serial = cert.get("serialNumber") or ""
                    try:
                        sn_int = int(raw_serial.replace(":", ""), 16) if isinstance(raw_serial, str) else int(raw_serial)
                        result["serial_hex"] = format(sn_int, "x").upper()
                    except Exception: result["serial_hex"] = str(raw_serial)
                    for field in cert.get("issuer", []):
                        for k, v in field:
                            if k == "commonName": result["issuer_cn"] = v
                    sans = [f"{entry[0]}:{entry[1]}" for entry in cert.get("subjectAltName", [])]
                    result["sans"] = sans[:30]
                    result["san_count"] = len(sans)

        jarm_parts = []
        for tls_ver in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            try:
                p_ctx = ssl.create_default_context()
                p_ctx.check_hostname = False; p_ctx.verify_mode = ssl.CERT_NONE
                p_ctx.minimum_version = tls_ver
                with socket.create_connection((hostname, port), timeout=3) as ps:
                    with p_ctx.wrap_socket(ps, server_hostname=hostname) as pss:
                        pc = pss.cipher()
                        jarm_parts.append(f"{pss.version()}|{pc[0] if pc else 'none'}")
            except Exception: jarm_parts.append("err")
        result["jarm_lite"] = hashlib.sha256("~".join(jarm_parts).encode()).hexdigest()[:24]
        logger.info(f"SSL fingerprint [{hostname}]: serial={result.get('serial_hex','?')[:12]}...")
    except Exception as e:
        result["error"] = str(e)[:200]
    return result


def collect_header_order_fingerprint(raw_headers: dict) -> str:
    """Compute server identity fingerprint from HTTP response header ordering."""
    _SKIP = {"date", "expires", "last-modified", "age", "x-cache", "cf-ray", "etag", "set-cookie"}
    ordered = [k.lower() for k in raw_headers.keys() if k.lower() not in _SKIP]
    return hashlib.sha256("|".join(ordered).encode()).hexdigest()[:12]


async def collect_asset_subdomain_leaks(base_url: str, main_ip: str | None = None) -> dict:
    """
    Fetch the page HTML and extract all absolute URLs pointing to different subdomains.
    Resolve each subdomain's IP — if it's NOT a known CDN range, it's a potential origin leak.

    Also probe a list of common 'forgotten' subdomains (api., dev., assets., cdn., etc.)
    that pirates frequently leave unprotected.

    Returns:
    {
      "leaked_subdomains": [{"subdomain": "...", "ip": "...", "source": "asset|probe"}, ...],
      "asset_urls_scanned": N,
      "probed_count": N,
    }
    """
    parsed   = urlparse(base_url)
    base_host = parsed.netloc.lower()
    # Strip port if present
    base_domain = base_host.split(":")[0]
    apex = _effective_apex_domain(base_domain)

    leaked: list[dict] = []
    asset_urls_scanned = 0
    probed_count       = 0

    _ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )

    # ── Step 1: Fetch page HTML and extract absolute URLs ────────────────────
    page_html = ""
    try:
        async with httpx.AsyncClient(timeout=12, verify=False, follow_redirects=True,
                                     headers={"User-Agent": _ua}) as client:
            resp = await client.get(base_url)
            page_html = resp.text
    except Exception as e:
        logger.debug(f"Asset scan HTML fetch failed for {base_url}: {e}")

    found_hosts: set[str] = set()
    if page_html:
        # Extract all src/href/action/data-src absolute URLs
        url_re = re.compile(
            r'(?:src|href|action|data-src|data-url|content)\s*=\s*["\']'
            r'(https?://[^\s"\'<>]+)',
            re.I,
        )
        for match in url_re.finditer(page_html):
            raw_url = match.group(1)
            asset_urls_scanned += 1
            try:
                h = urlparse(raw_url).netloc.lower().split(":")[0]
                # Proper boundary check: h must be exactly apex or end with .apex
                if h and h != base_domain and (h == apex or h.endswith("." + apex)):
                    found_hosts.add(h)
            except Exception:
                pass

    # Resolve found asset hosts (non-blocking via executor)
    async def _resolve_host(host: str) -> None:
        try:
            ip = await asyncio.get_running_loop().run_in_executor(None, socket.gethostbyname, host)
            is_cdn = _is_cdn_ip(ip) or (main_ip and ip == main_ip)
            if not is_cdn:
                leaked.append({
                    "subdomain": host,
                    "ip":        ip,
                    "source":    "asset_url",
                    "note":      "Found in page HTML — resolves to non-CDN IP",
                })
                logger.info(f"Asset subdomain leak: {host} → {ip}")
        except Exception:
            pass

    await asyncio.gather(*[_resolve_host(h) for h in found_hosts], return_exceptions=True)

    # ── Step 2: Probe common forgotten subdomains ────────────────────────────
    async def _probe(sub: str):
        nonlocal probed_count
        host = f"{sub}.{apex}"
        probed_count += 1
        try:
            ip = await asyncio.get_running_loop().run_in_executor(None, socket.gethostbyname, host)
            is_cdn = _is_cdn_ip(ip) or (main_ip and ip == main_ip)
            if not is_cdn:
                leaked.append({
                    "subdomain": host,
                    "ip":        ip,
                    "source":    "probe",
                    "note":      f"Common subdomain '{sub}' resolves to non-CDN IP",
                })
                logger.info(f"Probe subdomain leak: {host} → {ip}")
        except Exception:
            pass  # NXDOMAIN or unreachable — expected for most

    await asyncio.gather(*[_probe(s) for s in _PROBE_SUBDOMAINS], return_exceptions=True)

    # Deduplicate by host+IP so multiple leaked subdomains on the same origin stay visible
    seen_pairs: set[tuple[str, str]] = set()
    unique_leaked = []
    for entry in leaked:
        pair = (entry.get("subdomain", ""), entry.get("ip", ""))
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            unique_leaked.append(entry)

    logger.info(
        f"Subdomain trailing [{base_domain}]: "
        f"{asset_urls_scanned} assets scanned, {probed_count} probed, "
        f"{len(unique_leaked)} potential origin leaks"
    )
    findings = []
    for entry in unique_leaked:
        findings.append({
            "host": entry.get("subdomain"),
            "ip":   entry.get("ip"),
            "kind": entry.get("source"),
            "url":  entry.get("note", ""),   # human-readable reason shown in reports
        })

    return {
        "leaked_subdomains": unique_leaked,
        "findings": findings,
        "asset_urls_scanned": asset_urls_scanned,
        "probed_count": probed_count,
    }


# ── METHOD 3: DNS HISTORY / TEMPORAL FORENSICS ───────────────────────────────

async def collect_dns_history(domain: str) -> dict:
    """
    Query free public DNS intelligence APIs for historical IP records.

    Sources used (no API key required):
      1. urlscan.io  — scans archived by the community, reveals past IPs
      2. HackerTarget hostsearch — current subdomain enumeration

    Returns:
    {
      "historical_ips": [{"ip": "...", "source": "...", "date": "...", "country": "..."}, ...],
      "discovered_subdomains": ["sub.domain.com", ...],
      "apex_domain": "domain.com",
    }
    """
    # Apex domain
    apex = _effective_apex_domain(domain)

    historical_ips: list[dict] = []
    current_subdomain_ips: list[dict] = []
    discovered_subdomains: list[str] = []
    seen_hist_ips: set[str] = set()
    seen_current_ips: set[str] = set()
    source_statuses: dict[str, dict] = {}
    errors: list[str] = []

    _ua = "Mozilla/5.0 (compatible; AntiPiracy-Evidence-Collector/1.0)"

    async with httpx.AsyncClient(timeout=15, verify=False, headers={"User-Agent": _ua}) as client:

        # ── Source 1: urlscan.io (community scan archive) ────────────────────
        try:
            body, meta = await _external_get_text(
                client,
                f"https://urlscan.io/api/v1/search/?q=domain:{apex}&size=30",
                source="urlscan.io",
                headers={"Accept": "application/json"},
            )
            source_statuses["urlscan.io"] = meta
            if body:
                data = json.loads(body)
                for result in (data.get("results") or []):
                    page = result.get("page") or {}
                    ip   = page.get("ip")
                    date = (result.get("task") or {}).get("time", "")[:10]
                    country = page.get("country", "—")
                    if ip and ip not in seen_hist_ips:
                        seen_hist_ips.add(ip)
                        historical_ips.append({
                            "ip": ip,
                            "source": "urlscan.io",
                            "date": date,
                            "first_seen": date,
                            "last_seen": date,
                            "country": country,
                        })
            elif meta.get("error"):
                errors.append(meta["error"])
        except Exception as e:
            logger.debug(f"urlscan.io history failed for {apex}: {e}")
            errors.append(f"urlscan.io: {str(e)[:120]}")

        # ── Source 2: HackerTarget subdomain search ──────────────────────────
        try:
            body, meta = await _external_get_text(
                client,
                f"https://api.hackertarget.com/hostsearch/?q={apex}",
                source="hackertarget",
            )
            source_statuses["hackertarget"] = meta
            if body and "error" not in body.lower()[:60]:
                for line in body.strip().splitlines()[:50]:
                    parts_line = line.strip().split(",")
                    if len(parts_line) == 2:
                        sub, ip = parts_line[0].strip(), parts_line[1].strip()
                        if sub and sub not in discovered_subdomains:
                            discovered_subdomains.append(sub)
                        # IPs from HackerTarget are *current* — valuable for mapping active mirrors.
                        # We keep them separate from the 'historical_ips' trace for forensic clarity.
                        if ip and ip not in seen_current_ips and not _is_cdn_ip(ip):
                            seen_current_ips.add(ip)
                            current_subdomain_ips.append({
                                "ip": ip,
                                "source": "hackertarget",
                                "date": "current",
                                "country": "—",
                                "subdomain": sub,
                            })
            elif meta.get("error"):
                errors.append(meta["error"])
        except Exception as e:
            logger.debug(f"HackerTarget hostsearch failed for {apex}: {e}")
            errors.append(f"hackertarget: {str(e)[:120]}")

    any_rate_limited = any(v.get("rate_limited") for v in source_statuses.values())
    any_ok = any(v.get("ok") for v in source_statuses.values())
    overall_status = "ok" if any_ok and not any_rate_limited else "partial"
    if any_rate_limited and not any_ok:
        overall_status = "rate_limited"
    elif not any_ok and errors:
        overall_status = "failed"

    logger.info(
        f"DNS history [{apex}]: {len(historical_ips)} historical IPs, "
        f"{len(discovered_subdomains)} subdomains found"
    )
    return {
        "historical_ips": historical_ips,
        "current_subdomain_ips": current_subdomain_ips,
        "discovered_subdomains": discovered_subdomains[:30],
        "apex_domain": apex,
        "source_statuses": source_statuses,
        "status": overall_status,
        "rate_limited": any_rate_limited,
        "errors": errors[:8],
    }


# ── METHOD 4: ERROR-PAGE FINGERPRINTING ──────────────────────────────────────

# Pre-compiled at module load — never recompiled per-call
_SERVER_SIGNATURES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"nginx/(\d+\.\d+\.\d+)",           re.I), "Nginx {0}"),
    (re.compile(r"apache/(\d+\.\d+\.\d+)",          re.I), "Apache {0}"),
    (re.compile(r"litespeed",                        re.I), "LiteSpeed"),
    (re.compile(r"openresty/(\d+\.\d+\.\d+)",       re.I), "OpenResty {0}"),
    (re.compile(r"caddy",                            re.I), "Caddy"),
    (re.compile(r"iis/(\d+\.\d+)",                  re.I), "IIS {0}"),
    (re.compile(r"php/(\d+\.\d+\.\d+)",             re.I), "PHP {0}"),
    (re.compile(r"python/(\d+\.\d+)",               re.I), "Python {0}"),
    (re.compile(r"/var/www/([a-z0-9_\-\.]{3,40})",  re.I), "OS path: /var/www/{0}"),
    (re.compile(r"/home/([a-z0-9_\-]{3,20})/public",re.I), "OS path: /home/{0}/public"),
    (re.compile(r"ubuntu|debian|centos|fedora|rhel", re.I), "Linux distro hint"),
    (re.compile(r"windows server",                   re.I), "Windows Server"),
    (re.compile(r"cloudflare",                       re.I), "Cloudflare error (CDN active)"),
    (re.compile(r"varnish",                          re.I), "Varnish cache"),
]

async def collect_error_page_fingerprint(base_url: str) -> dict:
    """
    Send deliberately malformed HTTP requests to trigger backend error pages.
    CDN error pages look like Cloudflare/Akamai default pages.
    Origin error pages reveal: server software version, OS path, PHP version, etc.

    Three probes:
      1. Random nonexistent path  → default 404 page
      2. Oversized URL (8 KB)     → may trigger 414 from origin (CDN strips it)
      3. Null-byte path           → may expose PHP/Nginx error handling

    Returns:
    {
      "server_signatures": ["Nginx 1.18.0", "PHP 7.4.3", ...],
      "cdn_confirmed":   True/False,
      "raw_server_header": "nginx/1.18.0",
      "error_body_snippet": "...",
      "probes": [{"status": 404, "server": "...", "probe": "404"}, ...],
    }
    """
    parsed   = urlparse(base_url)
    base_url_clean = f"{parsed.scheme}://{parsed.netloc}"

    _ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )

    result: dict = {
        "server_signatures": [],
        "signatures": [],
        "cdn_confirmed":     False,
        "raw_server_header": None,
        "server": None,
        "x_powered_by": None,
        "title": None,
        "status_code": None,
        "probe_url": None,
        "interesting_headers": {},
        "error_body_snippet": None,
        "probes": [],
    }
    seen_sigs: set[str] = set()
    best_probe_score = -1

    def _extract_sigs(text: str) -> list[str]:
        sigs = []
        for compiled, label in _SERVER_SIGNATURES:
            m = compiled.search(text)
            if m:
                try:
                    sig = label.format(m.group(1)) if "{0}" in label else label
                except IndexError:
                    sig = label
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    sigs.append(sig)
        return sigs

    rand_path = ''.join(random.choices(string.ascii_lowercase, k=12))
    probes = [
        (f"{base_url_clean}/titan_probe_{rand_path}_404", "404_probe"),
        (f"{base_url_clean}/{'A' * 2048}/probe",           "414_probe"),
        (f"{base_url_clean}/%00titan_null_probe",          "null_probe"),
    ]

    async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=False,
                                 headers={"User-Agent": _ua}) as client:
        for probe_url, probe_label in probes:
            try:
                resp = await client.get(probe_url)
                server_hdr = resp.headers.get("server", "")
                x_powered_by = resp.headers.get("x-powered-by", "")
                body_text  = resp.text[:3000]
                probe_headers = {}
                for hk in ("server", "x-powered-by", "via", "x-cache", "cf-ray", "x-varnish", "x-origin-ip", "x-backend"):
                    val = resp.headers.get(hk)
                    if val:
                        probe_headers[hk] = val[:200]

                if not result["raw_server_header"] and server_hdr:
                    result["raw_server_header"] = server_hdr
                    result["server"] = server_hdr
                if not result["x_powered_by"] and x_powered_by:
                    result["x_powered_by"] = x_powered_by
                if result["status_code"] is None:
                    result["status_code"] = resp.status_code
                    result["probe_url"] = probe_url

                # Combine server header + body for signature extraction
                combined = server_hdr + " " + body_text
                new_sigs = _extract_sigs(combined)
                result["server_signatures"].extend(new_sigs)
                result["signatures"].extend(new_sigs)

                if not result["interesting_headers"]:
                    result["interesting_headers"] = {}
                
                for hk, val in probe_headers.items():
                    if hk == "server" and ("cloudflare" in (result.get("server") or "").lower() or not result.get("server")):
                        result["server"] = val[:120]
                    if hk not in result["interesting_headers"] or "cloudflare" in result["interesting_headers"].get(hk, "").lower():
                        result["interesting_headers"][hk] = val

                title_match = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.I | re.S)
                probe_title = (
                    re.sub(r"\s+", " ", title_match.group(1)).strip()[:160]
                    if title_match else None
                )
                is_cdn_probe = "cloudflare" in combined.lower() or "cf-ray" in resp.headers
                probe_score = (
                    len(new_sigs) * 4
                    + (2 if server_hdr else 0)
                    + (2 if x_powered_by else 0)
                    + len(probe_headers)
                    + (1 if probe_title else 0)
                    - (3 if is_cdn_probe else 0)
                )
                if probe_score > best_probe_score:
                    best_probe_score = probe_score
                    result["raw_server_header"] = server_hdr or result["raw_server_header"]
                    result["server"] = server_hdr or result["server"]
                    result["x_powered_by"] = x_powered_by or result["x_powered_by"]
                    result["status_code"] = resp.status_code
                    result["probe_url"] = probe_url
                    result["interesting_headers"] = dict(probe_headers)
                    if probe_title:
                        result["title"] = probe_title

                if not result["error_body_snippet"] and body_text.strip():
                    # Store first 400 chars of most interesting response
                    snippet = re.sub(r"\s+", " ", body_text[:400]).strip()
                    result["error_body_snippet"] = snippet

                if "cloudflare" in combined.lower() or "cf-ray" in resp.headers:
                    result["cdn_confirmed"] = True

                for hk in ("server", "x-powered-by", "via", "x-cache", "cf-ray", "x-varnish"):
                    if resp.headers.get(hk) and hk not in result["interesting_headers"]:
                        result["interesting_headers"][hk] = resp.headers.get(hk)

                result["probes"].append({
                    "probe":       probe_label,
                    "status":      resp.status_code,
                    "server":      server_hdr[:120],
                    "content_type": resp.headers.get("content-type", "—")[:80],
                })
                logger.debug(f"Error probe [{probe_label}] → {resp.status_code} | {server_hdr}")

            except Exception as e:
                result["probes"].append({"probe": probe_label, "error": str(e)[:80]})

    logger.info(
        f"Error fingerprint [{parsed.netloc}]: "
        f"CDN={result['cdn_confirmed']} | sigs={result['server_signatures']}"
    )
    return result
