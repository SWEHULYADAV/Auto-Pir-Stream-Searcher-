"""
Infrastructure Cluster Analyzer.

Takes a list of EvidenceRecord objects and finds domains that share the same
backend infrastructure — proving a single operator owns multiple pirate sites.

Clustering signals:
  1. Shared IP address
  2. Same SSL certificate serial number (same cert → same operator)
  3. Same JARM-lite TLS fingerprint (same server stack)
  4. Same HTTP header ordering fingerprint (same backend software config)
  5. Same ASN (same hosting provider account)
  6. Same nameservers (same DNS management)

Each shared signal increases confidence that the domains belong to one cluster.
"""

import json
import logging
from collections import defaultdict
from typing import Any

logger = logging.getLogger(__name__)


def _notes_dict(record) -> dict:
    try:
        return json.loads(record.notes) if record.notes else {}
    except Exception:
        return {}


def _get_ssl(notes: dict) -> dict:
    return notes.get("ssl_fingerprint") or {}


def analyze_clusters(records: list) -> dict:
    """
    Analyze a list of EvidenceRecord objects and return cluster groups.

    Returns:
    {
      "clusters": [
        {
          "cluster_id": "IP:1.2.3.4",
          "signal": "shared_ip",
          "signal_value": "1.2.3.4",
          "domains": ["a.com", "b.com"],
          "confidence": "HIGH",
          "evidence_summary": "...",
        },
        ...
      ],
      "total_records": N,
      "clustered_count": N,
      "singleton_count": N,
    }
    """
    if not records:
        return {"clusters": [], "total_records": 0, "clustered_count": 0, "singleton_count": 0}

    # Build index: signal_value → list of (domain, record)
    ip_map:           dict[str, list] = defaultdict(list)
    ssl_serial_map:   dict[str, list] = defaultdict(list)
    jarm_map:         dict[str, list] = defaultdict(list)
    header_fp_map:    dict[str, list] = defaultdict(list)
    asn_map:          dict[str, list] = defaultdict(list)
    ns_map:           dict[str, list] = defaultdict(list)
    san_map:          dict[str, list] = defaultdict(list)  # same cert → same SAN set

    from urllib.parse import urlparse
    for rec in records:
        domain = urlparse(rec.suspected_url).netloc or rec.suspected_url
        notes  = _notes_dict(rec)
        ssl    = _get_ssl(notes)

        # Signal 1: IP
        if rec.ip_address:
            ip_map[rec.ip_address].append(domain)

        # Signal 2: SSL serial
        serial = ssl.get("serial_hex")
        if serial and len(serial) > 4:
            ssl_serial_map[serial].append(domain)

        # Signal 3: JARM-lite
        jarm = ssl.get("jarm_lite")
        if jarm:
            jarm_map[jarm].append(domain)

        # Signal 4: Header order fingerprint
        hfp = notes.get("header_order_fp")
        if hfp:
            header_fp_map[hfp].append(domain)

        # Signal 5: ASN
        asn_info = notes.get("asn_info") or {}
        asn = asn_info.get("asn") or asn_info.get("as")
        if asn and asn != "—":
            asn_map[asn].append(domain)

        # Signal 6: Nameservers
        if rec.dns_records:
            ns_list = tuple(sorted(
                n.lower().rstrip(".") for n in (rec.dns_records.get("NS") or [])
            ))
            if ns_list:
                ns_map[str(ns_list)].append(domain)

        # Signal 7: Shared SANs on cert (multiple domains on one wildcard cert)
        sans_key = "|".join(sorted(ssl.get("sans") or []))
        if sans_key and ssl.get("san_count", 0) > 2:
            san_map[sans_key].append(domain)

    clusters: list[dict] = []

    def _make_cluster(signal: str, value: str, domains: list, confidence: str) -> dict:
        uniq = sorted(set(domains))
        return {
            "cluster_id": f"{signal}:{value[:40]}",
            "signal": signal,
            "signal_value": value[:200],
            "domains": uniq,
            "domain_count": len(uniq),
            "confidence": confidence,
            "evidence_summary": _summarize(signal, value, uniq),
        }

    def _summarize(signal: str, value: str, domains: list) -> str:
        n = len(domains)
        base = f"{n} domain{'s' if n!=1 else ''} share "
        if signal == "shared_ip":
            return f"{base}IP address {value} — same hosting server"
        if signal == "ssl_serial":
            return f"{base}SSL certificate serial {value[:12]}... — same TLS certificate (strong operator link)"
        if signal == "jarm_lite":
            return f"{base}JARM-lite fingerprint {value} — identical TLS server stack"
        if signal == "header_order":
            return f"{base}HTTP header ordering fingerprint {value} — same backend software config"
        if signal == "asn":
            return f"{base}ASN/hosting provider {value} — same upstream network operator"
        if signal == "nameservers":
            return f"{base}DNS nameserver set — same DNS management account"
        if signal == "ssl_san":
            return f"{base}SSL certificate SAN list — same wildcard certificate"
        return f"{base}{signal}={value[:60]}"

    # Deduplicate domains per signal; only report if 2+ distinct domains match
    for ip, doms in ip_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("shared_ip", ip, doms, "HIGH"))

    for serial, doms in ssl_serial_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("ssl_serial", serial, doms, "HIGH"))

    for jarm, doms in jarm_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("jarm_lite", jarm, doms, "MEDIUM"))

    for hfp, doms in header_fp_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("header_order", hfp, doms, "MEDIUM"))

    for asn, doms in asn_map.items():
        if len(set(doms)) >= 3:  # ASN is weaker signal, require 3+
            clusters.append(_make_cluster("asn", asn, doms, "LOW"))

    for ns_key, doms in ns_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("nameservers", ns_key, doms, "MEDIUM"))

    for san_key, doms in san_map.items():
        if len(set(doms)) >= 2:
            clusters.append(_make_cluster("ssl_san", san_key[:60], doms, "HIGH"))

    # Sort: HIGH confidence first, then by domain count descending
    _conf_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    clusters.sort(key=lambda c: (_conf_order.get(c["confidence"], 9), -c["domain_count"]))

    clustered_domains: set[str] = set()
    for c in clusters:
        clustered_domains.update(c["domains"])

    all_domains = {urlparse(r.suspected_url).netloc for r in records}
    singleton_count = len(all_domains - clustered_domains)

    logger.info(
        f"Cluster analysis: {len(clusters)} clusters found, "
        f"{len(clustered_domains)} domains clustered, {singleton_count} singletons"
    )
    return {
        "clusters": clusters,
        "total_records": len(records),
        "clustered_count": len(clustered_domains),
        "singleton_count": singleton_count,
    }


def format_cluster_report(analysis: dict) -> str:
    """Return a plain-text summary of clusters for logging / PDF inclusion."""
    lines = [
        f"INFRASTRUCTURE CLUSTER ANALYSIS",
        f"Total sites analyzed : {analysis['total_records']}",
        f"Clustered domains    : {analysis['clustered_count']}",
        f"Singletons           : {analysis['singleton_count']}",
        f"Clusters found       : {len(analysis['clusters'])}",
        "",
    ]
    for i, c in enumerate(analysis["clusters"], 1):
        lines.append(
            f"[{i}] {c['confidence']:6} | {c['signal']:14} | {c['domain_count']} domains"
        )
        lines.append(f"      Evidence: {c['evidence_summary']}")
        lines.append(f"      Domains : {', '.join(c['domains'][:8])}" +
                     (f" ... +{c['domain_count']-8} more" if c['domain_count'] > 8 else ""))
        lines.append("")
    return "\n".join(lines)
