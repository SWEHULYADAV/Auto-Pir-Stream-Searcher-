"""
Generates formatted PDF evidence reports suitable for:
  - Indian court submissions (Bombay HC / Delhi HC blocking orders)
  - ISP blocking petitions under IT Act / Copyright Act Section 65A
  - Internal case documentation

Uses reportlab for PDF generation.
"""

import os
import logging
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    Image, HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

from .models import EvidenceRecord
from .config import settings

logger = logging.getLogger(__name__)

# Colors
DARK_BLUE = colors.HexColor("#1a3a5c")
LIGHT_BLUE = colors.HexColor("#e8f0f7")
RED = colors.HexColor("#c0392b")
GREY = colors.HexColor("#7f8c8d")
LIGHT_GREY = colors.HexColor("#f5f5f5")
BLACK = colors.black
WHITE = colors.white


def _display(value: str | None, fallback: str = "—") -> str:
    return value if value else fallback


def _styles():
    base = getSampleStyleSheet()
    custom = {
        "title": ParagraphStyle(
            "title", fontSize=16, fontName="Helvetica-Bold",
            textColor=WHITE, alignment=TA_CENTER, spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "subtitle", fontSize=10, fontName="Helvetica",
            textColor=WHITE, alignment=TA_CENTER,
        ),
        "section_header": ParagraphStyle(
            "section_header", fontSize=11, fontName="Helvetica-Bold",
            textColor=WHITE, spaceBefore=8, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "body", fontSize=9, fontName="Helvetica",
            textColor=BLACK, leading=14, spaceAfter=4,
        ),
        "label": ParagraphStyle(
            "label", fontSize=8, fontName="Helvetica-Bold",
            textColor=DARK_BLUE,
        ),
        "value": ParagraphStyle(
            "value", fontSize=9, fontName="Helvetica",
            textColor=BLACK, leading=12,
        ),
        "monospace": ParagraphStyle(
            "monospace", fontSize=7, fontName="Courier",
            textColor=BLACK, leading=10,
        ),
        "warning": ParagraphStyle(
            "warning", fontSize=9, fontName="Helvetica-Bold",
            textColor=RED,
        ),
        "footer": ParagraphStyle(
            "footer", fontSize=7, fontName="Helvetica",
            textColor=GREY, alignment=TA_CENTER,
        ),
    }
    return custom


def _section_table(title: str, rows: list[tuple], styles_map: dict) -> list:
    """Create a labeled section with key-value rows."""
    elements = []

    # Section header bar
    header_data = [[Paragraph(f"  {title}", styles_map["section_header"])]]
    header_table = Table(header_data, colWidths=[17 * cm])
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(header_table)

    # Data rows
    table_data = []
    for label, value in rows:
        table_data.append([
            Paragraph(label, styles_map["label"]),
            Paragraph(str(value) if value else "—", styles_map["value"]),
        ])

    if table_data:
        data_table = Table(table_data, colWidths=[5 * cm, 12 * cm])
        row_styles = [
            ("BACKGROUND", (0, i), (-1, i), LIGHT_GREY if i % 2 == 0 else WHITE)
            for i in range(len(table_data))
        ]
        data_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (0, -1), 8),
            ("LEFTPADDING", (1, 0), (1, -1), 4),
            ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            *row_styles,
        ]))
        elements.append(data_table)

    elements.append(Spacer(1, 0.3 * cm))
    return elements


def generate_evidence_report(
    record: EvidenceRecord,
    output_dir: str = "reports",
) -> str:
    """
    Generate a formatted PDF evidence report for a single URL.
    Returns the path to the generated PDF.
    """
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"evidence_{record.case_id}_{timestamp_str}.pdf"
    filepath = os.path.join(output_dir, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    s = _styles()
    elements = []
    W = 17 * cm  # usable width

    # ── HEADER BLOCK ──────────────────────────────────────────────────────────
    header_content = [
        [Paragraph("DIGITAL EVIDENCE REPORT", s["title"])],
        [Paragraph("Copyright Infringement Documentation — For Legal Proceedings", s["subtitle"])],
        [Paragraph(
            f"Under: Indian Copyright Act 1957 §65A | IT Act 2000 §69A | "
            f"Bombay/Delhi HC Blocking Order Framework",
            s["subtitle"]
        )],
    ]
    header_table = Table(header_content, colWidths=[W])
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 0.4 * cm))

    # Confidentiality notice
    conf_data = [[
        Paragraph(
            "⚠  CONFIDENTIAL — FOR OFFICIAL USE ONLY — "
            "This document contains evidence collected for anti-piracy legal proceedings. "
            "Unauthorized disclosure is prohibited.",
            s["warning"]
        )
    ]]
    conf_table = Table(conf_data, colWidths=[W])
    conf_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fdf2f2")),
        ("BOX", (0, 0), (-1, -1), 1, RED),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(conf_table)
    elements.append(Spacer(1, 0.4 * cm))

    # ── CASE INFORMATION ──────────────────────────────────────────────────────
    elements.extend(_section_table("1. CASE INFORMATION", [
        ("Case ID", record.case_id),
        ("Date & Time (UTC)", record.collected_at.strftime("%Y-%m-%d %H:%M:%S UTC")),
        ("Rights Holder", _display(record.rights_holder)),
        ("Infringing Content", record.content_description),
        ("Enforcement Officer", _display(record.enforcement_officer)),
        ("Reporting Organization", settings.org_name),
        ("Contact", settings.org_contact),
    ], s))

    # ── TARGET URL ────────────────────────────────────────────────────────────
    elements.extend(_section_table("2. INFRINGING URL DETAILS", [
        ("Submitted URL", record.suspected_url),
        ("Final URL (post-redirect)", record.final_url or record.suspected_url),
        ("Page Title", record.page_title or "—"),
        ("Resolved IP Address", record.ip_address or "—"),
        ("Infringing Content Detected", "YES" if record.infringing_content_visible else "NO"),
    ], s))

    # ── HTTP HEADERS ──────────────────────────────────────────────────────────
    if record.http_headers:
        h = record.http_headers
        cdn_str = "\n".join(h.cdn_indicators) if h.cdn_indicators else "None detected"
        elements.extend(_section_table("3. HTTP RESPONSE HEADERS", [
            ("HTTP Status Code", str(h.status_code)),
            ("Content-Type", h.content_type or "—"),
            ("Server", h.server or "—"),
            ("X-Powered-By", h.x_powered_by or "—"),
            ("Cache-Control", h.cache_control or "—"),
            ("CDN / Hosting Indicators", cdn_str),
        ], s))

        # Full raw headers in monospace box
        if h.raw_headers:
            raw_text = "\n".join(
                f"{k}: {v}" for k, v in list(h.raw_headers.items())[:30]
            )
            elements.append(Spacer(1, 0.1 * cm))
            raw_label = [[Paragraph("  Raw HTTP Headers (excerpt)", s["section_header"])]]
            raw_label_t = Table(raw_label, colWidths=[W])
            raw_label_t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#2c3e50")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]))
            elements.append(raw_label_t)
            raw_data = [[Paragraph(raw_text.replace("\n", "<br/>"), s["monospace"])]]
            raw_table = Table(raw_data, colWidths=[W])
            raw_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1e1e1e")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]))
            # Override monospace color for dark background
            raw_data_white = [[
                Paragraph(
                    raw_text.replace("\n", "<br/>"),
                    ParagraphStyle("mono_w", fontSize=7, fontName="Courier",
                                   textColor=WHITE, leading=10)
                )
            ]]
            raw_table2 = Table(raw_data_white, colWidths=[W])
            raw_table2.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1e1e1e")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]))
            elements.append(raw_table2)
            elements.append(Spacer(1, 0.3 * cm))

    # ── OBSERVED STREAM REQUESTS ──────────────────────────────────────────────
    if record.observed_stream_requests:
        stream_hdr = [[Paragraph("  4. OBSERVED STREAMING NETWORK REQUESTS", s["section_header"])]]
        stream_hdr_t = Table(stream_hdr, colWidths=[W])
        stream_hdr_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(stream_hdr_t)

        stream_table_data = [[
            Paragraph("Time (UTC)", s["label"]),
            Paragraph("Streaming URL", s["label"]),
            Paragraph("Domain", s["label"]),
            Paragraph("Type", s["label"]),
            Paragraph("Status", s["label"]),
        ]]
        for req in record.observed_stream_requests:
            stream_table_data.append([
                Paragraph(req.observed_at.strftime("%H:%M:%S"), s["monospace"]),
                Paragraph(req.url[:70] + ("…" if len(req.url) > 70 else ""), s["monospace"]),
                Paragraph(req.domain, s["monospace"]),
                Paragraph(req.content_type or req.resource_type, s["monospace"]),
                Paragraph(str(req.status_code) if req.status_code else "—", s["monospace"]),
            ])

        st = Table(stream_table_data, colWidths=[1.8*cm, 7.5*cm, 4*cm, 2.2*cm, 1.5*cm])
        st_row_styles = [
            ("BACKGROUND", (0, i), (-1, i), LIGHT_GREY if i % 2 == 0 else WHITE)
            for i in range(1, len(stream_table_data))
        ]
        st.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            *st_row_styles,
        ]))
        elements.append(st)
        elements.append(Spacer(1, 0.3 * cm))

    # ── DNS RECORDS ───────────────────────────────────────────────────────────
    if record.dns_records:
        dns_rows = [
            (rtype, " | ".join(values))
            for rtype, values in record.dns_records.items()
        ]
        elements.extend(_section_table("5. DNS RECORDS", dns_rows, s))

    # ── WHOIS DATA ────────────────────────────────────────────────────────────
    if record.whois:
        w = record.whois
        elements.extend(_section_table("6. DOMAIN REGISTRATION (WHOIS)", [
            ("Domain", w.domain),
            ("Registrar", w.registrar or "—"),
            ("Registration Date", w.creation_date or "—"),
            ("Expiry Date", w.expiry_date or "—"),
            ("Registrant Country", w.registrant_country or "—"),
            ("Name Servers", "\n".join(w.name_servers) if w.name_servers else "—"),
        ], s))

    # ── VERIFIED STREAM MATCHES ───────────────────────────────────────────────
    if record.stream_verification_results:
        vr_hdr = [[Paragraph("  7. VERIFIED STREAMING MATCHES (LLM ANALYSIS)", s["section_header"])]]
        vr_hdr_t = Table(vr_hdr, colWidths=[W])
        vr_hdr_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#2e7d32")), # Green
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(vr_hdr_t)
        elements.append(Spacer(1, 0.2 * cm))

        for v in record.stream_verification_results:
            cdn_line = f"CDN IP: {v.isp_cdn_info['ip']} ({v.isp_cdn_info.get('domain','—')})" if v.isp_cdn_info else "CDN: Not Traced"
            verdict_line = f"{v.matches_target} ({v.confidence} Confidence)"
            v_data = [
                ("Stream URL", v.stream_url),
                ("LLM Match Verdict", verdict_line),
                ("Source Language", v.source_language or "Not Identified"),
                ("CDN Infrastructure", cdn_line),
                ("Visual Evidence", v.visual_evidence),
            ]
            elements.extend(_section_table(f"Verified Source: {v.stream_url[:60]}...", v_data, s))
            elements.append(Spacer(1, 0.3 * cm))

    # ── ISP EVIDENCE VAULT (MIRROR SWEEP) ──────────────────────────────────
    if record.isp_evidence_vault:
        vault_hdr = [[Paragraph("  8. MULTI-MIRROR INFRASTRUCTURE VAULT", s["section_header"])]]
        vault_hdr_t = Table(vault_hdr, colWidths=[W])
        vault_hdr_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#ef6c00")), # Orange
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(vault_hdr_t)
        elements.append(Spacer(1, 0.2 * cm))

        vault_rows = []
        for sev in record.isp_evidence_vault:
            ips = []
            for d, meta in sev.isp_cdn_metadata.items():
                ips.append(f"{d} -> {meta.get('ip','—')}")
            vault_rows.append((
                sev.server_name,
                f"Streams: {len(sev.stream_urls)} | IPs: {', '.join(ips) if ips else 'Pending'}"
            ))
        elements.extend(_section_table("Mirror Server Evidence Log", vault_rows, s))
        elements.append(Spacer(1, 0.4 * cm))

    # ── SCREENSHOTS ───────────────────────────────────────────────────────────
    if record.screenshots:
        shot_header = [[Paragraph("  9. SCREENSHOT EVIDENCE", s["section_header"])]]
        shot_header_t = Table(shot_header, colWidths=[W])
        shot_header_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(shot_header_t)
        elements.append(Spacer(1, 0.2 * cm))

        for i, shot in enumerate(record.screenshots):
            hash_line = f"SHA-256: {shot.file_hash_sha256}" if shot.file_hash_sha256 else ""
            cap_data = [[
                Paragraph(f"Screenshot {i+1}: {shot.visible_content_description}", s["label"]),
                Paragraph(
                    f"Captured: {shot.captured_at.strftime('%Y-%m-%d %H:%M:%S UTC')}  |  "
                    f"URL: {shot.page_url[:80]}"
                    + (f"<br/>{hash_line}" if hash_line else ""),
                    ParagraphStyle("small", fontSize=7, fontName="Courier", textColor=GREY)
                ),
            ]]
            cap_table = Table(cap_data, colWidths=[6 * cm, 11 * cm])
            cap_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BLUE),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            elements.append(cap_table)

            # Embed screenshot if file exists
            if os.path.exists(shot.filepath):
                try:
                    img = Image(shot.filepath, width=W, height=9 * cm, kind="proportional")
                    img_table = Table([[img]], colWidths=[W])
                    img_table.setStyle(TableStyle([
                        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cccccc")),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]))
                    elements.append(img_table)
                except Exception as e:
                    elements.append(Paragraph(f"[Screenshot file error: {e}]", s["body"]))
            else:
                elements.append(Paragraph(
                    f"[Screenshot file not found: {shot.filepath}]", s["body"]
                ))

            elements.append(Spacer(1, 0.3 * cm))

    # ── NETWORK FORENSIC DNA ─────────────────────────────────────────────────
    notes_raw = {}
    try:
        import json as _json
        notes_raw = _json.loads(record.notes) if record.notes else {}
    except Exception:
        pass

    asn_info = notes_raw.get("asn_info", {})
    if asn_info:
        elements.extend(_section_table("10. NETWORK FORENSIC DNA — ASN / ISP INTELLIGENCE", [
            ("IP Address",        asn_info.get("query") or record.ip_address or "—"),
            ("ASN",               asn_info.get("asn") or "—"),
            ("ISP / Operator",    asn_info.get("isp") or "—"),
            ("Organization",      asn_info.get("org") or "—"),
            ("Country",           f"{asn_info.get('country','—')} ({asn_info.get('countryCode','?')})"),
            ("Region / City",     f"{asn_info.get('regionName','—')} / {asn_info.get('city','—')}"),
            ("Hosting / Datacenter", "YES — flagged as data centre or CDN node" if asn_info.get("hosting") else "No"),
            ("Traceroute File",   f"reports/traceroute_{record.case_id}.json (see supplementary file)"),
        ], s))
    else:
        elements.extend(_section_table("10. NETWORK FORENSIC DNA — ASN / ISP INTELLIGENCE", [
            ("Status", "ASN/ISP data not collected (IP resolution may have failed)"),
        ], s))

    # ── BITRATE FORENSIC ─────────────────────────────────────────────────────
    bitrate = notes_raw.get("bitrate_forensic", {})
    if bitrate:
        bitrate_hdr = [[Paragraph("  11. BITRATE FORENSIC — PROOF OF ACTIVE LIVE TRANSMISSION", s["section_header"])]]
        bitrate_hdr_t = Table(bitrate_hdr, colWidths=[17 * cm])
        bitrate_hdr_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1b5e20")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(bitrate_hdr_t)
        elements.append(Spacer(1, 0.2 * cm))

        br_data = [[
            Paragraph("CDN Domain", s["label"]),
            Paragraph("Total Bytes", s["label"]),
            Paragraph("Window (s)", s["label"]),
            Paragraph("Mbps", s["label"]),
            Paragraph("Status", s["label"]),
        ]]
        for domain, brf in bitrate.items():
            status_style = ParagraphStyle(
                "brs", fontSize=8, fontName="Helvetica-Bold",
                textColor=colors.HexColor("#22c55e") if brf.get("active") else GREY
            )
            br_data.append([
                Paragraph(domain[:40], s["monospace"]),
                Paragraph(f"{brf.get('total_bytes', 0):,}", s["monospace"]),
                Paragraph(str(brf.get("elapsed_sec", "—")), s["monospace"]),
                Paragraph(str(brf.get("mbps", "—")), s["monospace"]),
                Paragraph("ACTIVE ≥0.3 Mbps" if brf.get("active") else "Low", status_style),
            ])
        br_t = Table(br_data, colWidths=[5.5*cm, 3*cm, 2.5*cm, 2.5*cm, 3.5*cm])
        br_row_styles = [
            ("BACKGROUND", (0, i), (-1, i), LIGHT_GREY if i % 2 == 0 else WHITE)
            for i in range(1, len(br_data))
        ]
        br_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            *br_row_styles,
        ]))
        elements.append(br_t)
        elements.append(Spacer(1, 0.3 * cm))

    # ── CONTEXT VAULT (VLC REPLAY COMMANDS) ──────────────────────────────────
    context_vault = notes_raw.get("stream_context_vault", {})
    if context_vault:
        vault_items = list(context_vault.items())[:8]
        elements.extend(_section_table(
            "12. PLAYBACK CONTEXT VAULT — VLC REPLAY COMMANDS",
            [(f"Stream {i+1}: {url[:55]}...",
              vault.get("vlc_command", "—"))
             for i, (url, vault) in enumerate(vault_items)],
            s,
        ))

    # ── MONEY TRAIL ───────────────────────────────────────────────────────────
    ad_networks = notes_raw.get("ad_networks", [])
    if ad_networks:
        ad_rows = []
        for ad in ad_networks:
            aff = ad.get("affiliate_id") or "—"
            ad_rows.append((ad.get("domain", "—"), f"Affiliate ID: {aff} | URL: {ad.get('url','—')[:80]}"))
        elements.extend(_section_table("13. MONEY TRAIL — AD NETWORK SPONSORS", ad_rows, s))

    # ── SSL / TLS CERTIFICATE FORENSICS ──────────────────────────────────────
    ssl_fp = notes_raw.get("ssl_fingerprint", {})
    if ssl_fp and ssl_fp.get("serial_hex"):
        ssl_rows = [
            ("Hostname",           ssl_fp.get("hostname", "—")),
            ("Serial Number (hex)", ssl_fp.get("serial_hex", "—")),
            ("Serial Number (dec)", ssl_fp.get("serial_dec", "—")),
            ("SHA-256 Fingerprint", ssl_fp.get("sha256_fingerprint", "—")),
            ("Issuer CN",          ssl_fp.get("issuer_cn", "—")),
            ("Subject CN",         ssl_fp.get("subject_cn", "—")),
            ("Valid From",         ssl_fp.get("not_before", "—")),
            ("Valid Until",        ssl_fp.get("not_after", "—")),
            ("TLS Version",        ssl_fp.get("tls_version", "—")),
            ("Cipher Suite",       ssl_fp.get("cipher_suite", "—")),
            ("JARM-lite Hash",     ssl_fp.get("jarm_lite", "—")),
            ("SAN Count",          str(ssl_fp.get("san_count", 0))),
        ]
        sans = ssl_fp.get("sans", [])
        if sans:
            ssl_rows.append(("Subject Alt Names", " | ".join(sans[:15]) + (" …" if len(sans) > 15 else "")))
        header_fp = notes_raw.get("header_order_fp", "")
        if header_fp:
            ssl_rows.append(("Header-Order Fingerprint", header_fp))
        elements.extend(_section_table("14. TLS / SSL CERTIFICATE FORENSICS", ssl_rows, s))

    # ── WEBRTC P2P EVIDENCE ───────────────────────────────────────────────────
    webrtc_evidence = notes_raw.get("webrtc_evidence", [])
    if webrtc_evidence:
        wrtc_rows = []
        for entry in webrtc_evidence[:20]:
            etype = entry.get("type", "—")
            if etype == "ice":
                wrtc_rows.append(("ICE Candidate", f"IP: {entry.get('ip','—')} | {entry.get('candidate','')[:120]}"))
            elif etype == "sdp":
                lines = entry.get("media_lines", [])
                wrtc_rows.append(("SDP Media Line", " | ".join(lines[:3])[:160]))
            elif etype == "datachannel":
                wrtc_rows.append(("Data Channel", f"Label: {entry.get('label','—')}"))
            elif etype == "dc_urls":
                urls = entry.get("urls", [])
                wrtc_rows.append(("DC Stream URLs", " | ".join(urls[:3])[:160]))
        if wrtc_rows:
            elements.extend(_section_table(
                "15. WEBRTC P2P EVIDENCE — PEER-TO-PEER STREAM INTERCEPTION", wrtc_rows, s
            ))

    # ── WASM MEMORY SCAN ─────────────────────────────────────────────────────
    wasm_evidence = notes_raw.get("wasm_evidence", [])
    if wasm_evidence:
        wasm_rows = []
        for entry in wasm_evidence[:10]:
            urls = entry.get("urls", [])
            for u in urls[:4]:
                wasm_rows.append(("WASM URL Extract", u[:160]))
        if wasm_rows:
            elements.extend(_section_table(
                "16. WASM BINARY FORENSICS — HIDDEN STREAM URLS IN WEBASSEMBLY", wasm_rows, s
            ))

    # ── ASSET / SUBDOMAIN LEAK HUNT ─────────────────────────────────────────
    asset_leaks = notes_raw.get("asset_subdomain_leaks", {})
    leak_rows = []
    for entry in asset_leaks.get("findings", [])[:20]:
        leak_rows.append((
            entry.get("host", "—"),
            f"IP: {entry.get('ip','—')} | Kind: {entry.get('kind','—')} | URL: {entry.get('url','—')[:80]}"
        ))
    if leak_rows:
        elements.extend(_section_table(
            "17. ORIGIN LEAK HUNT — ASSET / SUBDOMAIN TRAILING", leak_rows, s
        ))

    # ── DNS HISTORY FORENSICS ────────────────────────────────────────────────
    dns_hist = notes_raw.get("dns_history_forensics", {})
    dns_rows = []
    if dns_hist.get("status"):
        dns_rows.append(("Collection Status", dns_hist.get("status", "—").upper()))
    if dns_hist.get("errors"):
        dns_rows.append(("Source Warnings", " | ".join(dns_hist.get("errors", [])[:4])))
    for record_item in dns_hist.get("historical_ips", [])[:20]:
        dns_rows.append((
            record_item.get("source", "history"),
            f"IP: {record_item.get('ip','—')} | First Seen: {record_item.get('first_seen','—')} | Last Seen: {record_item.get('last_seen','—')}"
        ))
    if dns_rows:
        elements.extend(_section_table(
            "18. TEMPORAL DNS FORENSICS — HISTORICAL IP TRACE", dns_rows, s
        ))
    current_rows = []
    for record_item in dns_hist.get("current_subdomain_ips", [])[:20]:
        current_rows.append((
            record_item.get("subdomain", "—"),
            f"IP: {record_item.get('ip','—')} | Source: {record_item.get('source','current')} | Current subdomain resolution"
        ))
    if current_rows:
        elements.extend(_section_table(
            "18B. CURRENT SUBDOMAIN RESOLUTION — NON-CDN HOSTS", current_rows, s
        ))

    # ── ERROR PAGE FINGERPRINTING ────────────────────────────────────────────
    err_fp = notes_raw.get("error_page_fingerprint", {})
    if err_fp and (err_fp.get("server") or err_fp.get("signatures") or err_fp.get("interesting_headers")):
        err_rows = [
            ("Probe URL", err_fp.get("probe_url", "—")),
            ("HTTP Status", err_fp.get("status_code", "—")),
            ("Server Header", err_fp.get("server", "—")),
            ("X-Powered-By", err_fp.get("x_powered_by", "—")),
            ("Title", err_fp.get("title", "—")),
            ("Signatures", " | ".join(err_fp.get("signatures", [])[:12]) or "—"),
        ]
        interesting = err_fp.get("interesting_headers", {})
        if interesting:
            err_rows.append((
                "Interesting Headers",
                " | ".join(f"{k}: {v}" for k, v in list(interesting.items())[:10])
            ))
        elements.extend(_section_table(
            "19. ERROR PAGE FINGERPRINTING — BACKEND SIGNATURE LEAKS", err_rows, s
        ))

    # ── IFRAME-FIRST INSPECTION ──────────────────────────────────────────────
    iframe_inspection = notes_raw.get("iframe_inspection", {})
    selected_iframe = iframe_inspection.get("selected") or {}
    if selected_iframe:
        iframe_rows = [
            ("Selected Iframe Src", selected_iframe.get("src", "—")),
            ("Selector Score", str(selected_iframe.get("score", "—"))),
            ("Dimensions", f"{selected_iframe.get('width', '—')} × {selected_iframe.get('height', '—')}"),
            ("Title", selected_iframe.get("title", "—")),
            ("ID / Name", f"{selected_iframe.get('id', '—')} / {selected_iframe.get('name', '—')}"),
            ("Class", selected_iframe.get("class_name", "—")),
            ("Allow / Sandbox", f"{selected_iframe.get('allow', '—')} / {selected_iframe.get('sandbox', '—')}"),
            ("Nearby Context", selected_iframe.get("parent_text", "—")),
        ]
        elements.extend(_section_table(
            "20. IFRAME-FIRST INSPECTION — SELECTED STREAM SELECTOR FRAME", iframe_rows, s
        ))

    # ── DOM BLOB FALLBACK ────────────────────────────────────────────────────
    dom_blob_hits = notes_raw.get("dom_blob_search_results", [])
    if dom_blob_hits:
        blob_rows = []
        for hit in dom_blob_hits[:20]:
            blob_rows.append((
                f"{hit.get('scope', 'blob')} / {hit.get('kind', 'blob')}",
                f"Frame: {hit.get('frame_url', '—')} | Blob: {hit.get('url', '—')[:140]}"
            ))
        elements.extend(_section_table(
            "21. DOM BLOB FALLBACK — RUNTIME MEDIA REFERENCES", blob_rows, s
        ))

    # ── ECONOMIC FORENSICS ────────────────────────────────────────────────────
    ef = record.economic_forensics
    if ef and any([ef.crypto_wallets, ef.upi_ids, ef.betting_affiliate_ids, ef.ads_tracking_ids]):
        ef_rows = []
        if ef.crypto_wallets:
            ef_rows.append(("Crypto Wallets", " | ".join(ef.crypto_wallets[:8])))
        if ef.upi_ids:
            ef_rows.append(("UPI IDs", " | ".join(ef.upi_ids[:8])))
        if ef.betting_affiliate_ids:
            ef_rows.append(("Betting Affiliate IDs", " | ".join(ef.betting_affiliate_ids[:8])))
        if ef.ads_tracking_ids:
            ef_rows.append(("Ad Tracking IDs", " | ".join(str(x) for x in ef.ads_tracking_ids[:8])))
        if ef.monetization_notes:
            ef_rows.append(("Summary", ef.monetization_notes))
        elements.extend(_section_table("22. ECONOMIC FORENSICS — PAYMENT TRAIL", ef_rows, s))

    # ── INDIAN NEXUS ──────────────────────────────────────────────────────────
    nx = record.indian_nexus
    if nx and any([nx.telegram_groups, nx.whatsapp_links]):
        nx_rows = []
        if nx.telegram_groups:
            nx_rows.append(("Telegram Groups/Channels", " | ".join(f"t.me/{g}" for g in nx.telegram_groups[:10])))
        if nx.whatsapp_links:
            nx_rows.append(("WhatsApp Links", " | ".join(nx.whatsapp_links[:8])))
        if nx.regional_language_detected:
            nx_rows.append(("Regional Language Detected", nx.regional_language_detected))
        elements.extend(_section_table("23. INDIAN NEXUS — SOCIAL MEDIA FOOTPRINT", nx_rows, s))

    # ── DECLARATION ───────────────────────────────────────────────────────────
    elements.append(PageBreak())
    elements.extend(_section_table("24. DECLARATION & CHAIN OF CUSTODY", [
        ("Collection Method", "Automated browser-based evidence collection tool"),
        ("Tool Version", "AntiPiracy Evidence Collector v1.0"),
        ("Data Integrity", "Screenshots and metadata collected at time of visit with UTC timestamps"),
        ("Legal Basis", "Indian Copyright Act 1957 Section 65A; IT Act 2000 Section 69A"),
        ("Officer Declaration",
         (
             f"I, {record.enforcement_officer}, confirm that this evidence was collected "
             f"in my official capacity as an antipiracy enforcement officer on "
             f"{record.collected_at.strftime('%d %B %Y')} and represents an accurate record "
             f"of the infringing content observed at the URL(s) listed above."
         ) if record.enforcement_officer else (
             f"Evidence was collected on {record.collected_at.strftime('%d %B %Y')} "
             f"using the authorized antipiracy collection workflow."
         )),
    ], s))

    # Signature block
    sig_data = [
        ["", ""],
        [
            Paragraph("______________________________", s["body"]),
            Paragraph("______________________________", s["body"]),
        ],
        [
            Paragraph(f"Enforcement Officer: {_display(record.enforcement_officer)}", s["label"]),
            Paragraph(f"Date: {record.collected_at.strftime('%d %B %Y')}", s["label"]),
        ],
        [
            Paragraph(f"Organization: {settings.org_name}", s["label"]),
            Paragraph("Official Seal / Stamp:", s["label"]),
        ],
    ]
    sig_table = Table(sig_data, colWidths=[8.5 * cm, 8.5 * cm])
    sig_table.setStyle(TableStyle([
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(Spacer(1, 1 * cm))
    elements.append(sig_table)

    # ── FOOTER ────────────────────────────────────────────────────────────────
    elements.append(Spacer(1, 1 * cm))
    elements.append(HRFlowable(width=W, color=GREY))
    elements.append(Spacer(1, 0.2 * cm))
    elements.append(Paragraph(
        f"Generated by {settings.org_name} AntiPiracy Evidence System  |  "
        f"Report ID: {record.case_id}  |  "
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        s["footer"]
    ))

    # Build PDF
    doc.build(elements)
    logger.info(f"PDF report generated: {filepath}")
    return filepath


def generate_batch_summary_report(
    records: list[EvidenceRecord],
    case_id: str,
    output_dir: str = "reports",
) -> str:
    """
    Generate a summary PDF covering multiple URLs for a single case/event.
    Suitable as a bulk ISP blocking petition attachment.
    """
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"batch_report_{case_id}_{timestamp_str}.pdf"
    filepath = os.path.join(output_dir, filename)

    doc = SimpleDocTemplate(filepath, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    s = _styles()
    elements = []
    W = 17 * cm

    # Header
    hdr = [[Paragraph("BATCH INFRINGING URLS — BLOCKING ORDER PETITION", s["title"])]]
    hdr_t = Table(hdr, colWidths=[W])
    hdr_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(hdr_t)
    elements.append(Spacer(1, 0.4 * cm))

    confirmed = [r for r in records if r.infringing_content_visible]
    elements.extend(_section_table("Summary", [
        ("Case ID", case_id),
        ("Total URLs Examined", str(len(records))),
        ("URLs with Infringing Content Confirmed", str(len(confirmed))),
        ("Collection Period",
         f"{records[0].collected_at.strftime('%Y-%m-%d %H:%M UTC')} — "
         f"{records[-1].collected_at.strftime('%Y-%m-%d %H:%M UTC')}" if records else "—"),
        ("Rights Holders", ", ".join(sorted({_display(r.rights_holder) for r in records})) if records else "—"),
    ], s))

    # URL table
    url_header = [[Paragraph("  Infringing URLs for ISP Blocking", s["section_header"])]]
    url_header_t = Table(url_header, colWidths=[W])
    url_header_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_BLUE),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(url_header_t)

    table_data = [[
        Paragraph("#", s["label"]),
        Paragraph("URL", s["label"]),
        Paragraph("IP", s["label"]),
        Paragraph("Status", s["label"]),
        Paragraph("Infringing", s["label"]),
    ]]
    for i, r in enumerate(records, 1):
        inf = "YES" if r.infringing_content_visible else "NO"
        inf_style = ParagraphStyle(
            "inf", fontSize=8, fontName="Helvetica-Bold",
            textColor=RED if r.infringing_content_visible else GREY
        )
        table_data.append([
            Paragraph(str(i), s["value"]),
            Paragraph(r.final_url or r.suspected_url, s["monospace"]),
            Paragraph(r.ip_address or "—", s["monospace"]),
            Paragraph(str(r.http_headers.status_code) if r.http_headers else "—", s["value"]),
            Paragraph(inf, inf_style),
        ])

    url_table = Table(table_data, colWidths=[1*cm, 9*cm, 3*cm, 1.5*cm, 2*cm])
    row_styles = [
        ("BACKGROUND", (0, i), (-1, i), LIGHT_GREY if i % 2 == 0 else WHITE)
        for i in range(1, len(table_data))
    ]
    url_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#dddddd")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        *row_styles,
    ]))
    elements.append(url_table)

    doc.build(elements)
    logger.info(f"Batch PDF report generated: {filepath}")
    return filepath
