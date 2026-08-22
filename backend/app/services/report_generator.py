"""
Module 9 — PDF Report Generator.
Builds an investigation-ready report: Executive Summary -> IOC Details ->
Threat Intelligence Results -> MITRE Mapping -> Threat Score ->
Recommendations -> References.
"""
import os

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
)

from app.time_utils import utcnow

REPORTS_DIR = os.getenv("REPORTS_DIR", "/app/generated_reports")


def _style_sheet():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Bl4ckHawkTitle", fontSize=20, leading=24, spaceAfter=14))
    styles.add(ParagraphStyle(name="SectionHeader", fontSize=13, leading=16, spaceBefore=14, spaceAfter=6, textColor=colors.HexColor("#B34700")))
    return styles


def generate_report(enrichment_result: dict) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    ioc_value = enrichment_result["ioc_value"]
    safe_name = "".join(c if c.isalnum() else "_" for c in ioc_value)
    filename = f"Bl4ckHawk_Report_{safe_name}_{int(utcnow().timestamp())}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    styles = _style_sheet()
    doc = SimpleDocTemplate(filepath, pagesize=letter, topMargin=0.75 * inch, bottomMargin=0.75 * inch)
    story = []

    story.append(Paragraph("Bl4ckHawk Investigation Report", styles["Bl4ckHawkTitle"]))
    story.append(Paragraph(f"Generated: {utcnow().strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
    story.append(Spacer(1, 12))

    # Executive Summary
    story.append(Paragraph("Executive Summary", styles["SectionHeader"]))
    story.append(Paragraph(
        f"Indicator <b>{ioc_value}</b> ({enrichment_result['ioc_type']}) was assessed with a "
        f"threat score of <b>{enrichment_result['threat_score']}/100</b> "
        f"(<b>{enrichment_result['severity'].upper()}</b> risk), based on "
        f"{len(enrichment_result['sources_used'])} corroborating source(s).",
        styles["Normal"],
    ))

    # IOC Details
    story.append(Paragraph("IOC Details", styles["SectionHeader"]))
    story.append(Table(
        [["Type", enrichment_result["ioc_type"]], ["Value", ioc_value]],
        colWidths=[1.5 * inch, 4.5 * inch],
        style=TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey)]),
    ))

    # Threat Intelligence Results
    story.append(Paragraph("Threat Intelligence Results", styles["SectionHeader"]))
    rows = [["Source", "Summary"]]
    for source, result in enrichment_result["sources"].items():
        rows.append([source, _summarize_source(source, result)])
    story.append(Table(
        rows, colWidths=[1.5 * inch, 4.5 * inch],
        style=TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E1E2E")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ]),
    ))

    # MITRE Mapping
    story.append(Paragraph("MITRE ATT&CK Mapping", styles["SectionHeader"]))
    techniques = enrichment_result["mitre_attack"]["techniques"]
    if techniques:
        for t in techniques:
            story.append(Paragraph(f"• {t['id']} — {t['name']} ({t['tactic']})", styles["Normal"]))
    else:
        story.append(Paragraph("No techniques mapped for this indicator.", styles["Normal"]))

    # Threat Score
    story.append(Paragraph("Threat Score Methodology", styles["SectionHeader"]))
    story.append(Paragraph(enrichment_result["methodology"], styles["Normal"]))

    # Recommendations
    story.append(Paragraph("Recommendations", styles["SectionHeader"]))
    recs = enrichment_result["mitre_attack"]["recommendations"] or [
        "No specific detection recommendations — continue routine monitoring."
    ]
    for r in recs:
        story.append(Paragraph(f"• {r}", styles["Normal"]))

    doc.build(story)
    return filepath


def _summarize_source(source: str, result: dict | None) -> str:
    if not result:
        return "No data (source unavailable or not configured)"
    if source == "virustotal":
        return f"{result['malicious_votes']}/{result['total_engines']} engines flagged malicious"
    if source == "abuseipdb":
        return f"Abuse confidence {result['abuse_confidence_score']}%, {result['total_reports']} reports"
    if source == "malwarebazaar":
        return f"Signature: {result.get('signature', 'n/a')}" if result.get("found") else "No sample match"
    if source == "alienvault_otx":
        return f"{result['pulse_count']} community pulses"
    if source == "shodan":
        return f"Open ports: {result['open_ports']}"
    if source == "ipinfo":
        return f"{result.get('city', '')}, {result.get('country', '')} — {result.get('org', '')}"
    if source == "reverse_dns":
        return f"PTR: {', '.join(result['hostnames'])}" if result.get("resolved") else "No PTR record"
    if source == "whois":
        return f"Registrar: {result.get('registrar', 'n/a')}" if result.get("found") else "No WHOIS data"
    return "See raw data"
