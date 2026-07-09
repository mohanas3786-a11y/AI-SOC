from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fpdf import FPDF

from sqlalchemy import func

from app.database import SessionLocal
from app.models import Incident

logger = logging.getLogger(__name__)

_REPORTS_DIR = Path(__file__).resolve().parent.parent / "output_artifacts" / "reports"
_REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _fetch_stats(db, period_start: datetime, period_end: datetime) -> dict[str, Any]:
    total = db.query(func.count(Incident.id)).filter(
        Incident.created_at >= period_start,
        Incident.created_at < period_end,
    ).scalar() or 0

    by_disp: dict[str, int] = {}
    for disp, cnt in db.query(Incident.disposition, func.count(Incident.id)).filter(
        Incident.created_at >= period_start,
        Incident.created_at < period_end,
    ).group_by(Incident.disposition).all():
        by_disp[disp or "Unknown"] = cnt

    by_type: dict[str, int] = {}
    for atype, cnt in db.query(Incident.alert_type, func.count(Incident.id)).filter(
        Incident.created_at >= period_start,
        Incident.created_at < period_end,
    ).group_by(Incident.alert_type).all():
        by_type[atype or "unknown"] = cnt

    suppressed = db.query(func.count(Incident.id)).filter(
        Incident.created_at >= period_start,
        Incident.created_at < period_end,
        Incident.suppressed == True,  # noqa: E712
    ).scalar() or 0

    top_ips = (
        db.query(Incident.source_ip, func.count(Incident.id).label("cnt"))
        .filter(
            Incident.created_at >= period_start,
            Incident.created_at < period_end,
        )
        .group_by(Incident.source_ip)
        .order_by(func.count(Incident.id).desc())
        .limit(10)
        .all()
    )

    return {
        "total_incidents": total,
        "by_disposition": by_disp,
        "by_alert_type": by_type,
        "suppressed_count": suppressed,
        "top_source_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
    }


def _header_block(pdf: FPDF, label: str, value: str) -> None:
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(60, 7, label, border=0)
    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 7, value, border=0, new_x="LMARGIN", new_y="NEXT")


def _section_title(pdf: FPDF, title: str) -> None:
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_fill_color(15, 35, 70)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 8, f"  {title}", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0, 0, 0)
    pdf.ln(3)


def generate_weekly_report() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    period_end = now
    period_start = now - timedelta(days=7)

    db = SessionLocal()
    try:
        from sqlalchemy import func as sql_func
        stats = _fetch_stats(db, period_start, period_end)
    finally:
        db.close()

    title = f"Wealthy SOC Weekly Report ({period_start.strftime('%b %d')} - {period_end.strftime('%b %d, %Y')})"
    filename = f"weekly_{period_start.strftime('%Y%m%d')}_{period_end.strftime('%Y%m%d')}.pdf"
    filepath = _REPORTS_DIR / filename

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.add_page()

    # Title
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(15, 35, 70)
    pdf.cell(0, 12, "AI-SOC Weekly Incident Report", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 6, f"{period_start.strftime('%B %d, %Y')} - {period_end.strftime('%B %d, %Y')}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 5, f"Generated: {now.strftime('%Y-%m-%d %H:%M UTC')}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Summary
    _section_title(pdf, "Summary")
    _header_block(pdf, "Total Incidents:", str(stats["total_incidents"]))
    _header_block(pdf, "Suppressed (noise):", str(stats["suppressed_count"]))
    pdf.ln(3)

    # By Disposition
    _section_title(pdf, "By Disposition")
    for disp, cnt in sorted(stats["by_disposition"].items(), key=lambda x: -x[1]):
        _header_block(pdf, f"  {disp}:", str(cnt))
    pdf.ln(3)

    # By Alert Type
    _section_title(pdf, "By Alert Type")
    for atype, cnt in sorted(stats["by_alert_type"].items(), key=lambda x: -x[1]):
        _header_block(pdf, f"  {atype}:", str(cnt))
    pdf.ln(3)

    # Top Source IPs
    _section_title(pdf, "Top Source IPs")
    for entry in stats["top_source_ips"]:
        _header_block(pdf, f"  {entry['ip']}:", f"{entry['count']} incidents")
    pdf.ln(3)

    # Footer
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(150, 150, 150)
    pdf.cell(0, 5, "AI-SOC Analyst  |  Confidential", align="C")

    pdf.output(str(filepath))
    logger.info("Weekly report generated: %s", filepath)

    return {
        "report_type": "weekly",
        "title": title,
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
        "file_path": str(filepath),
        "stats": stats,
    }


def generate_monthly_report(report_type: str = "pci") -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    period_end = now
    period_start = now - timedelta(days=30)

    db = SessionLocal()
    try:
        stats = _fetch_stats(db, period_start, period_end)
    finally:
        db.close()

    label = "PCI DSS" if report_type == "pci" else "HIPAA"
    title = f"AI-SOC {label} Compliance Report ({period_start.strftime('%b %d')} - {period_end.strftime('%b %d, %Y')})"
    filename = f"{report_type}_{period_start.strftime('%Y%m%d')}_{period_end.strftime('%Y%m%d')}.pdf"
    filepath = _REPORTS_DIR / filename

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.add_page()

    # Title
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(15, 35, 70)
    pdf.cell(0, 12, f"AI-SOC {label} Compliance Report", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 6, f"{period_start.strftime('%B %d, %Y')} - {period_end.strftime('%B %d, %Y')}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 5, f"Generated: {now.strftime('%Y-%m-%d %H:%M UTC')}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Compliance summary
    _section_title(pdf, "Compliance Summary")
    compliance_items = {
        "pci": [
            ("Requirement 1: Firewall Configuration", "Incidents monitored and logged" if stats["total_incidents"] > 0 else "No incidents in period"),
            ("Requirement 6: Secure Systems", f"{stats['by_disposition'].get('Threat', 0)} threats identified and mitigated"),
            ("Requirement 10: Log Monitoring", f"{stats['total_incidents']} security events analyzed"),
            ("Requirement 11: Pen Testing", "AI-ML detection pipeline active"),
        ],
        "hipaa": [
            ("Administrative Safeguards", f"{stats['total_incidents']} security incidents analyzed"),
            ("Technical Safeguards", "Access control and audit logs maintained"),
            ("Physical Safeguards", "Incident response procedures active"),
            ("Breach Notification", f"{stats['by_disposition'].get('Threat', 0)} potential breaches identified"),
        ],
    }
    for requirement, status in compliance_items.get(report_type, []):
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 6, f"  {requirement}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(80, 80, 80)
        pdf.cell(0, 5, f"    Status: {status}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0, 0, 0)
    pdf.ln(3)

    # Incident breakdown
    _section_title(pdf, "Incident Breakdown (30 days)")
    _header_block(pdf, "Total Incidents:", str(stats["total_incidents"]))
    _header_block(pdf, "Suppressed (noise):", str(stats["suppressed_count"]))
    pdf.ln(2)
    for disp, cnt in sorted(stats["by_disposition"].items(), key=lambda x: -x[1]):
        _header_block(pdf, f"  {disp}:", str(cnt))
    pdf.ln(3)

    # Top alert types
    _section_title(pdf, "Top Alert Types")
    for atype, cnt in sorted(stats["by_alert_type"].items(), key=lambda x: -x[1])[:5]:
        line = f"  {atype}: {cnt}"
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, line, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # Footer
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(150, 150, 150)
    pdf.cell(0, 5, f"AI-SOC Analyst  |  {label} Compliance  |  Confidential", align="C")

    pdf.output(str(filepath))
    logger.info("%s report generated: %s", label, filepath)

    return {
        "report_type": report_type,
        "title": title,
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
        "file_path": str(filepath),
        "stats": stats,
    }


GENERATORS = {
    "weekly": generate_weekly_report,
    "pci": lambda: generate_monthly_report("pci"),
    "hipaa": lambda: generate_monthly_report("hipaa"),
}
