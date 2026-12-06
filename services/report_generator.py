"""Final incident report: create/update from analyst input and render as PDF (ReportLab)."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from models import IncidentReport, db, log_activity, utcnow
from .evidence_generator import THREAT_TYPES
from .incident_engine import ValidationError, PermissionDenied, can_act
from .scoring_engine import parse_indicators, save_score

REPORT_SECTIONS = [
    ("investigation_summary", "Investigation Summary"), ("evidence_summary", "Evidence Summary"),
    ("threat_identification", "Threat Identification"), ("root_cause", "Root Cause"),
    ("containment_action", "Containment Action"), ("recovery_action", "Recovery Action"),
]


def prefill_report(incident):
    """Suggest report text from what the analyst already did, so the form is quick to finish."""
    inv = incident.investigation
    by_type = {a.action_type: a for a in incident.actions}
    containment = [a.result for a in incident.actions if a.action_type in
                   ("BLOCK_IP", "DISABLE_ACCOUNT", "BLOCK_URL", "QUARANTINE_FILE")]
    indicators = "; ".join(parse_indicators(inv.indicators)) if inv else ""
    return {
        "investigation_summary": inv.summary if inv else "",
        "evidence_summary": (f"{len(incident.evidence)} evidence item(s) reviewed. Indicators: {indicators}" if inv else ""),
        "threat_identification": (f"{THREAT_TYPES.get(inv.threat_type, inv.threat_type)} (severity {inv.severity})" if inv else ""),
        "root_cause": inv.root_cause if inv and inv.root_cause else "",
        "containment_action": " ".join(containment),
        "recovery_action": by_type["RECOVER"].result if "RECOVER" in by_type else "",
    }


def save_report(incident, user, data, when=None):
    if user.role != "analyst" or not can_act(user, incident):
        raise PermissionDenied("Only the assigned analyst can write the report.")
    if incident.status not in ("RESOLVED", "CLOSED"):
        raise ValueError("Resolve the incident before writing the final report.")
    errors = {}
    values = {}
    for field, label in REPORT_SECTIONS:
        values[field] = (data.get(field) or "").strip()[:5000]
        if len(values[field]) < 5:
            errors[field] = f"{label} is required (min 5 characters)."
    if errors:
        raise ValidationError(errors)
    report = incident.report
    if report is None:
        report = IncidentReport(incident_id=incident.id, created_by=user.id, created_at=when or utcnow())
        db.session.add(report)
    for field, value in values.items():
        setattr(report, field, value)
    report.final_status = incident.status
    db.session.flush()
    db.session.refresh(incident)
    save_score(incident)  # report quality contributes to the score
    log_activity("REPORT_SAVED", f"Report for {incident.incident_number}", user_id=user.id, commit=False)
    db.session.commit()
    return report


def build_pdf(report):
    """Render the report as a PDF and return its bytes."""
    incident = report.incident
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=10, leading=14)
    heading = ParagraphStyle("h", parent=styles["Heading3"], textColor=colors.HexColor("#14304f"), spaceBefore=10)
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=2 * cm, bottomMargin=2 * cm, title=f"Incident Report {incident.incident_number}")
    story = [Paragraph("CyberGuard - Incident Report", styles["Title"]),
             Paragraph("EDUCATIONAL SIMULATION - all data in this report is fictional.", body), Spacer(1, 10)]
    meta = [
        ["Incident ID", incident.incident_number], ["Incident Type", THREAT_TYPES.get(incident.type, incident.type)],
        ["Severity", incident.severity], ["Affected User", incident.affected_user or "n/a"],
        ["Detection Time", incident.created_at.strftime("%Y-%m-%d %H:%M UTC")],
        ["Final Status", report.final_status or incident.status],
        ["Analyst", report.author.name if report.author else "n/a"],
        ["Report Date", report.created_at.strftime("%Y-%m-%d %H:%M UTC")],
    ]
    table = Table([[Paragraph(f"<b>{escape(a)}</b>", body), Paragraph(escape(str(b)), body)] for a, b in meta],
                  colWidths=[4.5 * cm, 12.5 * cm])
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9fb3c8")),
                               ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8eef5")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(table)
    for field, label in REPORT_SECTIONS:
        story.append(Paragraph(label, heading))
        text = escape(getattr(report, field) or "-").replace("\n", "<br/>")
        story.append(Paragraph(text, body))
    doc.build(story)
    return buffer.getvalue()
