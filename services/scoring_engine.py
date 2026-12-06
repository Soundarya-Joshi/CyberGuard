"""Educational scoring model (NOT a production SOC risk engine).

Total = 100 points. Weights live in config.SCORING_WEIGHTS so they can be re-balanced.
Each component is awarded automatically by comparing the analyst's work with the
scenario's answer key stored in services/evidence_generator.py.
"""
from math import ceil

from flask import current_app

from models import SimulationScore, db, utcnow
from .evidence_generator import SCENARIOS

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CONTAINMENT_ACTIONS = {"BLOCK_IP", "DISABLE_ACCOUNT", "BLOCK_URL", "QUARANTINE_FILE"}

# Risk score bands (0-100). Educational model only.
RISK_BANDS = [(25, "LOW"), (50, "MEDIUM"), (75, "HIGH"), (100, "CRITICAL")]


def severity_from_risk(score):
    for upper, name in RISK_BANDS:
        if score <= upper:
            return name
    return "CRITICAL"


def parse_indicators(text):
    """Split an indicators text box into a clean list (newline / comma / semicolon separated)."""
    parts = (text or "").replace(";", "\n").replace(",", "\n").splitlines()
    return [p.strip() for p in parts if p.strip()]


def compute_risk_score(incident_type, indicator_count=0):
    """Rule-based: scenario base risk + 4 points per identified indicator (max 5 counted)."""
    base = SCENARIOS.get(incident_type, {}).get("base_risk", 30)
    return min(100, base + min(indicator_count, 5) * 4)


def _level(points, maximum):
    if points >= maximum:
        return "full"
    return "partial" if points > 0 else "none"


def calculate_score(incident):
    weights = current_app.config["SCORING_WEIGHTS"]
    scenario = SCENARIOS.get(incident.type, {})
    inv = incident.investigation
    done = {a.action_type for a in incident.actions}
    parts = {}

    parts["threat"] = weights["threat"] if inv and inv.threat_type == incident.type else 0

    severity_points = 0
    if inv and inv.severity in SEVERITIES:
        gap = abs(SEVERITIES.index(inv.severity) - SEVERITIES.index(incident.expected_severity))
        severity_points = weights["severity"] if gap == 0 else (weights["severity"] // 2 if gap == 1 else 0)
    parts["severity"] = severity_points

    evidence_points = 0
    keywords = scenario.get("key_indicators", [])
    if inv and keywords:
        text = f"{inv.indicators} {inv.summary}".lower()
        hits = sum(1 for word in keywords if word in text)
        needed = max(1, ceil(len(keywords) / 2))  # matching half the keywords earns full marks
        evidence_points = round(weights["evidence"] * min(hits / needed, 1))
    parts["evidence"] = evidence_points

    correct = set(scenario.get("containment", []))
    if done & correct:
        parts["containment"] = weights["containment"]
    elif done & CONTAINMENT_ACTIONS:
        parts["containment"] = weights["containment"] // 2  # acted, but not the best action
    else:
        parts["containment"] = 0

    parts["recovery"] = weights["recovery"] if "RECOVER" in done else 0

    report_points = 0
    if incident.report:
        from models import IncidentReport
        filled = sum(1 for f in IncidentReport.TEXT_FIELDS if len((getattr(incident.report, f) or "").strip()) >= 20)
        report_points = round(weights["report"] * filled / len(IncidentReport.TEXT_FIELDS))
    parts["report"] = report_points

    result = {name: {"score": pts, "max": weights[name], "level": _level(pts, weights[name])}
              for name, pts in parts.items()}
    result["total"] = min(100, sum(parts.values()))
    return result


def save_score(incident):
    """Create or update the stored score for the incident's analyst. Returns SimulationScore or None."""
    analyst_id = incident.assigned_to
    if not analyst_id:
        return None
    calc = calculate_score(incident)
    row = SimulationScore.query.filter_by(incident_id=incident.id, user_id=analyst_id).first()
    if row is None:
        row = SimulationScore(incident_id=incident.id, user_id=analyst_id)
        db.session.add(row)
    row.threat_score = calc["threat"]["score"]
    row.severity_score = calc["severity"]["score"]
    row.evidence_score = calc["evidence"]["score"]
    row.containment_score = calc["containment"]["score"]
    row.recovery_score = calc["recovery"]["score"]
    row.report_score = calc["report"]["score"]
    row.total_score = calc["total"]
    row.created_at = utcnow()
    return row


def score_breakdown(score_row, incident):
    """Convert a stored SimulationScore to the display structure used by templates."""
    weights = current_app.config["SCORING_WEIGHTS"]
    pts = {"threat": score_row.threat_score, "severity": score_row.severity_score,
           "evidence": score_row.evidence_score, "containment": score_row.containment_score,
           "recovery": score_row.recovery_score, "report": score_row.report_score}
    parts = {k: {"score": v, "max": weights[k], "level": _level(v, weights[k])} for k, v in pts.items()}
    parts["total"] = score_row.total_score
    return parts
