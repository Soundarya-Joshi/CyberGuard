"""Incident lifecycle, simulated response actions, timeline and dashboard statistics.

SAFETY: every "response action" below only changes rows in this application's database.
No firewall, account, file or network on the host computer is ever touched.
"""
import uuid
from collections import Counter, OrderedDict
from datetime import timedelta

from sqlalchemy import or_

from models import (Evidence, Incident, Investigation, ResponseAction, SimulationScore, db,
                    log_activity, utcnow)
from .evidence_generator import SCENARIOS, THREAT_TYPES, generate_evidence
from .scoring_engine import (CONTAINMENT_ACTIONS, SEVERITIES, compute_risk_score, parse_indicators,
                             save_score, severity_from_risk)

STATUSES = ["OPEN", "INVESTIGATING", "CONTAINED", "RECOVERING", "RESOLVED", "CLOSED"]

# Valid lifecycle transitions (prevents skipping steps, e.g. OPEN -> RESOLVED)
ALLOWED_TRANSITIONS = {
    "OPEN": ["INVESTIGATING"],
    "INVESTIGATING": ["CONTAINED"],
    "CONTAINED": ["RECOVERING"],
    "RECOVERING": ["RESOLVED"],
    "RESOLVED": ["CLOSED"],
    "CLOSED": [],
}

# action -> (label, statuses where it is allowed, status it moves the incident to)
ACTIONS = OrderedDict([
    ("INVESTIGATE", ("Start Investigation", ["OPEN"], "INVESTIGATING")),
    ("COLLECT_EVIDENCE", ("Collect Evidence", ["INVESTIGATING", "CONTAINED"], None)),
    ("IDENTIFY_SOURCE", ("Identify Source", ["INVESTIGATING", "CONTAINED"], None)),
    ("BLOCK_IP", ("Simulate IP Block", ["INVESTIGATING", "CONTAINED"], "CONTAINED")),
    ("DISABLE_ACCOUNT", ("Simulate Account Disable", ["INVESTIGATING", "CONTAINED"], "CONTAINED")),
    ("BLOCK_URL", ("Simulate URL Block", ["INVESTIGATING", "CONTAINED"], "CONTAINED")),
    ("QUARANTINE_FILE", ("Simulate File Quarantine", ["INVESTIGATING", "CONTAINED"], "CONTAINED")),
    ("RECOVER", ("Recover", ["CONTAINED"], "RECOVERING")),
    ("RESOLVE", ("Resolve Incident", ["RECOVERING"], "RESOLVED")),
])
ACTION_LABELS = {key: value[0] for key, value in ACTIONS.items()}

TIMELINE_LABELS = {
    "INVESTIGATE": "Investigation started", "COLLECT_EVIDENCE": "Evidence collected",
    "IDENTIFY_SOURCE": "Threat source identified", "BLOCK_IP": "Containment simulated: IP blocked",
    "DISABLE_ACCOUNT": "Containment simulated: account disabled",
    "BLOCK_URL": "Containment simulated: URL blocked",
    "QUARANTINE_FILE": "Containment simulated: file quarantined",
    "RECOVER": "Recovery started", "RESOLVE": "Incident resolved",
}


class ValidationError(ValueError):
    def __init__(self, errors):
        super().__init__("Validation failed")
        self.errors = errors


class PermissionDenied(Exception):
    pass


# ----------------------------------------------------------------- incidents
def _clean(value, max_len):
    return (value or "").strip()[:max_len]


def create_incident(data, creator, when=None):
    """Create an incident from one of the predefined scenarios, with generated fictional evidence."""
    errors = {}
    scenario_key = (data.get("type") or "").strip()
    if scenario_key not in SCENARIOS:
        errors["type"] = "Choose a valid incident type."
    scenario = SCENARIOS.get(scenario_key, {})
    title = _clean(data.get("title"), 200) or scenario.get("title", "")
    if len(title) < 5:
        errors["title"] = "Title must be at least 5 characters."
    severity = (data.get("severity") or "MEDIUM").upper()
    if severity not in SEVERITIES:
        errors["severity"] = "Invalid severity."
    if errors:
        raise ValidationError(errors)

    user = _clean(data.get("affected_user"), 100) or scenario["affected_user"]
    ip = _clean(data.get("source_ip"), 45) or scenario["source_ip"]
    asset = _clean(data.get("affected_asset"), 255) or scenario["affected_asset"]
    incident = Incident(
        incident_number="TMP-" + uuid.uuid4().hex[:20], title=title,
        type=scenario_key, description=_clean(data.get("description"), 5000) or scenario["description"],
        severity=severity, expected_severity=scenario["expected_severity"],
        risk_score=compute_risk_score(scenario_key), status="OPEN",
        affected_user=user, source_ip=ip, affected_asset=asset, created_at=when or utcnow())
    assigned = data.get("assigned_to")
    if assigned not in (None, "", 0, "0"):
        from models import User
        analyst = db.session.get(User, int(assigned)) if str(assigned).isdigit() else None
        if analyst is None or analyst.role != "analyst":
            raise ValidationError({"assigned_to": "Assigned user must be an analyst."})
        incident.assigned_to = analyst.id
    db.session.add(incident)
    db.session.flush()
    incident.incident_number = f"INC-{incident.created_at.year}-{incident.id:04d}"
    for item in generate_evidence(scenario_key, user, ip, asset):
        db.session.add(Evidence(incident_id=incident.id, created_at=incident.created_at, **item))
    log_activity("INCIDENT_CREATED", f"{incident.incident_number} created ({scenario_key})",
                 user_id=creator.id if creator else None, commit=False)
    db.session.commit()
    return incident


def update_incident(incident, data, user):
    """Admins may edit all fields; analysts may only advance the status."""
    if not user.is_admin:
        if set(data) - {"status"}:
            raise PermissionDenied("Analysts can only update the incident status.")
        if incident.assigned_to not in (None, user.id):
            raise PermissionDenied("This incident is assigned to another analyst.")
    if user.is_admin:
        if "title" in data:
            title = _clean(data["title"], 200)
            if len(title) < 5:
                raise ValidationError({"title": "Title must be at least 5 characters."})
            incident.title = title
        if "description" in data:
            incident.description = _clean(data["description"], 5000)
        if "severity" in data:
            if str(data["severity"]).upper() not in SEVERITIES:
                raise ValidationError({"severity": "Invalid severity."})
            incident.severity = str(data["severity"]).upper()
        if "assigned_to" in data:
            from models import User
            value = data["assigned_to"]
            if value in (None, "", 0, "0"):
                incident.assigned_to = None
            else:
                analyst = db.session.get(User, int(value)) if str(value).isdigit() else None
                if analyst is None or analyst.role != "analyst":
                    raise ValidationError({"assigned_to": "Assigned user must be an analyst."})
                incident.assigned_to = analyst.id
    if data.get("status") and data["status"] != incident.status:
        change_status(incident, str(data["status"]).upper(), user, commit=False)
    log_activity("INCIDENT_UPDATED", f"{incident.incident_number} updated", user_id=user.id, commit=False)
    db.session.commit()
    return incident


def change_status(incident, new_status, user, commit=True, when=None):
    if new_status not in STATUSES:
        raise ValidationError({"status": "Unknown status."})
    if new_status not in ALLOWED_TRANSITIONS[incident.status]:
        raise ValueError(f"Invalid transition: {incident.status} -> {new_status}.")
    incident.status = new_status
    if new_status == "RESOLVED":
        incident.resolved_at = when or utcnow()
        db.session.flush()
        save_score(incident)
    log_activity("STATUS_CHANGED", f"{incident.incident_number} -> {new_status}",
                 user_id=user.id, commit=False)
    if commit:
        db.session.commit()


def query_incidents(args):
    query = Incident.query
    if args.get("severity"):
        query = query.filter(Incident.severity == args["severity"].upper())
    if args.get("type"):
        query = query.filter(Incident.type == args["type"])
    if args.get("status"):
        query = query.filter(Incident.status == args["status"].upper())
    term = (args.get("q") or "").strip()
    if term:
        like = f"%{term}%"  # parameterised by SQLAlchemy -> safe from SQL injection
        query = query.filter(or_(Incident.title.like(like), Incident.incident_number.like(like),
                                 Incident.affected_user.like(like)))
    return query.order_by(Incident.created_at.desc(), Incident.id.desc())


# ------------------------------------------------------- response actions
def can_act(user, incident):
    return user.role == "analyst" and incident.assigned_to in (None, user.id)


def available_actions(user, incident):
    """Return {action_type: bool} for rendering enabled/disabled buttons."""
    if not can_act(user, incident):
        return {key: False for key in ACTIONS}
    done = {a.action_type for a in incident.actions}
    return {key: (incident.status in rule[1] and key not in done) for key, rule in ACTIONS.items()}


def _simulate(action_type, incident):
    ip, usr, asset = incident.source_ip, incident.affected_user, incident.affected_asset
    text = {
        "INVESTIGATE": ("Opened the investigation.", "Investigation started. Incident status set to INVESTIGATING."),
        "COLLECT_EVIDENCE": ("Collected simulated logs.", f"SIMULATED: {len(incident.evidence)} evidence item(s) collected and preserved."),
        "IDENTIFY_SOURCE": ("Traced the source of the activity.", f"SIMULATED: source identified as IP {ip} / user {usr}."),
        "BLOCK_IP": (f"Blocked IP {ip}.", f"SIMULATED: IP {ip} marked as blocked. No real firewall was modified."),
        "DISABLE_ACCOUNT": (f"Disabled account {usr}.", f"SIMULATED: account '{usr}' marked as disabled inside CyberGuard only."),
        "BLOCK_URL": (f"Blocked URL {asset}.", f"SIMULATED: URL {asset} marked as blocked. No real proxy was changed."),
        "QUARANTINE_FILE": (f"Quarantined {asset}.", f"SIMULATED: file '{asset}' marked as quarantined. No real file was touched."),
        "RECOVER": ("Started recovery.", "SIMULATED: credentials reset, systems restored from clean baseline, monitoring increased."),
        "RESOLVE": ("Closed out the incident.", "Incident marked as RESOLVED and the simulation score was calculated."),
    }
    return text[action_type]


def perform_action(incident, user, action_type, when=None):
    if action_type not in ACTIONS:
        raise ValidationError({"action_type": "Unknown action."})
    if user.role != "analyst":
        raise PermissionDenied("Only security analysts can perform response actions.")
    if incident.assigned_to not in (None, user.id):
        raise PermissionDenied("This incident is assigned to another analyst.")
    label, allowed_statuses, next_status = ACTIONS[action_type]
    if incident.status not in allowed_statuses:
        raise ValueError(f"'{label}' is not allowed while the incident is {incident.status}.")
    if any(a.action_type == action_type for a in incident.actions):
        raise ValueError(f"'{label}' was already performed for this incident.")

    if incident.assigned_to is None:
        incident.assigned_to = user.id  # claim the incident
    description, result = _simulate(action_type, incident)
    action = ResponseAction(incident_id=incident.id, performed_by=user.id, action_type=action_type,
                            description=description, result=result, created_at=when or utcnow())
    db.session.add(action)
    db.session.flush()
    db.session.refresh(incident)
    if next_status and next_status != incident.status:
        change_status(incident, next_status, user, commit=False, when=when)
    log_activity("RESPONSE_ACTION", f"{incident.incident_number}: {action_type}", user_id=user.id, commit=False)
    db.session.commit()
    return action


# ------------------------------------------------------------ investigation
def save_investigation(incident, user, data, when=None):
    if user.role != "analyst":
        raise PermissionDenied("Only security analysts can record investigations.")
    if incident.assigned_to not in (None, user.id):
        raise PermissionDenied("This incident is assigned to another analyst.")
    if incident.status in ("OPEN", "CLOSED"):
        raise ValueError("Start the investigation first." if incident.status == "OPEN"
                         else "Closed incidents cannot be changed.")
    errors = {}
    summary = _clean(data.get("summary"), 5000)
    indicators = _clean(data.get("indicators"), 5000)
    threat_type = (data.get("threat_type") or "").strip()
    severity = (data.get("severity") or "").strip().upper()
    if len(summary) < 10:
        errors["summary"] = "Summary must be at least 10 characters."
    if not parse_indicators(indicators):
        errors["indicators"] = "List at least one indicator."
    if threat_type not in THREAT_TYPES:
        errors["threat_type"] = "Choose a threat type."
    if severity not in SEVERITIES:
        errors["severity"] = "Choose a severity."
    if errors:
        raise ValidationError(errors)

    inv = incident.investigation
    if inv is None:
        inv = Investigation(incident_id=incident.id, analyst_id=user.id, created_at=when or utcnow())
        db.session.add(inv)
    inv.summary, inv.indicators, inv.threat_type, inv.severity = summary, indicators, threat_type, severity
    inv.root_cause = _clean(data.get("root_cause"), 5000)
    inv.recommendation = _clean(data.get("recommendation"), 5000)
    inv.updated_at = when or utcnow()
    # The analyst's classification becomes the incident's severity; risk is re-scored by rule.
    incident.severity = severity
    incident.risk_score = compute_risk_score(incident.type, len(parse_indicators(indicators)))
    if incident.assigned_to is None:
        incident.assigned_to = user.id
    db.session.flush()
    db.session.refresh(incident)
    if incident.status in ("RESOLVED",):
        save_score(incident)
    log_activity("INVESTIGATION_SAVED", f"{incident.incident_number} findings recorded", user_id=user.id, commit=False)
    db.session.commit()
    return inv


# ------------------------------------------------- timeline / workflow / state
def build_timeline(incident):
    events = [{"time": incident.created_at, "label": "Incident detected",
               "detail": f"Security alert raised: {incident.title}", "kind": "alert"}]
    for action in incident.actions:
        kind = "contain" if action.action_type in CONTAINMENT_ACTIONS else "action"
        events.append({"time": action.created_at, "label": TIMELINE_LABELS[action.action_type],
                       "detail": action.result, "kind": kind})
    inv = incident.investigation
    if inv:
        events.append({"time": inv.updated_at, "label": "Threat identified",
                       "detail": f"Analyst classified as {THREAT_TYPES.get(inv.threat_type, inv.threat_type)} / {inv.severity}",
                       "kind": "finding"})
    if incident.report:
        events.append({"time": incident.report.created_at, "label": "Final report created",
                       "detail": f"Report #{incident.report.id}", "kind": "report"})
    events.sort(key=lambda e: e["time"])
    for e in events:
        e["time_display"] = e["time"].strftime("%H:%M")
        e["time"] = e["time"].isoformat()
    return events


def workflow_steps(incident):
    """The 12-step training workflow shown on the incident page."""
    done_actions = {a.action_type for a in incident.actions}
    idx = STATUSES.index(incident.status)
    flags = [
        ("Incident Generated", True), ("Security Alert", True),
        ("Investigation", idx >= 1), ("Evidence Collection", "COLLECT_EVIDENCE" in done_actions),
        ("Threat Identification", incident.investigation is not None),
        ("Severity Classification", incident.investigation is not None),
        ("Response Decision", bool(done_actions & CONTAINMENT_ACTIONS)),
        ("Simulated Containment", idx >= 2), ("Simulated Recovery", idx >= 3),
        ("Incident Resolution", idx >= 4), ("Final Report", incident.report is not None),
        ("Score", incident.score is not None),
    ]
    steps, current_set = [], False
    for label, done in flags:
        state = "done" if done else ("current" if not current_set else "todo")
        current_set = current_set or not done
        steps.append({"label": label, "state": state})
    return steps


def simulation_state(incident):
    """What the fictional environment looks like after the analyst's simulated actions."""
    done = {a.action_type for a in incident.actions}
    return [
        ("Source IP " + (incident.source_ip or "n/a"), "BLOCKED (simulated)" if "BLOCK_IP" in done else "Not blocked", "BLOCK_IP" in done),
        ("Account " + (incident.affected_user or "n/a"), "DISABLED (simulated)" if "DISABLE_ACCOUNT" in done else "Active", "DISABLE_ACCOUNT" in done),
        ("URL / Asset " + (incident.affected_asset or "n/a"), "BLOCKED (simulated)" if "BLOCK_URL" in done else "Not blocked", "BLOCK_URL" in done),
        ("File / Asset", "QUARANTINED (simulated)" if "QUARANTINE_FILE" in done else "Not quarantined", "QUARANTINE_FILE" in done),
    ]


# ---------------------------------------------------------------- dashboard
def dashboard_stats(user=None):
    incidents = Incident.query.all()
    by_status = Counter(i.status for i in incidents)
    by_severity = Counter(i.severity for i in incidents)
    by_type = Counter(i.type for i in incidents)

    today = utcnow().date()
    days = [today - timedelta(days=n) for n in range(13, -1, -1)]
    per_day = Counter(i.created_at.date() for i in incidents)

    score_query = SimulationScore.query
    if user is not None and not user.is_admin:
        score_query = score_query.filter_by(user_id=user.id)
    scores = [s.total_score for s in score_query.all()]
    return {
        "total": len(incidents),
        "open": by_status["OPEN"], "investigating": by_status["INVESTIGATING"],
        "resolved": by_status["RESOLVED"] + by_status["CLOSED"],
        "critical": by_severity["CRITICAL"], "high": by_severity["HIGH"],
        "medium": by_severity["MEDIUM"], "low": by_severity["LOW"],
        "average_score": round(sum(scores) / len(scores), 1) if scores else 0,
        "by_severity": {s: by_severity[s] for s in SEVERITIES},
        "by_type": {THREAT_TYPES[k]: by_type[k] for k in THREAT_TYPES},
        "by_status": {s: by_status[s] for s in STATUSES},
        "over_time": {"labels": [d.strftime("%d %b") for d in days], "values": [per_day[d] for d in days]},
    }
