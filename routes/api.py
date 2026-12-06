"""JSON REST API. Uses the same session login as the web UI.

State-changing requests need the CSRF token (GET /api/csrf-token) in the X-CSRFToken header.
"""
from functools import wraps

from flask import Blueprint, jsonify, request
from flask_login import current_user, logout_user
from flask_wtf.csrf import generate_csrf

from models import Incident, IncidentReport, db, log_activity
from models import csrf
from routes import admin_required, analyst_required, any_user
from routes.auth import attempt_login
from services.incident_engine import (PermissionDenied, ValidationError, build_timeline, create_incident,
                                      dashboard_stats, perform_action, query_incidents, save_investigation,
                                      update_incident)
from services.report_generator import save_report
from services.scoring_engine import calculate_score

api_bp = Blueprint("api", __name__, url_prefix="/api")


def json_errors(view):
    """Translate service-layer exceptions into clean JSON error responses."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except ValidationError as exc:
            db.session.rollback()
            return jsonify(error="Validation failed.", details=exc.errors), 400
        except PermissionDenied as exc:
            db.session.rollback()
            return jsonify(error=str(exc)), 403
        except ValueError as exc:  # invalid state / transition
            db.session.rollback()
            return jsonify(error=str(exc)), 409
    return wrapper


def _body():
    return request.get_json(silent=True) or {}


def _incident_or_404(incident_id):
    return db.get_or_404(Incident, incident_id)


@api_bp.route("/csrf-token")
def csrf_token():
    return jsonify(csrf_token=generate_csrf())


@api_bp.route("/login", methods=["POST"])
@csrf.exempt  # login has no session to protect yet
def api_login():
    data = _body()
    user, error = attempt_login(str(data.get("email", "")).strip(), str(data.get("password", "")))
    if not user:
        return jsonify(error=error), 401
    return jsonify(message="Logged in.", user=user.to_dict())


@api_bp.route("/logout", methods=["POST"])
@any_user
def api_logout():
    log_activity("LOGOUT", f"{current_user.email} signed out")
    logout_user()
    return jsonify(message="Logged out.")


@api_bp.route("/incidents")
@any_user
def list_incidents():
    return jsonify([i.to_dict() for i in query_incidents(request.args).limit(500).all()])


@api_bp.route("/incidents/<int:incident_id>")
@any_user
def get_incident(incident_id):
    incident = _incident_or_404(incident_id)
    data = incident.to_dict()
    data["investigation"] = incident.investigation.to_dict() if incident.investigation else None
    data["actions"] = [a.to_dict() for a in incident.actions]
    data["evidence_count"] = len(incident.evidence)
    data["score"] = incident.score.to_dict() if incident.score else None
    return jsonify(data)


@api_bp.route("/incidents", methods=["POST"])
@admin_required
@json_errors
def api_create_incident():
    incident = create_incident(_body(), current_user)
    return jsonify(incident.to_dict()), 201


@api_bp.route("/incidents/<int:incident_id>", methods=["PUT"])
@any_user
@json_errors
def api_update_incident(incident_id):
    incident = update_incident(_incident_or_404(incident_id), _body(), current_user)
    return jsonify(incident.to_dict())


@api_bp.route("/incidents/<int:incident_id>", methods=["DELETE"])
@admin_required
def api_delete_incident(incident_id):
    incident = _incident_or_404(incident_id)
    log_activity("INCIDENT_DELETED", f"{incident.incident_number} deleted", commit=False)
    db.session.delete(incident)
    db.session.commit()
    return jsonify(message="Incident deleted.")


@api_bp.route("/incidents/<int:incident_id>/evidence")
@any_user
def api_evidence(incident_id):
    return jsonify([e.to_dict() for e in _incident_or_404(incident_id).evidence])


@api_bp.route("/incidents/<int:incident_id>/investigation", methods=["POST"])
@analyst_required
@json_errors
def api_investigation(incident_id):
    inv = save_investigation(_incident_or_404(incident_id), current_user, _body())
    return jsonify(inv.to_dict()), 201


@api_bp.route("/incidents/<int:incident_id>/timeline")
@any_user
def api_timeline(incident_id):
    return jsonify(build_timeline(_incident_or_404(incident_id)))


@api_bp.route("/incidents/<int:incident_id>/response", methods=["POST"])
@analyst_required
@json_errors
def api_response(incident_id):
    incident = _incident_or_404(incident_id)
    action = perform_action(incident, current_user, str(_body().get("action_type", "")).upper())
    return jsonify(action=action.to_dict(), status=incident.status, message=action.result), 201


@api_bp.route("/incidents/<int:incident_id>/report", methods=["POST"])
@analyst_required
@json_errors
def api_create_report(incident_id):
    report = save_report(_incident_or_404(incident_id), current_user, _body())
    return jsonify(report.to_dict()), 201


@api_bp.route("/incidents/<int:incident_id>/score")
@any_user
def api_score(incident_id):
    return jsonify(calculate_score(_incident_or_404(incident_id)))


@api_bp.route("/dashboard/stats")
@any_user
def api_stats():
    return jsonify(dashboard_stats(current_user))


@api_bp.route("/reports/<int:report_id>")
@any_user
def api_report(report_id):
    report = db.get_or_404(IncidentReport, report_id)
    data = report.to_dict()
    data.update({"incident_number": report.incident.incident_number, "incident_type": report.incident.type,
                 "severity": report.incident.severity, "affected_user": report.incident.affected_user,
                 "detection_time": report.incident.created_at.isoformat()})
    return jsonify(data)
