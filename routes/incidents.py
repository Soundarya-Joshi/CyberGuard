from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from models import Incident, SimulationScore, User, db, log_activity
from routes import admin_required, any_user
from services.evidence_generator import SCENARIOS, THREAT_TYPES
from services.incident_engine import (ACTION_LABELS, STATUSES, ValidationError, available_actions,
                                      build_timeline, create_incident, query_incidents,
                                      simulation_state, update_incident, workflow_steps)
from services.scoring_engine import SEVERITIES, score_breakdown

incidents_bp = Blueprint("incidents", __name__)


def _analysts():
    return User.query.filter_by(role="analyst", is_active=True).order_by(User.name).all()


@incidents_bp.route("/incidents")
@any_user
def incident_list():
    incidents = query_incidents(request.args).limit(500).all()
    return render_template("incidents.html", incidents=incidents, filters=request.args)


@incidents_bp.route("/incidents/<int:incident_id>")
@any_user
def incident_detail(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    score = incident.score
    breakdown = score_breakdown(score, incident) if score else None
    return render_template(
        "incident_detail.html", incident=incident, timeline=build_timeline(incident),
        steps=workflow_steps(incident), sim_state=simulation_state(incident),
        actions=available_actions(current_user, incident), action_labels=ACTION_LABELS,
        score=score, breakdown=breakdown)


@incidents_bp.route("/evidence/<int:incident_id>")
@any_user
def evidence_view(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    return render_template("evidence.html", incident=incident,
                           items=[(e, e.parsed()) for e in incident.evidence])


@incidents_bp.route("/incidents/new", methods=["GET", "POST"])
@admin_required
def incident_new():
    if request.method == "POST":
        try:
            incident = create_incident(request.form, current_user)
        except ValidationError as exc:
            for message in exc.errors.values():
                flash(message, "danger")
            return render_template("incident_form.html", incident=None, form=request.form,
                                   analysts=_analysts(), scenarios=SCENARIOS), 400
        flash(f"Incident {incident.incident_number} created with simulated evidence.", "success")
        return redirect(url_for("incidents.incident_detail", incident_id=incident.id))
    return render_template("incident_form.html", incident=None, form={}, analysts=_analysts(), scenarios=SCENARIOS)


@incidents_bp.route("/incidents/<int:incident_id>/edit", methods=["GET", "POST"])
@admin_required
def incident_edit(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    if request.method == "POST":
        data = {k: request.form.get(k) for k in ("title", "description", "severity", "assigned_to")}
        try:
            update_incident(incident, data, current_user)
        except ValidationError as exc:
            for message in exc.errors.values():
                flash(message, "danger")
            return render_template("incident_form.html", incident=incident, form=request.form,
                                   analysts=_analysts(), scenarios=SCENARIOS), 400
        flash("Incident updated.", "success")
        return redirect(url_for("incidents.incident_detail", incident_id=incident.id))
    return render_template("incident_form.html", incident=incident, form={}, analysts=_analysts(), scenarios=SCENARIOS)


@incidents_bp.route("/incidents/<int:incident_id>/delete", methods=["POST"])
@admin_required
def incident_delete(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    number = incident.incident_number
    db.session.delete(incident)
    log_activity("INCIDENT_DELETED", f"{number} deleted", commit=False)
    db.session.commit()
    flash(f"Incident {number} deleted.", "info")
    return redirect(url_for("incidents.incident_list"))
