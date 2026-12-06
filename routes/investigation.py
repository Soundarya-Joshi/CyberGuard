from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user

from models import Incident, db
from routes import analyst_required, any_user
from services.evidence_generator import THREAT_TYPES
from services.incident_engine import PermissionDenied, ValidationError, can_act, save_investigation
from services.scoring_engine import RISK_BANDS, SEVERITIES

investigation_bp = Blueprint("investigation", __name__)


@investigation_bp.route("/investigation/<int:incident_id>", methods=["GET", "POST"])
@any_user
def investigation(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    form = {}
    status_code = 200
    if request.method == "POST":
        if not current_user.role == "analyst":
            flash("Only analysts can record findings.", "danger")
            return redirect(url_for("incidents.incident_detail", incident_id=incident.id))
        form = request.form
        try:
            save_investigation(incident, current_user, form)
            flash("Investigation findings saved. Severity classification updated.", "success")
            return redirect(url_for("incidents.incident_detail", incident_id=incident.id))
        except ValidationError as exc:
            for message in exc.errors.values():
                flash(message, "danger")
            status_code = 400
        except (ValueError, PermissionDenied) as exc:
            flash(str(exc), "danger")
            status_code = 409
    elif incident.investigation:
        inv = incident.investigation
        form = {"summary": inv.summary, "indicators": inv.indicators, "threat_type": inv.threat_type,
                "severity": inv.severity, "root_cause": inv.root_cause, "recommendation": inv.recommendation}
    return render_template("investigation.html", incident=incident, form=form,
                           items=[(e, e.parsed()) for e in incident.evidence],
                           can_edit=can_act(current_user, incident) and incident.status not in ("OPEN", "CLOSED"),
                           threat_types=THREAT_TYPES, severities=SEVERITIES, risk_bands=RISK_BANDS), status_code
