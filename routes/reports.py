from flask import Blueprint, Response, flash, redirect, render_template, request, url_for
from flask_login import current_user

from models import Incident, IncidentReport, db
from routes import analyst_required, any_user
from services.report_generator import (REPORT_SECTIONS, build_pdf, prefill_report, save_report)
from services.incident_engine import PermissionDenied, ValidationError

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/reports")
@any_user
def report_list():
    reports = IncidentReport.query.order_by(IncidentReport.created_at.desc()).all()
    return render_template("reports.html", reports=reports)


@reports_bp.route("/reports/<int:report_id>")
@any_user
def report_detail(report_id):
    report = db.get_or_404(IncidentReport, report_id)
    return render_template("report_detail.html", report=report, incident=report.incident, sections=REPORT_SECTIONS)


@reports_bp.route("/reports/<int:report_id>/pdf")
@any_user
def report_pdf(report_id):
    report = db.get_or_404(IncidentReport, report_id)
    filename = f"{report.incident.incident_number}-report.pdf"
    return Response(build_pdf(report), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@reports_bp.route("/reports/new/<int:incident_id>", methods=["GET", "POST"])
@analyst_required
def report_form(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    form = incident.report.to_dict() if incident.report else prefill_report(incident)
    status_code = 200
    if request.method == "POST":
        form = request.form
        try:
            report = save_report(incident, current_user, form)
            flash("Final report saved. Your score was updated.", "success")
            return redirect(url_for("reports.report_detail", report_id=report.id))
        except ValidationError as exc:
            for message in exc.errors.values():
                flash(message, "danger")
            status_code = 400
        except (ValueError, PermissionDenied) as exc:
            flash(str(exc), "danger")
            status_code = 409
    return render_template("report_form.html", incident=incident, form=form, sections=REPORT_SECTIONS), status_code
