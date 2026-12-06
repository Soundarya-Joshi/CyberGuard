from flask import Blueprint, redirect, render_template, url_for
from flask_login import current_user

from models import Incident, SimulationScore
from routes import any_user
from services.incident_engine import dashboard_stats

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def index():
    return redirect(url_for("dashboard.dashboard" if current_user.is_authenticated else "auth.login"))


@dashboard_bp.route("/dashboard")
@any_user
def dashboard():
    recent = Incident.query.order_by(Incident.created_at.desc()).limit(6).all()
    scores = SimulationScore.query.order_by(SimulationScore.created_at.desc())
    if not current_user.is_admin:
        scores = scores.filter_by(user_id=current_user.id)
    return render_template("dashboard.html", stats=dashboard_stats(current_user), recent=recent,
                           scores=scores.limit(5).all())
