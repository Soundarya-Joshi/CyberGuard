"""CyberGuard - Cybersecurity Incident Response Simulation Tool (educational use only)."""
import os

from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError

from config import Config
from models import csrf, db, login_manager
from services.evidence_generator import SCENARIOS, THREAT_TYPES
from services.incident_engine import ACTION_LABELS, STATUSES
from services.scoring_engine import SEVERITIES


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        raise RuntimeError("DATABASE_URL is not set. Copy .env.example to .env and fill in your MySQL details.")
    if not app.config.get("TESTING") and not app.config.get("SECRET_KEY_FROM_ENV"):
        print("WARNING: SECRET_KEY is not set in .env - using a temporary random key (sessions reset on restart).")

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"

    from routes.api import api_bp
    from routes.auth import auth_bp
    from routes.dashboard import dashboard_bp
    from routes.incidents import incidents_bp
    from routes.investigation import investigation_bp
    from routes.reports import reports_bp
    from routes.users import users_bp
    for blueprint in (auth_bp, dashboard_bp, incidents_bp, investigation_bp, reports_bp, users_bp, api_bp):
        app.register_blueprint(blueprint)

    @app.context_processor
    def inject_constants():
        return {"THREAT_TYPES": THREAT_TYPES, "SEVERITIES": SEVERITIES, "STATUSES": STATUSES,
                "ACTION_LABELS": ACTION_LABELS, "SCENARIOS": SCENARIOS}

    @app.template_filter("dt")
    def format_datetime(value, fmt="%Y-%m-%d %H:%M"):
        return value.strftime(fmt) if value else "-"

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; "
            "font-src 'self' https://cdn.jsdelivr.net; frame-ancestors 'none'")
        return response

    def error_response(code, title, message):
        if request.path.startswith("/api/"):
            return jsonify(error=message), code
        return render_template(f"errors/{code}.html" if code in (403, 404, 500) else "errors/error.html",
                               code=code, title=title, message=message), code

    @app.errorhandler(403)
    def forbidden(_):
        return error_response(403, "Access denied", "You do not have permission to open this page.")

    @app.errorhandler(404)
    def not_found(_):
        return error_response(404, "Page not found", "The page or record you asked for does not exist.")

    @app.errorhandler(CSRFError)
    def csrf_failed(_):
        return error_response(400, "Security check failed", "Your form expired or was invalid. Reload the page and try again.")

    @app.errorhandler(500)
    def server_error(_):
        db.session.rollback()
        return error_response(500, "Something went wrong", "An unexpected error occurred. Details were not shown for security reasons.")

    with app.app_context():
        try:
            import models  # noqa: F401  (registers all tables)
            db.create_all()  # automatic table creation
        except Exception as exc:  # database not reachable
            print(f"\nCould not connect to the database: {exc.__class__.__name__}\n"
                  "If you use MySQL: check that it is running, the 'cyberguard' database exists and DATABASE_URL in .env is correct.\n")
            if not app.config.get("TESTING"):
                raise
    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
