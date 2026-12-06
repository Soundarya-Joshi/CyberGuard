import re
from datetime import timedelta
from urllib.parse import urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_user, logout_user

from models import User, db, log_activity, utcnow
from routes import any_user

auth_bp = Blueprint("auth", __name__)

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# Failed attempts per (email, ip): simple in-memory lockout. Fine for a single-process demo.
_failed_attempts = {}


def validate_password(password):
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        return "Password must contain letters and numbers."
    return None


def validate_registration(name, email, password, confirm=None):
    errors = []
    if not 2 <= len(name) <= 100:
        errors.append("Name must be 2-100 characters.")
    if not EMAIL_RE.match(email) or len(email) > 150:
        errors.append("Enter a valid email address.")
    problem = validate_password(password)
    if problem:
        errors.append(problem)
    if confirm is not None and password != confirm:
        errors.append("Passwords do not match.")
    return errors


def attempt_login(email, password):
    """Return (user, error_message). The error is deliberately generic to prevent user enumeration."""
    key = (email.lower(), request.remote_addr)
    count, first = _failed_attempts.get(key, (0, utcnow()))
    window = timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
    if utcnow() - first > window:
        count, first = 0, utcnow()
    if count >= current_app.config["MAX_FAILED_LOGINS"]:
        log_activity("LOGIN_LOCKED", f"Too many failed logins for {email}")
        return None, "Too many failed attempts. Try again in a few minutes."

    user = User.query.filter_by(email=email.lower()).first()
    if user is None or not user.check_password(password) or not user.is_active:
        _failed_attempts[key] = (count + 1, first)
        log_activity("LOGIN_FAILED", f"Failed login for {email}", user_id=user.id if user else None)
        return None, "Invalid email or password."
    _failed_attempts.pop(key, None)
    login_user(user)
    log_activity("LOGIN_SUCCESS", f"{user.email} signed in", user_id=user.id)
    return user, None


def _safe_next(target):
    """Only allow relative redirects (prevents open-redirect attacks)."""
    if target and not urlparse(target).netloc and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("dashboard.dashboard")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard"))
    if request.method == "POST":
        user, error = attempt_login(request.form.get("email", "").strip(), request.form.get("password", ""))
        if user:
            return redirect(_safe_next(request.args.get("next")))
        flash(error, "danger")
    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        errors = validate_registration(name, email, request.form.get("password", ""),
                                       request.form.get("confirm_password", ""))
        if not errors and User.query.filter_by(email=email).first():
            errors.append("That email is already registered.")
        if errors:
            for message in errors:
                flash(message, "danger")
            return render_template("register.html", name=name, email=email), 400
        user = User(name=name, email=email, role="analyst")  # self-registration is always analyst
        user.set_password(request.form["password"])
        db.session.add(user)
        db.session.commit()
        log_activity("USER_REGISTERED", f"{email} registered", user_id=user.id)
        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/logout", methods=["POST"])
@any_user
def logout():
    log_activity("LOGOUT", f"{current_user.email} signed out")
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
