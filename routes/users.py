from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from models import ActivityLog, SimulationScore, User, db, log_activity
from routes import admin_required, any_user
from routes.auth import validate_password, validate_registration

users_bp = Blueprint("users", __name__)


@users_bp.route("/users", methods=["GET", "POST"])
@admin_required
def user_list():
    if request.method == "POST":  # admin creates a user (any role)
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        role = request.form.get("role", "analyst")
        errors = validate_registration(name, email, request.form.get("password", ""))
        if role not in ("admin", "analyst"):
            errors.append("Invalid role.")
        if not errors and User.query.filter_by(email=email).first():
            errors.append("That email is already registered.")
        if errors:
            for message in errors:
                flash(message, "danger")
        else:
            user = User(name=name, email=email, role=role)
            user.set_password(request.form["password"])
            db.session.add(user)
            log_activity("USER_CREATED", f"Admin created {email} ({role})", commit=False)
            db.session.commit()
            flash(f"User {email} created.", "success")
        return redirect(url_for("users.user_list"))
    return render_template("users.html", users=User.query.order_by(User.id).all())


@users_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
def user_toggle(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "warning")
    else:
        user.is_active = not user.is_active
        log_activity("USER_TOGGLED", f"{user.email} active={user.is_active}", commit=False)
        db.session.commit()
        flash(f"{user.email} is now {'active' if user.is_active else 'deactivated'}.", "success")
    return redirect(url_for("users.user_list"))


@users_bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def user_role(user_id):
    user = db.get_or_404(User, user_id)
    role = request.form.get("role")
    if user.id == current_user.id or role not in ("admin", "analyst"):
        flash("Role change not allowed.", "warning")
    else:
        user.role = role
        log_activity("USER_ROLE_CHANGED", f"{user.email} -> {role}", commit=False)
        db.session.commit()
        flash("Role updated.", "success")
    return redirect(url_for("users.user_list"))


@users_bp.route("/logs")
@admin_required
def activity_logs():
    logs = ActivityLog.query.order_by(ActivityLog.created_at.desc(), ActivityLog.id.desc()).limit(300).all()
    return render_template("logs.html", logs=logs)


@users_bp.route("/profile", methods=["GET", "POST"])
@any_user
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        new_password = request.form.get("new_password", "")
        errors = []
        if not 2 <= len(name) <= 100:
            errors.append("Name must be 2-100 characters.")
        if new_password:
            if not current_user.check_password(request.form.get("current_password", "")):
                errors.append("Current password is incorrect.")
            problem = validate_password(new_password)
            if problem:
                errors.append(problem)
        if errors:
            for message in errors:
                flash(message, "danger")
        else:
            current_user.name = name
            if new_password:
                current_user.set_password(new_password)
            log_activity("PROFILE_UPDATED", "Profile updated" + (" (password changed)" if new_password else ""), commit=False)
            db.session.commit()
            flash("Profile updated.", "success")
        return redirect(url_for("users.profile"))
    scores = SimulationScore.query.filter_by(user_id=current_user.id).order_by(SimulationScore.created_at.desc()).all()
    return render_template("profile.html", scores=scores)
