"""Shared route helpers: role-based access control decorators."""
from functools import wraps

from flask import abort, jsonify, request
from flask_login import current_user

from models import log_activity, login_manager


def _is_api():
    return request.path.startswith("/api/")


@login_manager.unauthorized_handler
def _unauthorized():
    if _is_api():
        return jsonify(error="Authentication required."), 401
    from flask import flash, redirect, url_for
    flash("Please sign in to continue.", "warning")
    return redirect(url_for("auth.login", next=request.path))


def roles_required(*roles):
    """Allow only logged-in users whose role is in `roles` (server-side authorization)."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                log_activity("ACCESS_DENIED", f"{request.method} {request.path} (role={current_user.role})")
                if _is_api():
                    return jsonify(error="You do not have permission for this action."), 403
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


admin_required = roles_required("admin")
analyst_required = roles_required("analyst")
any_user = roles_required("admin", "analyst")
