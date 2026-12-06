from flask import has_request_context, request
from flask_login import current_user

from . import db, utcnow


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User")


def log_activity(action, description="", user_id=None, commit=True):
    """Security activity logging. NEVER pass passwords or secrets in `description`."""
    if user_id is None and has_request_context() and current_user.is_authenticated:
        user_id = current_user.id
    ip = request.remote_addr if has_request_context() else None
    db.session.add(ActivityLog(user_id=user_id, action=action, description=description[:1000], ip_address=ip))
    if commit:
        db.session.commit()
