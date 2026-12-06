from . import db, utcnow


class ResponseAction(db.Model):
    __tablename__ = "response_actions"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    performed_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    action_type = db.Column(db.String(30), nullable=False)
    description = db.Column(db.Text)
    result = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User")

    def to_dict(self):
        return {"id": self.id, "incident_id": self.incident_id, "performed_by": self.performed_by,
                "analyst": self.user.name if self.user else None, "action_type": self.action_type,
                "description": self.description, "result": self.result,
                "created_at": self.created_at.isoformat()}
