from . import db, utcnow


class IncidentReport(db.Model):
    __tablename__ = "incident_reports"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"),
                            nullable=False, unique=True)  # one report per incident
    investigation_summary = db.Column(db.Text)
    evidence_summary = db.Column(db.Text)
    threat_identification = db.Column(db.Text)
    root_cause = db.Column(db.Text)
    containment_action = db.Column(db.Text)
    recovery_action = db.Column(db.Text)
    final_status = db.Column(db.String(20))
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    author = db.relationship("User")

    TEXT_FIELDS = ("investigation_summary", "evidence_summary", "threat_identification",
                   "root_cause", "containment_action", "recovery_action")

    def to_dict(self):
        data = {f: getattr(self, f) for f in self.TEXT_FIELDS}
        data.update({"id": self.id, "incident_id": self.incident_id, "final_status": self.final_status,
                     "analyst_name": self.author.name if self.author else None,
                     "created_at": self.created_at.isoformat()})
        return data
