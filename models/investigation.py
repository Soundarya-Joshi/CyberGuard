from . import db, utcnow


class Investigation(db.Model):
    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    analyst_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    summary = db.Column(db.Text, nullable=False)
    indicators = db.Column(db.Text, nullable=False)
    threat_type = db.Column(db.String(40), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    root_cause = db.Column(db.Text)
    recommendation = db.Column(db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    analyst = db.relationship("User")

    def to_dict(self):
        return {"id": self.id, "incident_id": self.incident_id, "analyst_id": self.analyst_id,
                "summary": self.summary, "indicators": self.indicators, "threat_type": self.threat_type,
                "severity": self.severity, "root_cause": self.root_cause,
                "recommendation": self.recommendation, "created_at": self.created_at.isoformat(),
                "updated_at": self.updated_at.isoformat()}
