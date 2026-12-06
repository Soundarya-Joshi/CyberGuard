import json

from . import db, utcnow


class Evidence(db.Model):
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_type = db.Column(db.String(40), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    data = db.Column(db.Text, nullable=False)  # JSON: {"columns": [...], "rows": [[...]]} or {"fields": {...}}
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    def parsed(self):
        try:
            return json.loads(self.data)
        except ValueError:
            return {"fields": {"raw": self.data}}

    def to_dict(self):
        return {"id": self.id, "incident_id": self.incident_id, "evidence_type": self.evidence_type,
                "title": self.title, "description": self.description, "data": self.parsed(),
                "created_at": self.created_at.isoformat()}
