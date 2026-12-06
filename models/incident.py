from . import db, utcnow


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_number = db.Column(db.String(30), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    type = db.Column(db.String(40), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(10), nullable=False, default="MEDIUM", index=True)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(20), nullable=False, default="OPEN", index=True)
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    resolved_at = db.Column(db.DateTime, nullable=True)
    # Simulation details (all fictional)
    affected_user = db.Column(db.String(100))
    source_ip = db.Column(db.String(45))
    affected_asset = db.Column(db.String(255))
    expected_severity = db.Column(db.String(10), nullable=False, default="MEDIUM")  # answer key for scoring

    assignee = db.relationship("User", foreign_keys=[assigned_to])
    evidence = db.relationship("Evidence", backref="incident", cascade="all, delete-orphan",
                               order_by="Evidence.id")
    investigations = db.relationship("Investigation", backref="incident", cascade="all, delete-orphan",
                                     order_by="Investigation.id")
    actions = db.relationship("ResponseAction", backref="incident", cascade="all, delete-orphan",
                              order_by="ResponseAction.created_at, ResponseAction.id")
    report = db.relationship("IncidentReport", backref="incident", uselist=False,
                             cascade="all, delete-orphan")
    scores = db.relationship("SimulationScore", backref="incident", cascade="all, delete-orphan")

    @property
    def investigation(self):
        return self.investigations[-1] if self.investigations else None

    @property
    def score(self):
        return self.scores[-1] if self.scores else None

    def to_dict(self):
        return {
            "id": self.id, "incident_number": self.incident_number, "title": self.title,
            "type": self.type, "description": self.description, "severity": self.severity,
            "risk_score": self.risk_score, "status": self.status, "assigned_to": self.assigned_to,
            "assigned_analyst": self.assignee.name if self.assignee else None,
            "affected_user": self.affected_user, "source_ip": self.source_ip,
            "affected_asset": self.affected_asset,
            "created_at": self.created_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


class SimulationScore(db.Model):
    __tablename__ = "simulation_scores"

    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    threat_score = db.Column(db.Integer, nullable=False, default=0)
    severity_score = db.Column(db.Integer, nullable=False, default=0)
    evidence_score = db.Column(db.Integer, nullable=False, default=0)
    containment_score = db.Column(db.Integer, nullable=False, default=0)
    recovery_score = db.Column(db.Integer, nullable=False, default=0)
    report_score = db.Column(db.Integer, nullable=False, default=0)
    total_score = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User")

    def to_dict(self):
        return {"incident_id": self.incident_id, "user_id": self.user_id,
                "threat_score": self.threat_score, "severity_score": self.severity_score,
                "evidence_score": self.evidence_score, "containment_score": self.containment_score,
                "recovery_score": self.recovery_score, "report_score": self.report_score,
                "total_score": self.total_score}
