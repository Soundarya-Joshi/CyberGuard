from datetime import datetime, timezone

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()


def utcnow():
    """Naive UTC timestamp (stored the same way in MySQL and SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


from .user import User  # noqa: E402,F401
from .incident import Incident, SimulationScore  # noqa: E402,F401
from .evidence import Evidence  # noqa: E402,F401
from .investigation import Investigation  # noqa: E402,F401
from .response_action import ResponseAction  # noqa: E402,F401
from .report import IncidentReport  # noqa: E402,F401
from .activity_log import ActivityLog, log_activity  # noqa: E402,F401
