"""Application configuration. Secrets come from environment variables / .env (never hardcoded)."""
import os
from datetime import timedelta

from dotenv import load_dotenv
from sqlalchemy.pool import StaticPool

load_dotenv()


class Config:
    # If SECRET_KEY is not set we generate a random one for this run only
    # (sessions are lost on restart). Set a real one in .env.
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
    SECRET_KEY_FROM_ENV = bool(os.environ.get("SECRET_KEY"))
    # Default: SQLite file in the instance/ folder (no database server needed).
    # Set DATABASE_URL in .env to use MySQL instead.
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or "sqlite:///cyberguard.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True, "pool_recycle": 280}

    # Session / cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
    WTF_CSRF_TIME_LIMIT = 7200

    # Simple login lockout (educational brute-force protection)
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 5

    # Scoring model: weights add up to 100. Change them here to re-balance the simulation.
    SCORING_WEIGHTS = {
        "threat": 20,
        "severity": 10,
        "evidence": 15,
        "containment": 20,
        "recovery": 15,
        "report": 20,
    }


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only-secret-key"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }
    WTF_CSRF_ENABLED = False
