import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from config import TestConfig  # noqa: E402
from models import User, db  # noqa: E402

PASSWORD = "Passw0rd!x"


@pytest.fixture()
def app():
    from routes.auth import _failed_attempts
    _failed_attempts.clear()  # lockout state is in-memory; reset between tests
    application = create_app(TestConfig)
    with application.app_context():
        db.create_all()
        for name, email, role in [("Admin", "admin@test.local", "admin"), ("Ann", "ann@test.local", "analyst"),
                                  ("Ben", "ben@test.local", "analyst")]:
            user = User(name=name, email=email, role=role)
            user.set_password(PASSWORD)
            db.session.add(user)
        db.session.commit()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client, email):
    response = client.post("/api/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.get_json()
    return response


@pytest.fixture()
def admin(client):
    login(client, "admin@test.local")
    return client


@pytest.fixture()
def analyst(client):
    login(client, "ann@test.local")
    return client


def make_incident(client, scenario="BRUTE_FORCE"):
    response = client.post("/api/incidents", json={"type": scenario})
    assert response.status_code == 201, response.get_json()
    return response.get_json()
