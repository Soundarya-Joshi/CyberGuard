from conftest import PASSWORD, login
from models import User


def test_registration_creates_hashed_analyst(client, app):
    response = client.post("/register", data={"name": "New Person", "email": "new@test.local", "password": PASSWORD,
                                              "confirm_password": PASSWORD})
    assert response.status_code == 302
    user = User.query.filter_by(email="new@test.local").first()
    assert user.role == "analyst"
    assert user.password_hash != PASSWORD and PASSWORD not in user.password_hash


def test_registration_rejects_weak_password(client):
    response = client.post("/register", data={"name": "X Y", "email": "weak@test.local", "password": "short",
                                              "confirm_password": "short"})
    assert response.status_code == 400
    assert User.query.filter_by(email="weak@test.local").first() is None


def test_login_and_logout_web(client):
    assert client.post("/login", data={"email": "ann@test.local", "password": PASSWORD}).status_code == 302
    assert client.get("/dashboard").status_code == 200
    assert client.post("/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302  # redirected to login again


def test_login_wrong_password_is_generic(client):
    response = client.post("/api/login", json={"email": "ann@test.local", "password": "wrong"})
    assert response.status_code == 401
    assert "password_hash" not in response.get_data(as_text=True)


def test_login_response_never_contains_password_hash(client):
    body = login(client, "ann@test.local").get_data(as_text=True)
    assert "password_hash" not in body and "pbkdf2" not in body and "scrypt" not in body


def test_unauthorized_admin_access(client):
    assert client.get("/users").status_code == 302          # anonymous -> login page
    login(client, "ann@test.local")
    assert client.get("/users").status_code == 403          # analyst blocked from admin page
    assert client.get("/logs").status_code == 403
    assert client.post("/api/incidents", json={"type": "BRUTE_FORCE"}).status_code == 403


def test_api_requires_authentication(client):
    assert client.get("/api/incidents").status_code == 401


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        client.post("/api/login", json={"email": "ben@test.local", "password": "bad"})
    response = client.post("/api/login", json={"email": "ben@test.local", "password": PASSWORD})
    assert response.status_code == 401  # locked even with the right password


def test_error_pages(client):
    assert client.get("/nope").status_code == 404
