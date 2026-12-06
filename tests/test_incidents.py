from conftest import login, make_incident
from models import Incident, db


def test_admin_creates_incident_with_evidence(admin):
    incident = make_incident(admin)
    assert incident["incident_number"].startswith("INC-") and incident["status"] == "OPEN"
    evidence = admin.get(f"/api/incidents/{incident['id']}/evidence").get_json()
    assert len(evidence) >= 2 and evidence[0]["data"]["columns"][0] == "Timestamp"


def test_all_six_scenarios_have_evidence(admin):
    for scenario in ["BRUTE_FORCE", "PHISHING", "FILE_INTEGRITY", "NETWORK_ACTIVITY", "UNAUTHORIZED_ACCESS", "MALWARE"]:
        incident = make_incident(admin, scenario)
        assert admin.get(f"/api/incidents/{incident['id']}/evidence").get_json()


def test_incident_validation(admin):
    assert admin.post("/api/incidents", json={"type": "NOPE"}).status_code == 400


def test_incident_retrieval_and_filters(admin):
    make_incident(admin, "BRUTE_FORCE")
    make_incident(admin, "MALWARE")
    assert len(admin.get("/api/incidents").get_json()) == 2
    assert len(admin.get("/api/incidents?type=MALWARE").get_json()) == 1
    assert len(admin.get("/api/incidents?q=%27%20OR%201%3D1--").get_json()) == 0  # SQL-injection-looking text is harmless
    assert admin.get("/api/incidents/9999").status_code == 404


def test_response_action_and_status_flow(admin, client):
    incident_id = make_incident(admin)["id"]
    client.post("/api/logout")
    login(client, "ann@test.local")
    # cannot skip steps
    assert client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "RECOVER"}).status_code == 409
    r = client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "INVESTIGATE"})
    assert r.status_code == 201 and r.get_json()["status"] == "INVESTIGATING"
    r = client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "BLOCK_IP"})
    assert "SIMULATED" in r.get_json()["message"] and r.get_json()["status"] == "CONTAINED"
    assert client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "BLOCK_IP"}).status_code == 409


def test_admin_cannot_perform_response(admin):
    incident_id = make_incident(admin)["id"]
    assert admin.post(f"/api/incidents/{incident_id}/response", json={"action_type": "INVESTIGATE"}).status_code == 403


def test_other_analyst_cannot_act_on_assigned_incident(admin, client):
    incident_id = make_incident(admin)["id"]
    client.post("/api/logout")
    login(client, "ann@test.local")
    client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "INVESTIGATE"})
    client.post("/api/logout")
    login(client, "ben@test.local")
    assert client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "COLLECT_EVIDENCE"}).status_code == 403


def test_status_update_rules(admin):
    incident_id = make_incident(admin)["id"]
    assert admin.put(f"/api/incidents/{incident_id}", json={"status": "RESOLVED"}).status_code == 409  # invalid jump
    assert admin.put(f"/api/incidents/{incident_id}", json={"status": "INVESTIGATING"}).status_code == 200
    assert admin.put(f"/api/incidents/{incident_id}", json={"title": "Renamed incident title"}).get_json()["title"] == "Renamed incident title"


def test_delete_incident(admin, app):
    incident_id = make_incident(admin)["id"]
    assert admin.delete(f"/api/incidents/{incident_id}").status_code == 200
    assert db.session.get(Incident, incident_id) is None


def test_web_pages_render(admin):
    incident_id = make_incident(admin)["id"]
    for url in ["/dashboard", "/incidents", f"/incidents/{incident_id}", f"/evidence/{incident_id}",
                f"/investigation/{incident_id}", "/reports", "/users", "/logs", "/profile", "/incidents/new",
                f"/incidents/{incident_id}/edit"]:
        assert admin.get(url).status_code == 200, url
