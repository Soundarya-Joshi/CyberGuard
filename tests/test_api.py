from conftest import login, make_incident

GOOD = {"summary": "Repeated failed logins from the same IP indicate a brute force attack.",
        "indicators": "Multiple failed authentication attempts\nRepeated attempts from the same IP",
        "threat_type": "BRUTE_FORCE", "severity": "HIGH", "root_cause": "No MFA or lockout.",
        "recommendation": "Block IP and disable the account."}


def run_full_workflow(admin, client):
    incident_id = make_incident(admin)["id"]
    client.post("/api/logout")
    login(client, "ann@test.local")
    act = lambda a: client.post(f"/api/incidents/{incident_id}/response", json={"action_type": a})
    assert act("INVESTIGATE").status_code == 201
    assert act("COLLECT_EVIDENCE").status_code == 201
    assert client.post(f"/api/incidents/{incident_id}/investigation", json=GOOD).status_code == 201
    assert act("BLOCK_IP").status_code == 201
    assert act("RECOVER").status_code == 201
    assert act("RESOLVE").status_code == 201
    return incident_id


def test_investigation_validation(admin, client):
    incident_id = make_incident(admin)["id"]
    client.post("/api/logout")
    login(client, "ann@test.local")
    assert client.post(f"/api/incidents/{incident_id}/investigation", json=GOOD).status_code == 409  # not started
    client.post(f"/api/incidents/{incident_id}/response", json={"action_type": "INVESTIGATE"})
    assert client.post(f"/api/incidents/{incident_id}/investigation", json={"summary": "x"}).status_code == 400


def test_full_workflow_score_and_timeline(admin, client):
    incident_id = run_full_workflow(admin, client)
    data = client.get(f"/api/incidents/{incident_id}").get_json()
    assert data["status"] == "RESOLVED" and data["severity"] == "HIGH"
    assert data["score"]["threat_score"] == 20 and data["score"]["containment_score"] == 20
    assert data["score"]["recovery_score"] == 15 and data["score"]["report_score"] == 0
    timeline = client.get(f"/api/incidents/{incident_id}/timeline").get_json()
    assert timeline[0]["label"] == "Incident detected" and timeline[-1]["label"] == "Incident resolved"


def test_report_generation_and_pdf(admin, client):
    incident_id = run_full_workflow(admin, client)
    assert client.get(f"/reports/new/{incident_id}").status_code == 200
    assert client.post(f"/api/incidents/{incident_id}/report", json={}).status_code == 400
    fields = {k: "A sufficiently detailed paragraph for this report section." for k in
              ["investigation_summary", "evidence_summary", "threat_identification", "root_cause",
               "containment_action", "recovery_action"]}
    response = client.post(f"/api/incidents/{incident_id}/report", json=fields)
    assert response.status_code == 201
    report_id = response.get_json()["id"]
    assert client.get(f"/api/reports/{report_id}").get_json()["incident_id"] == incident_id
    assert client.get(f"/reports/{report_id}").status_code == 200
    pdf = client.get(f"/reports/{report_id}/pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF") and pdf.mimetype == "application/pdf"
    assert client.get(f"/api/incidents/{incident_id}").get_json()["score"]["total_score"] >= 90


def test_report_requires_resolved_incident(admin, client):
    incident_id = make_incident(admin)["id"]
    client.post("/api/logout")
    login(client, "ann@test.local")
    assert client.post(f"/api/incidents/{incident_id}/report", json={}).status_code in (400, 409)


def test_dashboard_stats(admin):
    make_incident(admin, "MALWARE")
    stats = admin.get("/api/dashboard/stats").get_json()
    assert stats["total"] == 1 and stats["open"] == 1 and "by_severity" in stats
