"""Scenario definitions and FICTIONAL evidence generation.

Everything here is made up: IPs come from reserved documentation ranges (RFC 5737),
domains use the reserved ".invalid"/".example" TLDs, and the "malware" is just a text
label. Nothing in this project touches real systems.
"""
import json

SCENARIOS = {
    "BRUTE_FORCE": {
        "label": "Brute-Force Login Attempt",
        "title": "Repeated failed logins against employee account",
        "description": "Multiple failed authentication attempts were detected against a simulated "
                       "employee account from a single internal IP address in a few seconds.",
        "expected_severity": "HIGH", "base_risk": 55,
        "affected_user": "j.doe", "source_ip": "192.168.1.25", "affected_asset": "Employee VPN portal (simulated)",
        "key_indicators": ["failed", "repeated", "same ip", "multiple", "authentication", "brute"],
        "containment": ["BLOCK_IP", "DISABLE_ACCOUNT"],
    },
    "PHISHING": {
        "label": "Phishing Incident",
        "title": "Employee clicked a suspicious email link",
        "description": "A simulated employee received an email that imitates an IT helpdesk and "
                       "clicked a link to a fake password-reset page.",
        "expected_severity": "HIGH", "base_risk": 60,
        "affected_user": "a.khan", "source_ip": "10.0.4.77",
        "affected_asset": "hxxp://login-portal-verify.example.invalid/reset",
        "key_indicators": ["spoof", "suspicious", "link", "domain", "urgent", "email", "credential"],
        "containment": ["BLOCK_URL", "DISABLE_ACCOUNT"],
    },
    "FILE_INTEGRITY": {
        "label": "File Integrity Incident",
        "title": "Monitored file hash differs from baseline",
        "description": "A monitored simulated file has a different SHA-256 hash than its original baseline.",
        "expected_severity": "MEDIUM", "base_risk": 40,
        "affected_user": "finance.svc", "source_ip": "10.0.2.15", "affected_asset": "payroll.xlsx",
        "key_indicators": ["hash", "modified", "baseline", "mismatch", "integrity", "tamper", "changed"],
        "containment": ["QUARANTINE_FILE"],
    },
    "NETWORK_ACTIVITY": {
        "label": "Suspicious Network Activity",
        "title": "Unusual outbound connections from workstation",
        "description": "Simulated network logs contain unusual outbound connection activity to an "
                       "unknown external host on an uncommon port outside business hours.",
        "expected_severity": "HIGH", "base_risk": 62,
        "affected_user": "m.silva", "source_ip": "10.0.5.23", "affected_asset": "Workstation WS-0523 (simulated)",
        "key_indicators": ["outbound", "unusual", "port", "external", "beacon", "off-hours", "unknown"],
        "containment": ["BLOCK_IP"],
    },
    "UNAUTHORIZED_ACCESS": {
        "label": "Unauthorized Access",
        "title": "Intern account attempted to open restricted resource",
        "description": "A simulated user attempted to access a restricted resource that is outside "
                       "their role permissions.",
        "expected_severity": "MEDIUM", "base_risk": 45,
        "affected_user": "intern.k", "source_ip": "10.0.7.42", "affected_asset": "/finance/executive-reports (simulated)",
        "key_indicators": ["denied", "restricted", "privilege", "role", "permission", "unauthorized", "intern"],
        "containment": ["DISABLE_ACCOUNT"],
    },
    "MALWARE": {
        "label": "Malware Detection Simulation",
        "title": "Security tool flagged a suspicious executable",
        "description": "A simulated endpoint security system reports a suspicious executable. "
                       "The 'malware' is entirely fictional; no real malicious file exists.",
        "expected_severity": "CRITICAL", "base_risk": 80,
        "affected_user": "r.patel", "source_ip": "10.0.6.31", "affected_asset": "invoice_viewer_SIM.exe",
        "key_indicators": ["executable", "suspicious", "detection", "hash", "persistence", "beacon", "unsigned"],
        "containment": ["QUARANTINE_FILE"],
    },
}

THREAT_TYPES = {key: value["label"] for key, value in SCENARIOS.items()}

EVIDENCE_TYPES = ["Authentication Log", "Network Log", "File Integrity", "User Information",
                  "System Event", "Email Information", "Access Log"]


def _table(columns, rows):
    return {"columns": columns, "rows": rows}


def _fields(**kwargs):
    return {"fields": {key.replace("_", " ").title(): value for key, value in kwargs.items()}}


def generate_evidence(scenario_key, affected_user, source_ip, affected_asset):
    """Return a list of evidence dicts (data already JSON-encoded) for the given scenario."""
    user, ip, asset = affected_user or "unknown", source_ip or "0.0.0.0", affected_asset or "n/a"
    items = []

    def add(evidence_type, title, description, data):
        items.append({"evidence_type": evidence_type, "title": title,
                      "description": description + " (FICTIONAL TRAINING DATA)",
                      "data": json.dumps(data)})

    if scenario_key == "BRUTE_FORCE":
        add("Authentication Log", "VPN authentication log", "Login attempts recorded by the simulated VPN portal.",
            _table(["Timestamp", "Username", "Status", "IP Address"],
                   [["10:40:01", user, "FAILED", ip], ["10:40:03", user, "FAILED", ip],
                    ["10:40:05", user, "FAILED", ip], ["10:40:07", user, "FAILED", ip],
                    ["10:40:09", user, "FAILED", ip], ["10:40:12", user, "SUCCESS", ip]]))
        add("User Information", "Account profile", "Directory information for the targeted account.",
            _fields(account=user, department="Accounting", mfa_enabled="No", last_password_change="212 days ago",
                    account_status="ACTIVE"))
        add("System Event", "Lockout policy event", "Policy engine notes.",
            _table(["Time", "Event", "Detail"], [["10:40:12", "LOCKOUT_THRESHOLD", "Threshold of 5 failures not enforced on VPN"]]))
    elif scenario_key == "PHISHING":
        add("Email Information", "Reported email headers", "Email reported by the employee to the helpdesk.",
            _fields(**{"from": "it-support@helpdesk-notice.example.invalid", "to": f"{user}@corp.example",
                       "subject": "URGENT: Your password expires in 1 hour", "reply_to": "no-reply@mail-relay.example.invalid",
                       "link": asset, "attachment": "None", "spf_result": "FAIL"}))
        add("Access Log", "Web proxy log", "Proxy entries for the employee workstation.",
            _table(["Time", "User", "URL", "Action"],
                   [["09:12:44", user, asset, "ALLOWED"], ["09:13:02", user, asset + "/submit", "ALLOWED (POST)"]]))
        add("User Information", "Account profile", "Directory information for the affected user.",
            _fields(account=user, department="Marketing", mfa_enabled="No", security_training="Overdue"))
    elif scenario_key == "FILE_INTEGRITY":
        add("File Integrity", "Integrity monitor result", "Baseline comparison for a monitored file.",
            _fields(file=asset, path="D:\\Shares\\Finance\\payroll.xlsx", original_sha_256="SIMULATED_HASH_A",
                    current_sha_256="SIMULATED_HASH_B", status="MODIFIED", last_modified_by=user,
                    last_modified="02:14:31 (outside business hours)"))
        add("System Event", "File server events", "File server audit entries.",
            _table(["Time", "Event", "Detail"],
                   [["02:14:30", "FILE_OPEN", f"{asset} opened by {user}"], ["02:14:31", "FILE_WRITE", f"{asset} written (12 KB changed)"],
                    ["02:14:33", "SESSION_END", f"Remote session from {ip} closed"]]))
    elif scenario_key == "NETWORK_ACTIVITY":
        add("Network Log", "Firewall connection log", "Outbound connections from the workstation.",
            _table(["Time", "Source", "Destination", "Port", "Bytes Out"],
                   [["01:02:10", ip, "203.0.113.50", "4444", "2,048"], ["01:07:10", ip, "203.0.113.50", "4444", "2,051"],
                    ["01:12:11", ip, "203.0.113.50", "4444", "2,047"], ["01:17:10", ip, "203.0.113.50", "4444", "2,049"],
                    ["09:30:00", ip, "198.51.100.10", "443", "15,200"]]))
        add("System Event", "Endpoint process list", "Processes with network activity.",
            _table(["Time", "Process", "Detail"], [["01:02:09", "updater_tmp.exe (SIMULATED)", "Opened outbound socket"]]))
        add("User Information", "Workstation owner", "Asset database entry.",
            _fields(account=user, asset=asset, department="Sales", working_hours="09:00-17:30"))
    elif scenario_key == "UNAUTHORIZED_ACCESS":
        add("Access Log", "Document portal access log", "Access decisions made by the simulated portal.",
            _table(["Time", "User", "Resource", "Decision"],
                   [["14:20:01", user, asset, "DENIED"], ["14:20:09", user, asset, "DENIED"],
                    ["14:21:30", user, "/hr/salary-bands", "DENIED"], ["14:22:05", user, "/public/handbook", "ALLOWED"]]))
        add("User Information", "Account permissions", "Role assignments for the account.",
            _fields(account=user, role="Intern", allowed_resources="/public/*", manager_approval="None on file"))
    elif scenario_key == "MALWARE":
        add("System Event", "Endpoint security alert", "Alert from the SIMULATED endpoint security product.",
            _fields(detection_name="SIM.Trojan.Demo (fictional)", file=asset, sha_256="SIMULATED_MALWARE_HASH_001",
                    signed="No", path=f"C:\\Users\\{user}\\Downloads\\{asset}", action_taken="Alert only"))
        add("System Event", "Behaviour observations", "Behaviour recorded by the sandbox simulation.",
            _table(["Time", "Behaviour", "Detail"],
                   [["11:03:02", "PERSISTENCE", "Created startup entry (simulated)"], ["11:03:05", "NETWORK", "Beacon to c2.example.invalid (simulated)"]]))
        add("Network Log", "DNS requests", "DNS queries from the workstation.",
            _table(["Time", "Source", "Query", "Result"], [["11:03:05", ip, "c2.example.invalid", "203.0.113.77"]]))
    return items
