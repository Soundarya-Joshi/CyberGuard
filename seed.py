"""Create tables and load FICTIONAL demo data.  Usage:  python seed.py   (or: python seed.py --reset)"""
import sys
from datetime import timedelta

from app import create_app
from models import ActivityLog, User, db, utcnow
from services.evidence_generator import SCENARIOS
from services.incident_engine import create_incident, perform_action, save_investigation
from services.report_generator import prefill_report, save_report

# Dummy demo credentials (documented in README.md). Change them if you ever deploy this anywhere.
DEMO_USERS = [
    ("CyberGuard Admin", "admin@cyberguard.local", "admin", "Admin@12345"),
    ("Alice Analyst", "analyst1@cyberguard.local", "analyst", "Analyst@12345"),
    ("Bob Analyst", "analyst2@cyberguard.local", "analyst", "Analyst@12345"),
]

GOOD = {
    "BRUTE_FORCE": ("Five failed VPN logins in 8 seconds from one internal IP, followed by a success - consistent with a brute-force attack.",
                    "Multiple failed authentication attempts\nRepeated attempts from the same IP\nSuccess right after failures\nMFA not enabled",
                    "Weak password and no MFA or lockout on the VPN portal.", "Block the IP, reset the password, enable MFA and lockout."),
    "PHISHING": ("User received a spoofed helpdesk email with an urgent message and submitted credentials on a fake domain.",
                 "Spoofed sender domain\nUrgent language in email\nSuspicious link to look-alike domain\nCredential submission in proxy log",
                 "Email filtering did not stop the spoofed message; security training overdue.", "Block the URL, reset credentials, run phishing awareness training."),
    "FILE_INTEGRITY": ("payroll.xlsx hash no longer matches the baseline; modified at 02:14 outside business hours.",
                       "SHA-256 hash mismatch against baseline\nFile modified outside business hours\nChanged by a service account",
                       "Service account used outside its normal schedule.", "Quarantine the file, restore the baseline copy, review the service account."),
    "NETWORK_ACTIVITY": ("Workstation made regular unusual outbound connections to an unknown external host on port 4444 at night.",
                         "Unusual outbound connections\nUncommon port 4444\nBeacon-like regular interval\nOff-hours external traffic",
                         "A suspicious updater process opened the connection.", "Block the external IP and re-image the workstation."),
    "UNAUTHORIZED_ACCESS": ("Intern account was denied access to restricted finance and HR resources several times.",
                            "Access denied to restricted resource\nRole lacks permission\nRepeated unauthorized attempts by intern account",
                            "Account tried resources outside its role; no approval on file.", "Disable the account while the manager reviews permissions."),
    "MALWARE": ("Endpoint security flagged an unsigned suspicious executable with persistence and beacon behaviour (fictional).",
                "Suspicious unsigned executable\nDetection name SIM.Trojan.Demo\nKnown bad hash\nPersistence entry created\nBeacon to external domain",
                "User ran an executable downloaded from an untrusted source.", "Quarantine the file, remove persistence, scan the host."),
}

# (scenario, title override, user, ip, analyst index or None, days ago, stage)
STAGES = ["new", "investigating", "investigated", "contained", "recovering", "resolved", "reported"]
INCIDENTS = [
    ("BRUTE_FORCE", None, None, None, 0, 6, "reported", True),
    ("PHISHING", None, None, None, 1, 5, "reported", False),   # weaker answers -> lower score
    ("FILE_INTEGRITY", None, None, None, 0, 4, "contained", True),
    ("NETWORK_ACTIVITY", None, None, None, None, 3, "new", True),
    ("UNAUTHORIZED_ACCESS", None, None, None, 1, 2, "investigated", True),
    ("MALWARE", None, None, None, 0, 2, "recovering", True),
    ("BRUTE_FORCE", "Credential stuffing burst against webmail", "s.omar", "192.168.1.88", None, 1, "new", True),
    ("PHISHING", "Second phishing email reported by finance", "l.chen", "10.0.4.91", 0, 0, "investigating", True),
    ("UNAUTHORIZED_ACCESS", "Contractor opened admin console without approval", "contractor.t", "10.0.9.14", 1, 7, "resolved", True),
]


def stage_at_least(stage, target):
    return STAGES.index(stage) >= STAGES.index(target)


def play(incident, analyst, base, stage, good):
    key = incident.type
    at = lambda minutes: base + timedelta(minutes=minutes)
    if stage_at_least(stage, "investigating"):
        perform_action(incident, analyst, "INVESTIGATE", when=at(1))
        perform_action(incident, analyst, "COLLECT_EVIDENCE", when=at(5))
    if stage_at_least(stage, "investigated"):
        summary, indicators, cause, rec = GOOD[key]
        data = {"summary": summary, "indicators": indicators, "threat_type": key,
                "severity": SCENARIOS[key]["expected_severity"], "root_cause": cause, "recommendation": rec}
        if not good:  # a weaker analyst: fewer indicators, severity one level off
            data.update(indicators="Suspicious email", severity="MEDIUM", summary="Looks like a phishing email, user clicked it.")
        save_investigation(incident, analyst, data, when=at(10))
        perform_action(incident, analyst, "IDENTIFY_SOURCE", when=at(12))
    if stage_at_least(stage, "contained"):
        for action in SCENARIOS[key]["containment"][:1] if not good else SCENARIOS[key]["containment"]:
            perform_action(incident, analyst, action, when=at(15))
    if stage_at_least(stage, "recovering"):
        perform_action(incident, analyst, "RECOVER", when=at(25))
    if stage_at_least(stage, "resolved"):
        perform_action(incident, analyst, "RESOLVE", when=at(35))
    if stage_at_least(stage, "reported"):
        report = prefill_report(incident)
        if not good:
            report["root_cause"] = "User clicked the link."
        save_report(incident, analyst, report, when=at(45))


def seed(reset=False):
    app = create_app()
    with app.app_context():
        if reset:
            db.drop_all()
            db.create_all()
        if User.query.first():
            print("Database already has data. Run 'python seed.py --reset' to wipe and re-seed.")
            return
        users = []
        for name, email, role, password in DEMO_USERS:
            user = User(name=name, email=email, role=role)
            user.set_password(password)
            db.session.add(user)
            users.append(user)
        db.session.commit()
        admin, analysts = users[0], users[1:]

        for key, title, user, ip, analyst_idx, days, stage, good in INCIDENTS:
            base = utcnow() - timedelta(days=days, hours=1)
            data = {"type": key, "title": title or SCENARIOS[key]["title"], "affected_user": user, "source_ip": ip}
            if title:
                data["description"] = SCENARIOS[key]["description"]
            incident = create_incident(data, admin, when=base)
            if analyst_idx is not None:
                incident.assigned_to = analysts[analyst_idx].id
                db.session.commit()
                play(incident, analysts[analyst_idx], base, stage, good)

        now = utcnow()
        for offset, user, action, text in [(30, admin, "LOGIN_SUCCESS", "admin signed in"), (20, analysts[0], "LOGIN_SUCCESS", "analyst1 signed in"),
                                           (10, None, "LOGIN_FAILED", "Failed login for unknown@example.test")]:
            db.session.add(ActivityLog(user_id=user.id if user else None, action=action, description=text,
                                       ip_address="127.0.0.1", created_at=now - timedelta(minutes=offset)))
        db.session.commit()
        print("Seed complete. Users: admin@cyberguard.local / Admin@12345, analyst1@cyberguard.local and "
              "analyst2@cyberguard.local / Analyst@12345")


if __name__ == "__main__":
    seed(reset="--reset" in sys.argv)
