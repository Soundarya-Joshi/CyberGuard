# CyberGuard - Cybersecurity Incident Response Simulation Tool

## 1. Project description
CyberGuard is a web-based **training simulator**. A security analyst receives a simulated alert, reviews
simulated evidence, identifies the threat, classifies severity, performs **simulated** containment and
recovery, resolves the incident, writes a final report (HTML + PDF) and receives a score out of 100.

> **Safety:** CyberGuard performs no real attacks and touches no real systems. "Block IP", "Disable account",
> "Quarantine file" and "Block URL" only change rows in the application's own database. All users, IPs
> (reserved documentation ranges), domains (`.invalid`) and the "malware" are fictional.

## 2. Features
- Registration, login, logout, password hashing, sessions, role-based access (Admin / Security Analyst)
- Dashboard with 9 statistics and 4 Chart.js charts
- 6 scenarios: brute force, phishing, file integrity, suspicious network activity, unauthorized access, malware
- Evidence viewer, investigation form, severity classification, rule-based risk score
- Incident lifecycle `OPEN -> INVESTIGATING -> CONTAINED -> RECOVERING -> RESOLVED -> CLOSED` (invalid jumps are rejected)
- 12-step workflow tracker, incident timeline, simulated-environment state panel
- Scoring engine (100 points, weights configurable), final report in HTML and PDF (ReportLab)
- Admin: create/edit/delete incidents, manage users, view activity logs
- REST API, security activity log, 403/404/500 pages

## 3. Technology stack
Python 3 + Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF (CSRF), SQLite (default) or MySQL (PyMySQL), ReportLab,
python-dotenv, Bootstrap 5 and Chart.js (loaded from the jsDelivr CDN - **internet access needed in the browser**).

## 4. Architecture
```
Browser (Bootstrap, JS fetch) -> Flask routes/blueprints -> services (business logic) -> SQLAlchemy models -> SQLite / MySQL
```
- `routes/` handle HTTP, authorization and rendering only.
- `services/` hold the logic: lifecycle rules, simulated actions, scoring, report/PDF, evidence generation.
- `models/` define the 8 tables.

## 5. Folder structure
```
CyberGuard/
  app.py  config.py  seed.py  schema.sql  requirements.txt  .env.example  README.md
  models/    user, incident (+SimulationScore), evidence, investigation, response_action, report, activity_log
  routes/    auth, dashboard, incidents, investigation, reports, users, api (+ role decorators in __init__)
  services/  incident_engine, scoring_engine, report_generator, evidence_generator
  templates/ base, login, register, dashboard, incidents, incident_detail, incident_form, evidence,
             investigation, reports, report_detail, report_form, users, logs, profile, errors/
  static/    css/style.css, js/app.js, js/dashboard.js, images/logo.svg
  tests/     conftest.py, test_auth.py, test_incidents.py, test_api.py
```

## 6. Prerequisites (Windows)
1. **Python 3.10+** from python.org. Tick **"Add python.exe to PATH"** in the installer. Check: `python --version`
2. **Nothing else is required** - the app uses SQLite by default (built into Python).
3. *Optional:* **MySQL Server 8** if you want to run on MySQL (see "Using MySQL instead" below).

## 7. Setup - exact commands
Open Command Prompt in the extracted `CyberGuard` folder:
```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```
PowerShell users: if `activate` is blocked run `Set-ExecutionPolicy -Scope Process RemoteSigned` first.

**Edit `.env`** (never commit it). Open it with `notepad .env` and set:
```
SECRET_KEY=paste-a-long-random-value
DATABASE_URL=sqlite:///cyberguard.db
```
Generate a key with `python -c "import secrets; print(secrets.token_hex(32))"`.
The SQLite database file is created automatically at `instance\cyberguard.db`. No database creation step is needed.

### Using MySQL instead (optional)
1. Install MySQL Server 8 and create the database: `CREATE DATABASE cyberguard CHARACTER SET utf8mb4;`
2. In `.env` replace the DATABASE_URL line with:
   `DATABASE_URL=mysql+pymysql://root:YOUR_PASSWORD@localhost/cyberguard`
   (if the password contains `@`, `:` or `/`, URL-encode it, e.g. `@` becomes `%40`)
3. Run `python seed.py` and `python app.py` as usual. Nothing else changes.

**Initialise and seed** (tables are created automatically; `schema.sql` is an optional manual alternative):
```bat
python seed.py
```
Use `python seed.py --reset` to wipe and reload the demo data.

**Run:**
```bat
python app.py
```
Open **http://127.0.0.1:5000**

## 8. Demo credentials (dummy, local only)
| Role | Email | Password |
|---|---|---|
| Admin | admin@cyberguard.local | Admin@12345 |
| Analyst | analyst1@cyberguard.local | Analyst@12345 |
| Analyst | analyst2@cyberguard.local | Analyst@12345 |

Seed data: 9 incidents in different stages (all six scenarios, evidence for each), investigations,
response actions, two completed reports with scores (100 and 88), and sample activity logs.

## 9. Demo walkthrough for the examination
Sign in as `analyst1` -> open incident **INC-...-0004 (Suspicious network activity)** (open, unassigned)
-> **Start Investigation** -> **Collect Evidence** -> **Evidence** page -> **Investigation form**
(threat type, severity, indicators) -> **Simulate IP Block** -> **Recover** -> **Resolve Incident**
(score appears) -> **Write final report** -> **Download PDF report**. Sign in as admin to see users, logs and all reports.

## 10. Scoring model (educational - not a production SOC risk engine)
| Component | Points | Rule |
|---|---|---|
| Threat identification | 20 | Selected threat type equals the scenario type |
| Severity | 10 | Equals expected severity (half marks if one level off) |
| Evidence analysis | 15 | Indicators/summary mention the scenario's key evidence keywords |
| Containment | 20 | A correct containment action for the scenario (half marks for a wrong one) |
| Recovery | 15 | Recover action performed |
| Report | 20 | Six report sections each filled in properly |

Weights: `SCORING_WEIGHTS` in `config.py`. Risk score bands: 0-25 LOW, 26-50 MEDIUM, 51-75 HIGH, 76-100 CRITICAL
(base risk of the scenario + 4 per indicator, rule-based).

## 11. API documentation
Same session login as the UI. For POST/PUT/DELETE send the header `X-CSRFToken` with the value from `GET /api/csrf-token`
(`/api/login` itself is exempt). Errors are JSON `{"error": "..."}` with 400 (validation), 401, 403, 404, 409 (invalid state).

| Method | Endpoint | Role | Purpose |
|---|---|---|---|
| POST | /api/login | public | `{"email","password"}` |
| POST | /api/logout | any | |
| GET | /api/csrf-token | public | CSRF token for writes |
| GET | /api/incidents?q=&severity=&type=&status= | any | List/filter |
| GET | /api/incidents/<id> | any | Detail + investigation + actions + score |
| POST | /api/incidents | admin | `{"type":"BRUTE_FORCE", "title":..., "severity":...}` (evidence auto-generated) |
| PUT | /api/incidents/<id> | admin (all fields), analyst (status only) | Update / advance status |
| DELETE | /api/incidents/<id> | admin | |
| GET | /api/incidents/<id>/evidence | any | |
| POST | /api/incidents/<id>/investigation | analyst | summary, indicators, threat_type, severity, root_cause, recommendation |
| GET | /api/incidents/<id>/timeline | any | |
| POST | /api/incidents/<id>/response | analyst | `{"action_type":"BLOCK_IP"}` |
| POST | /api/incidents/<id>/report | analyst | six report text fields |
| GET | /api/incidents/<id>/score | any | Live score breakdown |
| GET | /api/dashboard/stats | any | |
| GET | /api/reports/<id> | any | |

Action types: `INVESTIGATE, COLLECT_EVIDENCE, IDENTIFY_SOURCE, BLOCK_IP, DISABLE_ACCOUNT, BLOCK_URL, QUARANTINE_FILE, RECOVER, RESOLVE`.
Incident types: `BRUTE_FORCE, PHISHING, FILE_INTEGRITY, NETWORK_ACTIVITY, UNAUTHORIZED_ACCESS, MALWARE`.

## 12. Security features (talking points for the viva)
- Passwords hashed with Werkzeug (salted); hashes never returned by any page or API
- Server-side role checks on every route (`routes/__init__.py`); denied attempts are logged
- CSRF protection on all forms and API writes (Flask-WTF)
- SQL injection prevented by SQLAlchemy parameterised queries (including the search box)
- Output escaping by Jinja2 autoescape; strict Content-Security-Policy (no inline scripts), X-Frame-Options, nosniff
- HttpOnly + SameSite session cookies, 2-hour session lifetime, open-redirect-safe `next` handling
- Login lockout after 5 failed attempts in 5 minutes, generic login error (no user enumeration)
- Input validation on every form/API; invalid lifecycle transitions rejected
- Secrets only from environment (`.env`, git-ignored); friendly error pages with no stack traces
- Security activity log (logins, failures, access denied, status changes, actions)
- Known limitation: lockout counters are in memory (reset on restart, per process); fine for a single-process demo

## 13. Testing
```bat
python -m pytest -q
```
24 tests run against an in-memory SQLite database: registration, login, unauthorized admin access,
incident creation/retrieval, evidence, response actions, status rules, scoring, report + PDF generation, dashboard stats.

## 14. Troubleshooting
| Problem | Fix |
|---|---|
| Using the wrong database | Check the `DATABASE_URL` line in `.env` (SQLite is the default if it is missing) |
| (MySQL only) `Access denied for user` | Wrong password in `DATABASE_URL` (URL-encode special characters) |
| `Unknown database 'cyberguard'` | Run `CREATE DATABASE cyberguard;` |
| `Can't connect to MySQL server` | Start the MySQL80 service (Windows `services.msc`) |
| `cryptography` / `caching_sha2_password` error | `pip install cryptography` (already in requirements.txt) |
| Charts/styles missing | Browser needs internet for the Bootstrap/Chart.js CDN |
| "Security check failed" | Form expired; reload the page and resubmit |
| "Too many failed attempts" | Wait 5 minutes or restart the app |
| Port 5000 in use | Close the other program or change the port at the bottom of `app.py` |

## 15. Future enhancements
Timed scenarios, difficulty levels, instructor-authored scenarios, MITRE ATT&CK tagging, email notifications,
persistent (database/Redis) login throttling, exportable class-wide score sheets, Docker deployment.
