-- CyberGuard schema (MySQL 8). OPTIONAL: the app creates these tables automatically on first start.
-- Generated from the SQLAlchemy models, so it always matches them.
CREATE DATABASE IF NOT EXISTS cyberguard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE cyberguard;

CREATE TABLE users (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	name VARCHAR(100) NOT NULL, 
	email VARCHAR(150) NOT NULL, 
	password_hash VARCHAR(255) NOT NULL, 
	`role` VARCHAR(20) NOT NULL, 
	is_active BOOL NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_email ON users (email);

CREATE TABLE incidents (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_number VARCHAR(30) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	type VARCHAR(40) NOT NULL, 
	description TEXT NOT NULL, 
	severity VARCHAR(10) NOT NULL, 
	risk_score INTEGER NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	assigned_to INTEGER, 
	created_at DATETIME NOT NULL, 
	resolved_at DATETIME, 
	affected_user VARCHAR(100), 
	source_ip VARCHAR(45), 
	affected_asset VARCHAR(255), 
	expected_severity VARCHAR(10) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (incident_number), 
	FOREIGN KEY(assigned_to) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX ix_incidents_severity ON incidents (severity);
CREATE INDEX ix_incidents_status ON incidents (status);
CREATE INDEX ix_incidents_type ON incidents (type);

CREATE TABLE evidence (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_id INTEGER NOT NULL, 
	evidence_type VARCHAR(40) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	description TEXT, 
	data TEXT NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE
);

CREATE INDEX ix_evidence_incident_id ON evidence (incident_id);

CREATE TABLE investigations (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_id INTEGER NOT NULL, 
	analyst_id INTEGER NOT NULL, 
	summary TEXT NOT NULL, 
	indicators TEXT NOT NULL, 
	threat_type VARCHAR(40) NOT NULL, 
	severity VARCHAR(10) NOT NULL, 
	root_cause TEXT, 
	recommendation TEXT, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE, 
	FOREIGN KEY(analyst_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX ix_investigations_incident_id ON investigations (incident_id);

CREATE TABLE response_actions (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_id INTEGER NOT NULL, 
	performed_by INTEGER NOT NULL, 
	action_type VARCHAR(30) NOT NULL, 
	description TEXT, 
	result TEXT, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE, 
	FOREIGN KEY(performed_by) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX ix_response_actions_incident_id ON response_actions (incident_id);

CREATE TABLE incident_reports (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_id INTEGER NOT NULL, 
	investigation_summary TEXT, 
	evidence_summary TEXT, 
	threat_identification TEXT, 
	root_cause TEXT, 
	containment_action TEXT, 
	recovery_action TEXT, 
	final_status VARCHAR(20), 
	created_by INTEGER NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (incident_id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE, 
	FOREIGN KEY(created_by) REFERENCES users (id) ON DELETE CASCADE
);


CREATE TABLE activity_logs (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	user_id INTEGER, 
	action VARCHAR(50) NOT NULL, 
	description TEXT, 
	ip_address VARCHAR(45), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
);


CREATE TABLE simulation_scores (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	incident_id INTEGER NOT NULL, 
	user_id INTEGER NOT NULL, 
	threat_score INTEGER NOT NULL, 
	severity_score INTEGER NOT NULL, 
	evidence_score INTEGER NOT NULL, 
	containment_score INTEGER NOT NULL, 
	recovery_score INTEGER NOT NULL, 
	report_score INTEGER NOT NULL, 
	total_score INTEGER NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE, 
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);

