-- Additive migration: does not touch the legacy administrator or historical scans.
CREATE TABLE IF NOT EXISTS saas_workspaces (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saas_users (
 id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES saas_workspaces(id),
 email TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('owner','member','viewer')), created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saas_sessions (
 token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES saas_users(id),
 csrf TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_session_expiry ON saas_sessions(expires);
CREATE TABLE IF NOT EXISTS saas_login_failures (
 bucket TEXT PRIMARY KEY, attempts INTEGER NOT NULL, since INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saas_projects (
 workspace_id TEXT NOT NULL REFERENCES saas_workspaces(id), id TEXT NOT NULL,
 name TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS saas_assets (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('web','repository')), environment TEXT NOT NULL CHECK(environment IN ('development','staging','production')),
 locator TEXT NOT NULL, created INTEGER NOT NULL,
 PRIMARY KEY(workspace_id,project_id,id),
 UNIQUE(workspace_id,project_id,kind,environment,locator),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS saas_findings (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, id TEXT NOT NULL,
 tool TEXT NOT NULL, rule_id TEXT NOT NULL, location TEXT NOT NULL, severity TEXT NOT NULL,
 title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reviewing','accepted_risk','resolved_manual')),
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(workspace_id,project_id,id),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE INDEX IF NOT EXISTS saas_findings_project ON saas_findings(workspace_id,project_id,last_seen);

-- GitHub App connections: installation ID is provisioned only by the administrator.
CREATE TABLE IF NOT EXISTS saas_github_connections (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, installation_id INTEGER NOT NULL,
 repository_id INTEGER NOT NULL, full_name TEXT NOT NULL, default_branch TEXT NOT NULL,
 connected INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,repository_id),
 UNIQUE(installation_id,repository_id),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS saas_github_oauth (
 state TEXT PRIMARY KEY, session_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
 project_id TEXT NOT NULL, verifier TEXT, repositories TEXT, expires INTEGER NOT NULL,
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS saas_github_oauth_expiry ON saas_github_oauth(expires);
CREATE INDEX IF NOT EXISTS saas_github_oauth_session ON saas_github_oauth(session_id);
CREATE TABLE IF NOT EXISTS saas_github_events (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, delivery TEXT NOT NULL,
 repository_id INTEGER NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL, commit_sha TEXT NOT NULL,
 received INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,delivery),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE INDEX IF NOT EXISTS saas_github_events_project ON saas_github_events(workspace_id,project_id,received);

-- Explicit authorization and audit run provenance.
CREATE TABLE IF NOT EXISTS saas_authorizations (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, asset_id TEXT NOT NULL,
 challenge TEXT NOT NULL, reference TEXT NOT NULL, verified_at INTEGER NOT NULL DEFAULT 0,
 expires INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,asset_id),
 FOREIGN KEY(workspace_id,project_id,asset_id) REFERENCES saas_assets(workspace_id,project_id,id)
);
CREATE TABLE IF NOT EXISTS saas_reports (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, id TEXT NOT NULL,
 asset_id TEXT, commit_sha TEXT NOT NULL DEFAULT '', modules TEXT NOT NULL,
 provenance TEXT NOT NULL CHECK(provenance IN ('manual','github_event')),
 created INTEGER NOT NULL, created_by TEXT NOT NULL,
 PRIMARY KEY(workspace_id,project_id,id),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS saas_observations (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, finding_id TEXT NOT NULL, report_id TEXT NOT NULL,
 seen INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,finding_id,report_id),
 FOREIGN KEY(workspace_id,project_id,finding_id) REFERENCES saas_findings(workspace_id,project_id,id),
 FOREIGN KEY(workspace_id,project_id,report_id) REFERENCES saas_reports(workspace_id,project_id,id)
);
CREATE TABLE IF NOT EXISTS saas_finding_assignments (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, finding_id TEXT NOT NULL, user_id TEXT NOT NULL,
 PRIMARY KEY(workspace_id,project_id,finding_id),
 FOREIGN KEY(workspace_id,project_id,finding_id) REFERENCES saas_findings(workspace_id,project_id,id)
);
CREATE TABLE IF NOT EXISTS saas_finding_history (
 id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, finding_id TEXT NOT NULL,
 actor_id TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL,
 FOREIGN KEY(workspace_id,project_id,finding_id) REFERENCES saas_findings(workspace_id,project_id,id)
);
CREATE INDEX IF NOT EXISTS saas_reports_project ON saas_reports(workspace_id,project_id,created);
CREATE INDEX IF NOT EXISTS saas_history_finding ON saas_finding_history(workspace_id,project_id,finding_id,created);
CREATE TRIGGER IF NOT EXISTS saas_project_cap BEFORE INSERT ON saas_projects
WHEN (SELECT COUNT(*) FROM saas_projects WHERE workspace_id=NEW.workspace_id)>=100
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE TRIGGER IF NOT EXISTS saas_user_cap BEFORE INSERT ON saas_users
WHEN (SELECT COUNT(*) FROM saas_users WHERE workspace_id=NEW.workspace_id)>=100
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE TRIGGER IF NOT EXISTS saas_asset_cap BEFORE INSERT ON saas_assets
WHEN (SELECT COUNT(*) FROM saas_assets WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id)>=1000
AND NOT EXISTS(SELECT 1 FROM saas_assets WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id AND kind=NEW.kind AND environment=NEW.environment AND locator=NEW.locator)
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE TRIGGER IF NOT EXISTS saas_finding_cap BEFORE INSERT ON saas_findings
WHEN (SELECT COUNT(*) FROM saas_findings WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id)>=20000
AND NOT EXISTS(SELECT 1 FROM saas_findings WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id AND id=NEW.id)
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE TRIGGER IF NOT EXISTS saas_report_cap BEFORE INSERT ON saas_reports
WHEN (SELECT COUNT(*) FROM saas_reports WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id)>=10000
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;

CREATE TABLE IF NOT EXISTS saas_runner_tokens (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
 created_by TEXT NOT NULL, expires INTEGER NOT NULL,
 PRIMARY KEY(workspace_id,project_id),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);

CREATE TABLE IF NOT EXISTS saas_security_agents (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, id TEXT NOT NULL,
 name TEXT NOT NULL, source TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
 expires INTEGER NOT NULL, created INTEGER NOT NULL, last_seen INTEGER, revoked INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(workspace_id,project_id,id),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS saas_security_events (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, agent_id TEXT NOT NULL,
 event_id TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
 observed INTEGER NOT NULL, received INTEGER NOT NULL, summary TEXT NOT NULL, metrics TEXT NOT NULL,
 PRIMARY KEY(workspace_id,project_id,agent_id,event_id),
 FOREIGN KEY(workspace_id,project_id,agent_id) REFERENCES saas_security_agents(workspace_id,project_id,id)
);
CREATE INDEX IF NOT EXISTS saas_security_recent ON saas_security_events(workspace_id,project_id,received);
CREATE TRIGGER IF NOT EXISTS saas_security_agent_cap BEFORE INSERT ON saas_security_agents
WHEN (SELECT COUNT(*) FROM saas_security_agents WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id)>=100
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE TRIGGER IF NOT EXISTS saas_security_event_cap BEFORE INSERT ON saas_security_events
WHEN (SELECT COUNT(*) FROM saas_security_events WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id)>=20000
AND NOT EXISTS(SELECT 1 FROM saas_security_events WHERE workspace_id=NEW.workspace_id AND project_id=NEW.project_id AND agent_id=NEW.agent_id AND event_id=NEW.event_id)
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;

-- P14–P18: incidents, notification inbox, account recovery and optional commercial metadata.
CREATE TABLE IF NOT EXISTS saas_incidents (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, id TEXT NOT NULL,
 agent_id TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL,
 severity TEXT NOT NULL, bucket INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 occurrences INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reviewing','closed')),
 PRIMARY KEY(workspace_id,project_id,id),
 UNIQUE(workspace_id,project_id,agent_id,source,kind,summary,severity,bucket),
 FOREIGN KEY(workspace_id,project_id,agent_id) REFERENCES saas_security_agents(workspace_id,project_id,id)
);
CREATE INDEX IF NOT EXISTS saas_incidents_recent ON saas_incidents(workspace_id,project_id,last_seen);
CREATE INDEX IF NOT EXISTS saas_incidents_workspace ON saas_incidents(workspace_id,status);
CREATE TABLE IF NOT EXISTS saas_incident_history (
 id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, incident_id TEXT NOT NULL,
 actor_id TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL,
 FOREIGN KEY(workspace_id,project_id,incident_id) REFERENCES saas_incidents(workspace_id,project_id,id)
);
CREATE TABLE IF NOT EXISTS saas_incident_reads (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, incident_id TEXT NOT NULL, user_id TEXT NOT NULL,
 seen_occurrences INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,incident_id,user_id),
 FOREIGN KEY(workspace_id,project_id,incident_id) REFERENCES saas_incidents(workspace_id,project_id,id)
);
-- Correlate only newly inserted, distinct events, scoped to a sensor and UTC day.
CREATE TRIGGER IF NOT EXISTS saas_correlate_security_event AFTER INSERT ON saas_security_events
WHEN NEW.severity IN ('high','critical') OR (NEW.severity='medium' AND NEW.kind IN ('security','alert','http','tls'))
BEGIN
 INSERT INTO saas_incidents(workspace_id,project_id,id,agent_id,source,kind,summary,severity,bucket,first_seen,last_seen)
 VALUES(NEW.workspace_id,NEW.project_id,lower(hex(randomblob(16))),NEW.agent_id,NEW.source,NEW.kind,NEW.summary,NEW.severity,NEW.observed/86400,NEW.observed,NEW.observed)
 ON CONFLICT(workspace_id,project_id,agent_id,source,kind,summary,severity,bucket) DO UPDATE SET
 occurrences=occurrences+1,first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen),
 status=CASE WHEN status='closed' THEN 'open' ELSE status END;
END;
CREATE TABLE IF NOT EXISTS saas_recovery_tokens (
 user_id TEXT PRIMARY KEY REFERENCES saas_users(id), token_hash TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS saas_revoke_sessions_after_password_change AFTER UPDATE OF password_hash ON saas_users
BEGIN
 DELETE FROM saas_sessions WHERE user_id=NEW.id;
 DELETE FROM saas_recovery_tokens WHERE user_id=NEW.id;
END;
CREATE TABLE IF NOT EXISTS saas_commercial_plans (
 workspace_id TEXT PRIMARY KEY REFERENCES saas_workspaces(id),
 plan TEXT NOT NULL CHECK(plan IN ('core','pro','agency')), updated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_security_agent_workspace ON saas_security_agents(workspace_id,revoked,expires,last_seen);
CREATE INDEX IF NOT EXISTS saas_findings_workspace_status ON saas_findings(workspace_id,status,severity);

-- Backfill existing telemetry once per correlation key, never overwrite incident lifecycle.
INSERT INTO saas_incidents(workspace_id,project_id,id,agent_id,source,kind,summary,severity,bucket,first_seen,last_seen,occurrences)
SELECT workspace_id,project_id,lower(hex(randomblob(16))),agent_id,source,kind,summary,severity,observed/86400,min(observed),max(observed),count(*)
FROM saas_security_events WHERE severity IN ('high','critical') OR (severity='medium' AND kind IN ('security','alert','http','tls'))
GROUP BY workspace_id,project_id,agent_id,source,kind,summary,severity,observed/86400
ON CONFLICT(workspace_id,project_id,agent_id,source,kind,summary,severity,bucket) DO NOTHING;

CREATE TABLE IF NOT EXISTS saas_email_settings (
 user_id TEXT PRIMARY KEY REFERENCES saas_users(id), verified_at INTEGER NOT NULL DEFAULT 0,
 alerts INTEGER NOT NULL DEFAULT 0 CHECK(alerts IN (0,1)), last_digest INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS saas_email_challenges (
 user_id TEXT PRIMARY KEY REFERENCES saas_users(id), token_hash TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saas_mail_limits (
 bucket TEXT PRIMARY KEY, since INTEGER NOT NULL, attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS saas_billing (
 workspace_id TEXT NOT NULL REFERENCES saas_workspaces(id), id TEXT NOT NULL,
 amount_cents INTEGER NOT NULL CHECK(amount_cents>0), due TEXT NOT NULL, description TEXT NOT NULL,
 payment_url TEXT, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','cancelled')),
 created INTEGER NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(workspace_id,id)
);
CREATE INDEX IF NOT EXISTS saas_billing_recent ON saas_billing(workspace_id,created);
CREATE TRIGGER IF NOT EXISTS saas_billing_cap BEFORE INSERT ON saas_billing
WHEN (SELECT COUNT(*) FROM saas_billing WHERE workspace_id=NEW.workspace_id)>=1000
BEGIN SELECT RAISE(ABORT,'workspace quota'); END;
CREATE INDEX IF NOT EXISTS saas_security_events_workspace_received ON saas_security_events(workspace_id,received);
CREATE INDEX IF NOT EXISTS saas_incident_digest ON saas_incidents(workspace_id,last_seen,status);
