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
CREATE TABLE IF NOT EXISTS saas_github_events (
 workspace_id TEXT NOT NULL, project_id TEXT NOT NULL, delivery TEXT NOT NULL,
 repository_id INTEGER NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL, commit_sha TEXT NOT NULL,
 received INTEGER NOT NULL, PRIMARY KEY(workspace_id,project_id,delivery),
 FOREIGN KEY(workspace_id,project_id) REFERENCES saas_projects(workspace_id,id)
);
CREATE INDEX IF NOT EXISTS saas_github_events_project ON saas_github_events(workspace_id,project_id,received);
