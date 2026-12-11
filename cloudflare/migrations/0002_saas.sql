-- FluxOpen SaaS: contas de clientes, verificação de domínio, planos, agendamentos e insights.
-- Não destrutiva: apenas ADD COLUMN e CREATE TABLE. Aplicar UMA vez em bancos já existentes:
--   wrangler d1 execute fluxopen-security --remote --file cloudflare/migrations/0002_saas.sql
-- Registros antigos (owner_id NULL) continuam pertencendo ao administrador.
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  created INTEGER NOT NULL,
  plan TEXT NOT NULL DEFAULT 'free',
  plan_until INTEGER NOT NULL DEFAULT 0,
  pending_plan TEXT,
  asaas_customer_id TEXT,
  asaas_subscription_id TEXT,
  alert_webhook TEXT
);
CREATE INDEX IF NOT EXISTS idx_users_subscription ON users(asaas_subscription_id);
ALTER TABLE sessions ADD COLUMN user_id INTEGER;
ALTER TABLE sessions ADD COLUMN role TEXT;
ALTER TABLE targets ADD COLUMN owner_id INTEGER;
ALTER TABLE targets ADD COLUMN verify_token TEXT;
ALTER TABLE targets ADD COLUMN verified_at INTEGER;
ALTER TABLE targets ADD COLUMN verify_method TEXT;
CREATE INDEX IF NOT EXISTS idx_targets_owner ON targets(owner_id);
ALTER TABLE scans ADD COLUMN owner_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_scans_owner_started ON scans(owner_id,started);
CREATE INDEX IF NOT EXISTS idx_scans_target_started ON scans(target_id,started);
CREATE TABLE IF NOT EXISTS scan_insights (
  scan_id TEXT PRIMARY KEY,
  created INTEGER NOT NULL,
  data TEXT NOT NULL,
  FOREIGN KEY(scan_id) REFERENCES scans(id)
);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER,
  target_id INTEGER NOT NULL UNIQUE,
  tools TEXT NOT NULL,
  frequency TEXT NOT NULL CHECK (frequency IN ('daily','weekly')),
  next_run INTEGER NOT NULL,
  last_run INTEGER,
  last_error TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  FOREIGN KEY(target_id) REFERENCES targets(id)
);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(active,next_run);
CREATE TABLE IF NOT EXISTS billing_events (id TEXT PRIMARY KEY, event TEXT NOT NULL, created INTEGER NOT NULL);
