-- CyberSentinel initial SQLite schema (Blueprint Section 9)
-- Foreign-key dependency order resolved so PRAGMA foreign_keys = ON succeeds cleanly.

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

-- 9.1 Core and telemetry
CREATE TABLE endpoints (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  os TEXT,
  collector_version TEXT,
  sandbox_root TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low','medium','high')),
  status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('online','degraded','offline','unknown')),
  heartbeat_interval_s INTEGER NOT NULL DEFAULT 5,
  last_heartbeat_at TEXT,
  last_seq INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE protected_scopes (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  rel_path TEXT NOT NULL,
  label TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low','medium','high')),
  backup_enabled INTEGER NOT NULL DEFAULT 1 CHECK (backup_enabled IN (0,1)),
  UNIQUE (endpoint_id, rel_path)
);

CREATE TABLE telemetry_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  seq INTEGER NOT NULL,
  ts TEXT NOT NULL,
  received_at TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN (
    'process_start','process_end','file_create','file_modify','file_delete',
    'file_rename','heartbeat','collector_status','backup_event','lab_marker'
  )),
  payload_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0,1)),
  UNIQUE (endpoint_id, seq)
);
CREATE INDEX ix_tel_ep_ts ON telemetry_events (endpoint_id, ts);
CREATE INDEX ix_tel_type_ts ON telemetry_events (type, ts);

CREATE TABLE file_baselines (
  id TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES protected_scopes(id),
  rel_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  entropy REAL NOT NULL,
  ftype TEXT NOT NULL,
  mtime TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_verified_at TEXT,
  UNIQUE (scope_id, rel_path)
);

CREATE TABLE file_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id TEXT NOT NULL REFERENCES file_baselines(id),
  event_id INTEGER REFERENCES telemetry_events(id),
  ts TEXT NOT NULL,
  change_type TEXT NOT NULL CHECK (change_type IN ('modified','renamed','created','deleted','entropy_spike')),
  old_sha256 TEXT,
  new_sha256 TEXT,
  old_entropy REAL,
  new_entropy REAL,
  old_rel_path TEXT,
  new_rel_path TEXT
);
CREATE INDEX ix_fc_file_ts ON file_changes (file_id, ts);

-- 9.2 Detection and incidents
CREATE TABLE detection_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  family TEXT NOT NULL CHECK (family IN (
    'file_activity','recovery_inhibition','telemetry_gap','backup_health',
    'process','canary','injection_marker'
  )),
  severity_floor TEXT NOT NULL CHECK (severity_floor IN ('info','low','medium','high','critical')),
  mitre_technique TEXT,
  params_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE incidents (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  scope_id TEXT REFERENCES protected_scopes(id),
  title TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN (
    'ransomware_like','recovery_inhibition','telemetry_gap',
    'benign_bulk_change','backup_fault','undetermined'
  )),
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN (
    'new','queued','investigating','recommending','awaiting_approval',
    'executing','verifying','resolved','closed_benign','needs_human'
  )),
  rule_severity TEXT NOT NULL CHECK (rule_severity IN ('info','low','medium','high','critical')),
  final_severity TEXT CHECK (final_severity IN ('info','low','medium','high','critical')),
  confidence TEXT CHECK (confidence IN ('low','medium','high')),
  analysis_mode TEXT NOT NULL DEFAULT 'pending' CHECK (analysis_mode IN ('pending','agent','baseline','mixed')),
  dedupe_key TEXT NOT NULL,
  first_suspicious_at TEXT,
  last_event_at TEXT,
  detected_at TEXT NOT NULL,
  resolved_at TEXT,
  assessment_json TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_inc_open_dedupe ON incidents (dedupe_key)
  WHERE status NOT IN ('resolved','closed_benign','needs_human');
CREATE INDEX ix_inc_status ON incidents (status, detected_at);

CREATE TABLE detections (
  id TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL REFERENCES detection_rules(id),
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  incident_id TEXT REFERENCES incidents(id),
  ts TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  summary TEXT NOT NULL,
  event_ids_json TEXT NOT NULL,
  dedupe_key TEXT NOT NULL
);
CREATE INDEX ix_det_inc ON detections (incident_id);
CREATE INDEX ix_det_rule_ts ON detections (rule_id, ts);

-- 9.3 Agent execution (defined before incident_evidence so tool_call_id FK resolves)
CREATE TABLE agent_jobs (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  job_type TEXT NOT NULL CHECK (job_type IN ('investigate','reinvestigate','resume_after_approval','verify_restore')),
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','leased','running','done','failed','dead')),
  idempotency_key TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  lease_until TEXT,
  run_after TEXT NOT NULL,
  payload_json TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX ix_jobs_pick ON agent_jobs (status, run_after);

CREATE TABLE agent_investigations (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  job_id TEXT NOT NULL REFERENCES agent_jobs(id),
  mode TEXT NOT NULL CHECK (mode IN ('agent','baseline')),
  status TEXT NOT NULL CHECK (status IN (
    'queued','running','paused_approval','completed','degraded','budget_exhausted','failed','cancelled'
  )),
  provider TEXT,
  model TEXT,
  state_json TEXT NOT NULL,
  steps_used INTEGER NOT NULL DEFAULT 0,
  tokens_in INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  termination_reason TEXT,
  started_at TEXT NOT NULL,
  ended_at TEXT
);
CREATE INDEX ix_inv_inc ON agent_investigations (incident_id);

CREATE TABLE agent_tool_calls (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES agent_investigations(id),
  step INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL,
  args_valid INTEGER NOT NULL CHECK (args_valid IN (0,1)),
  policy_decision TEXT NOT NULL CHECK (policy_decision IN ('allowed','denied','needs_approval')),
  policy_reason TEXT,
  status TEXT NOT NULL CHECK (status IN ('ok','error','denied','timeout')),
  error_code TEXT,
  result_json TEXT,
  result_sha256 TEXT,
  thought_summary TEXT,
  duration_ms INTEGER,
  created_at TEXT NOT NULL,
  UNIQUE (investigation_id, step)
);

CREATE TABLE llm_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id TEXT REFERENCES agent_investigations(id),
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  tokens_in INTEGER,
  tokens_out INTEGER,
  latency_ms INTEGER,
  outcome TEXT NOT NULL CHECK (outcome IN ('ok','timeout','rate_limited','auth_error','server_error','invalid_output')),
  prompt_sha256 TEXT,
  prompt_excerpt TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE incident_evidence (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  kind TEXT NOT NULL CHECK (kind IN (
    'process','file_change','heartbeat_gap','backup_state',
    'snapshot_assessment','context_signals','verification','finding','note'
  )),
  source TEXT NOT NULL CHECK (source IN ('collector','detector','tool','agent','human')),
  tool_call_id TEXT REFERENCES agent_tool_calls(id),
  content_json TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0,1)),
  created_at TEXT NOT NULL
);
CREATE INDEX ix_ev_inc ON incident_evidence (incident_id, created_at);

-- 9.4 Backup and recovery
CREATE TABLE backup_jobs (
  id TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES protected_scopes(id),
  trigger TEXT NOT NULL CHECK (trigger IN ('scheduled','manual','incident_protective')),
  status TEXT NOT NULL CHECK (status IN ('running','success','failed','interrupted')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  error TEXT
);

CREATE TABLE backup_snapshots (
  id TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES protected_scopes(id),
  job_id TEXT NOT NULL REFERENCES backup_jobs(id),
  prev_snapshot_id TEXT REFERENCES backup_snapshots(id),
  status TEXT NOT NULL CHECK (status IN ('writing','complete','failed','quarantined')),
  started_at TEXT NOT NULL,
  completed_at TEXT,
  file_count INTEGER,
  total_bytes INTEGER,
  manifest_sha256 TEXT,
  prev_manifest_sha256 TEXT,
  integrity_status TEXT NOT NULL DEFAULT 'unverified' CHECK (integrity_status IN (
    'unverified','metadata_ok','sampled_ok','full_ok','failed'
  )),
  last_verified_at TEXT,
  repo_rel_dir TEXT NOT NULL
);
CREATE INDEX ix_snap_scope ON backup_snapshots (scope_id, completed_at);

CREATE TABLE backup_manifest_files (
  snapshot_id TEXT NOT NULL REFERENCES backup_snapshots(id),
  file_id TEXT NOT NULL REFERENCES file_baselines(id),
  rel_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  mtime TEXT NOT NULL,
  entropy REAL NOT NULL,
  ftype TEXT NOT NULL,
  structure_ok INTEGER NOT NULL CHECK (structure_ok IN (0,1)),
  object_rel_path TEXT NOT NULL,
  PRIMARY KEY (snapshot_id, rel_path)
);
CREATE INDEX ix_man_file ON backup_manifest_files (file_id, snapshot_id);

CREATE TABLE snapshot_verifications (
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES backup_snapshots(id),
  depth TEXT NOT NULL CHECK (depth IN ('metadata','sampled','full')),
  result TEXT NOT NULL CHECK (result IN ('ok','failed')),
  details_json TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL
);

CREATE TABLE recovery_recommendations (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  investigation_id TEXT REFERENCES agent_investigations(id),
  status TEXT NOT NULL CHECK (status IN ('proposed','approved','rejected','superseded','expired')),
  overall_confidence TEXT NOT NULL CHECK (overall_confidence IN ('low','medium','high')),
  rationale_untrusted TEXT,
  uncertainties_json TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  plan_hash TEXT NOT NULL,
  rpo_estimate_s INTEGER,
  created_at TEXT NOT NULL
);

CREATE TABLE recommendation_items (
  id TEXT PRIMARY KEY,
  recommendation_id TEXT NOT NULL REFERENCES recovery_recommendations(id),
  file_id TEXT NOT NULL REFERENCES file_baselines(id),
  snapshot_id TEXT NOT NULL REFERENCES backup_snapshots(id),
  verdict TEXT NOT NULL CHECK (verdict IN ('verified_structural','likely_clean','unverified','suspect')),
  score REAL NOT NULL,
  signals_json TEXT NOT NULL,
  accepted_unverified INTEGER NOT NULL DEFAULT 0 CHECK (accepted_unverified IN (0,1))
);

CREATE TABLE approval_requests (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('restore','publish_poster')),
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  subject_id TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  plan_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
    'pending','approved','rejected','expired','consumed','invalidated'
  )),
  requested_by TEXT NOT NULL,
  restore_mode TEXT CHECK (restore_mode IN ('in_place','side_by_side')),
  decided_by TEXT,
  decided_at TEXT,
  decision_reason TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX ix_appr_status ON approval_requests (status, expires_at);

CREATE TABLE restoration_jobs (
  id TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL UNIQUE REFERENCES approval_requests(id),
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  status TEXT NOT NULL CHECK (status IN (
    'queued','preserving','restoring','verifying','verified','failed','partial'
  )),
  preserved_rel_dir TEXT,
  approval_granted_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  rto_s REAL,
  data_loss_window_s REAL,
  error TEXT
);

CREATE TABLE restoration_files (
  id TEXT PRIMARY KEY,
  restoration_id TEXT NOT NULL REFERENCES restoration_jobs(id),
  file_id TEXT NOT NULL REFERENCES file_baselines(id),
  snapshot_id TEXT NOT NULL REFERENCES backup_snapshots(id),
  target_rel_path TEXT NOT NULL,
  preserved_rel_path TEXT,
  expected_sha256 TEXT NOT NULL,
  actual_sha256 TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending','preserved','restored','verified','failed','skipped')),
  error TEXT
);

-- 9.5 Awareness, reports, audit, settings
CREATE TABLE recipients (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('all_staff','finance','it','general')),
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1))
);

CREATE TABLE awareness_campaigns (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  incident_id TEXT REFERENCES incidents(id),
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','closed')),
  created_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE TABLE awareness_posters (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  campaign_id TEXT REFERENCES awareness_campaigns(id),
  template_id TEXT NOT NULL,
  audience TEXT NOT NULL CHECK (audience IN ('all_staff','finance','it','general')),
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN (
    'draft','edited','pending_approval','published','archived'
  )),
  generated_by TEXT NOT NULL CHECK (generated_by IN ('agent','baseline','human')),
  content_json TEXT NOT NULL,
  safety_check_json TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  published_at TEXT
);

CREATE TABLE poster_distributions (
  id TEXT PRIMARY KEY,
  poster_id TEXT NOT NULL REFERENCES awareness_posters(id),
  recipient_id TEXT NOT NULL REFERENCES recipients(id),
  delivered_at TEXT NOT NULL,
  viewed_at TEXT,
  UNIQUE (poster_id, recipient_id)
);

CREATE TABLE acknowledgements (
  id TEXT PRIMARY KEY,
  distribution_id TEXT NOT NULL UNIQUE REFERENCES poster_distributions(id),
  acknowledged_at TEXT NOT NULL,
  micro_action_choice TEXT
);

CREATE TABLE reports (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft','final')),
  generated_by TEXT NOT NULL CHECK (generated_by IN ('agent','baseline','mixed')),
  facts_json TEXT NOT NULL,
  facts_sha256 TEXT NOT NULL,
  narrative_md TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (incident_id, version)
);

-- Tamper-evident (not tamper-proof) append-only audit log
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('human','agent','system','collector')),
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL UNIQUE
);

CREATE TRIGGER audit_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

CREATE TRIGGER audit_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

CREATE TABLE app_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);
