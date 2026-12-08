export interface HealthPayload {
  status: string;
  version: string;
  db_ok: boolean;
  collector_status: string;
  llm_status: string;
}

export interface OverviewPayload {
  endpoints: {
    total: number;
    online: number;
    last_heartbeat_age_s: number | null;
    primary_status: string;
  };
  incidents: {
    active_total: number;
    critical_high: number;
    open_by_severity: Record<string, number>;
    all_by_severity: Record<string, number>;
  };
  pending_approvals: number;
  lab_mode?: boolean;
  backup: {
    last_snapshot: {
      id: string;
      status: string;
      integrity_status: string;
      file_count: number;
      completed_at: string | null;
      last_verified_at: string | null;
    } | null;
  };
  recovery: {
    last_restoration_id: string;
    status: string;
    rto_s: number | null;
    data_loss_window_s: number | null;
    finished_at: string | null;
  } | null;
  agent: {
    analysis_mode: string;
    provider: string;
    model: string;
    configured: boolean;
    circuit_state: string;
    tokens_today: number;
    budget_today: number;
  };
  recent_incidents: IncidentSummary[];
  recent_detections: Array<{
    id: string;
    rule_id: string;
    ts: string;
    severity: string;
    summary: string;
    incident_id: string | null;
  }>;
  recent_activity: Array<{
    id: number;
    ts: string;
    actor: string;
    actor_type: string;
    action: string;
    target_type: string | null;
    target_id: string | null;
  }>;
}

export interface IncidentSummary {
  id: string;
  endpoint_id?: string;
  scope_id?: string | null;
  title: string;
  category: string;
  status: string;
  rule_severity?: string;
  final_severity?: string | null;
  severity: string;
  confidence?: string | null;
  analysis_mode: string;
  first_suspicious_at?: string | null;
  last_event_at?: string | null;
  detected_at: string;
  resolved_at?: string | null;
}
