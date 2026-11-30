export type Workspace = { id: string; name: string; slug?: string; onboarding_completed?: boolean; role?: string };
export type User = { id: string; email: string; role: string; workspace?: Workspace | null };
export type Incident = {
  id: string; incident_type: string; service: string; endpoint?: string | null;
  status_code?: number | null; status: string; severity: string;
  occurrence_count?: number; detected_at?: string; created_at?: string;
  [key: string]: unknown;
};
export type PullRequest = {
  id: number; number: number; title: string; url: string; state: string;
  github_approved?: boolean; github_approvers?: string[];
  dashboard_approvals?: { email: string; decision: string }[];
  [key: string]: unknown;
};
export type Deployment = {
  id: string; pull_request_id?: number; status: string; deployed_sha?: string;
  health_status?: string; staging_url?: string; details?: Record<string, unknown>;
  created_at?: string;
};
export type AuditEntry = {
  id: string; action: string; actor?: string; resource_type?: string;
  resource_id?: string; created_at: string;
};
