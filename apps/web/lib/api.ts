import type { AuditEntry, Deployment, Incident, PullRequest, User } from "@/types";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/$/, "");

export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(message: string, status: number, detail?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

function csrfHeaders(): Record<string, string> {
  if (typeof document === "undefined") return {};
  const item = document.cookie.split("; ").find((v) => v.startsWith("sre_csrf="));
  const csrf = item ? decodeURIComponent(item.slice("sre_csrf=".length)) : "";
  return csrf ? { "X-CSRF-Token": csrf } : {};
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    Object.entries(csrfHeaders()).forEach(([key, value]) => headers.set(key, value));
  }

  let response: Response;
  try {
    response = await fetch(`${API}${path.startsWith("/") ? path : `/${path}`}`, {
      ...options,
      method,
      headers,
      credentials: "include",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(
      "Cannot reach the API. Check that the API service is running and NEXT_PUBLIC_API_URL is correct.",
      0,
    );
  }

  const contentType = response.headers.get("content-type") || "";
  const data: any = contentType.includes("application/json")
    ? await response.json().catch(() => null)
    : await response.text().catch(() => "");

  if (!response.ok) {
    const detail = data?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : detail?.message || data?.message || `Request failed (${response.status})`;
    throw new ApiError(message, response.status, detail);
  }
  return data as T;
}

export type GitHubRepository = {
  repository: string;
  created_at: string | null;
};

export type GitHubIntegrationStatus = {
  connected: boolean;
  account_login: string | null;
  created_at: string | null;
  updated_at: string | null;
  repositories: GitHubRepository[];
};

export type GitHubConnectResult = {
  connected: boolean;
  account_login: string;
  message: string;
};

export type GitHubMutationResult = {
  connected?: boolean;
  repository?: string;
  added?: boolean;
  removed?: boolean;
  message?: string;
};

export const endpoints = {
  me: () => api<User>("/auth/me"),
  login: (email: string, password: string) =>
    api<{ user: User }>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  logout: () => api<void>("/auth/logout", { method: "POST" }),
  incidents: () => api<Incident[]>("/incidents"),
  incidentEvents: (id: string) => api<any>(`/incidents/${encodeURIComponent(id)}/events`),
  investigation: (id: string) => api<any>(`/incidents/${encodeURIComponent(id)}/investigation`),
  summary: () => api<any>("/evaluation/summary"),
  pullRequests: () => api<PullRequest[]>("/pull-requests"),
  syncPullRequests: () => api<any>("/pull-requests/sync", { method: "POST" }),
  approval: (id: number, decision: "approved" | "rejected", comment: string) =>
    api<any>(`/pull-requests/${id}/approval`, {
      method: "POST",
      body: JSON.stringify({ decision, comment }),
    }),
  deploy: (id: number) => api<any>(`/pull-requests/${id}/deploy`, { method: "POST" }),
  deployments: () => api<Deployment[]>("/deployments"),
  rollback: (id: string) => api<any>(`/deployments/${encodeURIComponent(id)}/rollback`, { method: "POST" }),
  audit: () => api<AuditEntry[]>("/audit-logs"),
  completeOnboarding: (id: string) =>
    api<any>(`/workspaces/${encodeURIComponent(id)}/onboarding/complete`, { method: "POST" }),
  tasks: (options: { limit?: number; offset?: number; status?: string } = {}) => {
    const query = new URLSearchParams();
    if (options.limit) query.set("limit", String(options.limit));
    if (options.offset) query.set("offset", String(options.offset));
    if (options.status) query.set("status", options.status);
    const suffix = query.toString();
    return api<{ items: any[]; total: number; limit: number; offset: number }>(
      `/tasks${suffix ? `?${suffix}` : ""}`,
    );
  },
  createTask: (payload: Record<string, unknown>) =>
    api<any>("/tasks", { method: "POST", body: JSON.stringify(payload) }),
  task: (id: string) => api<any>(`/tasks/${encodeURIComponent(id)}`),

  // Workspace-scoped GitHub credentials and repository allow-list.
  githubIntegration: () => api<GitHubIntegrationStatus>("/integrations/github"),
  connectGitHub: (token: string) =>
    api<GitHubConnectResult>("/integrations/github", {
      method: "PUT",
      body: JSON.stringify({ token }),
    }),
  disconnectGitHub: () =>
    api<GitHubMutationResult>("/integrations/github", { method: "DELETE" }),
  addGitHubRepository: (repository: string) =>
    api<GitHubMutationResult>("/integrations/github/repositories", {
      method: "POST",
      body: JSON.stringify({ repository }),
    }),
  removeGitHubRepository: (owner: string, repository: string) =>
    api<GitHubMutationResult>(
      `/integrations/github/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(repository)}`,
      { method: "DELETE" },
    ),
};

export const oauthUrl = (provider: "google" | "github") => `${API}/auth/oauth/${provider}/login`;
