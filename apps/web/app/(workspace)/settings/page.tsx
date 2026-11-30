"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Github,
  KeyRound,
  Database,
  BrainCircuit,
  GitBranch,
  LoaderCircle,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserRound,
  Unplug,
} from "lucide-react";
import { useAuth } from "@/components/auth-provider";
import { PageHeader, Panel, Status } from "@/components/ui";
import { ApiError, endpoints, type GitHubIntegrationStatus } from "@/lib/api";
import "./github-settings.css";

function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : "Something went wrong. Please try again.";
}

export default function SettingsPage() {
  const { user } = useAuth();
  const [github, setGithub] = useState<GitHubIntegrationStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [token, setToken] = useState("");
  const [repository, setRepository] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [addingRepository, setAddingRepository] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [removingRepository, setRemovingRepository] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadGitHub = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true);
    else setLoading(true);
    setError("");
    try {
      const result = await endpoints.githubIntegration();
      setGithub(result);
    } catch (loadError) {
      setError(errorMessage(loadError));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadGitHub();
  }, [loadGitHub]);

  async function handleConnect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token.trim()) {
      setError("Enter a GitHub Personal Access Token.");
      return;
    }
    setConnecting(true);
    setError("");
    setNotice("");
    try {
      const result = await endpoints.connectGitHub(token.trim());
      setToken("");
      setNotice(`Connected GitHub account @${result.account_login}.`);
      await loadGitHub(true);
    } catch (connectError) {
      setError(errorMessage(connectError));
    } finally {
      setConnecting(false);
    }
  }

  async function handleAddRepository(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = repository.trim();
    if (!value) {
      setError("Enter a repository in owner/repository format.");
      return;
    }
    setAddingRepository(true);
    setError("");
    setNotice("");
    try {
      const result = await endpoints.addGitHubRepository(value);
      setRepository("");
      setNotice(result.repository ? `${result.repository} added to this workspace.` : "Repository added.");
      await loadGitHub(true);
    } catch (addError) {
      setError(errorMessage(addError));
    } finally {
      setAddingRepository(false);
    }
  }

  async function handleRemoveRepository(fullName: string) {
    const [owner, ...repoParts] = fullName.split("/");
    const repoName = repoParts.join("/");
    if (!owner || !repoName) return;
    if (!window.confirm(`Remove ${fullName} from this workspace?`)) return;

    setRemovingRepository(fullName);
    setError("");
    setNotice("");
    try {
      await endpoints.removeGitHubRepository(owner, repoName);
      setNotice(`${fullName} removed from this workspace.`);
      await loadGitHub(true);
    } catch (removeError) {
      setError(errorMessage(removeError));
    } finally {
      setRemovingRepository(null);
    }
  }

  async function handleDisconnect() {
    if (!window.confirm("Disconnect GitHub from this workspace? Registered repositories will also be removed. Historical pull-request and deployment records will remain.")) {
      return;
    }
    setDisconnecting(true);
    setError("");
    setNotice("");
    try {
      await endpoints.disconnectGitHub();
      setGithub({
        connected: false,
        account_login: null,
        created_at: null,
        updated_at: null,
        repositories: [],
      });
      setNotice("GitHub has been disconnected from this workspace.");
    } catch (disconnectError) {
      setError(errorMessage(disconnectError));
    } finally {
      setDisconnecting(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Workspace settings"
        description="Manage your account, workspace and repository integrations."
      />

      {error && (
        <div className="gh-alert gh-alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button type="button" className="button button-quiet" onClick={() => setError("")}>Dismiss</button>
        </div>
      )}
      {notice && (
        <div className="gh-alert gh-alert-success" role="status">
          <CheckCircle2 size={17} />
          <span>{notice}</span>
          <button type="button" className="button button-quiet" onClick={() => setNotice("")}>Dismiss</button>
        </div>
      )}

      <div className="settings-grid">
        <Panel>
          <div className="panel-heading">
            <div><span className="eyebrow">ACCOUNT</span><h2>Profile</h2></div>
            <UserRound />
          </div>
          <div className="settings-row"><span>Email</span><b>{user?.email}</b></div>
          <div className="settings-row"><span>Account role</span><b>{user?.role}</b></div>
          <div className="settings-row"><span>Workspace role</span><b>{user?.workspace?.role || "—"}</b></div>
        </Panel>

        <Panel>
          <div className="panel-heading">
            <div><span className="eyebrow">WORKSPACE</span><h2>Workspace details</h2></div>
            <ShieldCheck />
          </div>
          <div className="settings-row"><span>Name</span><b>{user?.workspace?.name || "—"}</b></div>
          <div className="settings-row"><span>Workspace ID</span><b className="mono">{user?.workspace?.id || "—"}</b></div>
          <div className="settings-row">
            <span>Onboarding</span>
            <Status value={user?.workspace?.onboarding_completed ? "complete" : "pending"} />
          </div>
        </Panel>
      </div>

      <Panel className="gh-panel">
        <div className="panel-heading gh-heading">
          <div>
            <span className="eyebrow">REPOSITORY INTEGRATION</span>
            <h2><Github size={19} /> GitHub</h2>
            <p>Connect a GitHub account for workspace-scoped repository access and pull-request automation.</p>
          </div>
          <div className="gh-heading-actions">
            <Status value={loading ? "loading" : github?.connected ? "connected" : "not_connected"} />
            <button type="button" className="button button-secondary" onClick={() => void loadGitHub(true)} disabled={loading || refreshing}>
              {refreshing ? <LoaderCircle className="spin" size={15} /> : <RefreshCw size={15} />}
              Refresh
            </button>
          </div>
        </div>

        {loading ? (
          <div className="gh-loading"><LoaderCircle className="spin" size={19} /> Loading GitHub integration…</div>
        ) : (
          <>
            {github?.connected ? (
              <>
                <div className="gh-connected">
                  <div className="gh-connected-icon"><Github size={22} /></div>
                  <div className="gh-connected-main">
                    <b>Connected as @{github.account_login}</b>
                    <small>The credential is encrypted by the API. It is never returned to this page.</small>
                  </div>
                  <Status value="connected" />
                </div>

                <div className="gh-repositories">
                  <div className="gh-section-heading">
                    <div><h3>Registered repositories</h3><p>Only repositories listed here can be used by this workspace's automation.</p></div>
                    <span className="count-badge">{github.repositories.length} registered</span>
                  </div>

                  {github.repositories.length ? (
                    <div className="gh-repo-list">
                      {github.repositories.map((item) => (
                        <div className="gh-repo-row" key={item.repository}>
                          <GitBranch size={17} />
                          <div className="gh-repo-name">
                            <b>{item.repository}</b>
                            <small>Added {item.created_at ? new Date(item.created_at).toLocaleDateString() : "date unavailable"}</small>
                          </div>
                          <button
                            type="button"
                            className="button button-danger-quiet"
                            onClick={() => void handleRemoveRepository(item.repository)}
                            disabled={removingRepository === item.repository || disconnecting}
                            aria-label={`Remove ${item.repository}`}
                          >
                            {removingRepository === item.repository ? <LoaderCircle className="spin" size={15} /> : <Trash2 size={15} />}
                            Remove
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="gh-empty">
                      <GitBranch size={22} />
                      <b>No repositories registered yet</b>
                      <span>Add a test repository below before enabling automated pull requests.</span>
                    </div>
                  )}

                  <form className="gh-add-form" onSubmit={handleAddRepository}>
                    <label htmlFor="github-repository">Add repository</label>
                    <div className="gh-inline-form">
                      <input
                        id="github-repository"
                        value={repository}
                        onChange={(event) => setRepository(event.target.value)}
                        placeholder="owner/repository"
                        autoComplete="off"
                        spellCheck={false}
                        maxLength={300}
                        required
                      />
                      <button className="button" type="submit" disabled={addingRepository || !repository.trim()}>
                        {addingRepository ? <LoaderCircle className="spin" size={15} /> : <Plus size={15} />}
                        Add repository
                      </button>
                    </div>
                    <small>We'll verify that this GitHub account can access the repository before registering it.</small>
                  </form>
                </div>

                <div className="gh-disconnect-row">
                  <div><b>Disconnect GitHub</b><small>Removes the encrypted token and registered repository mappings from this workspace.</small></div>
                  <button type="button" className="button button-danger-quiet" onClick={() => void handleDisconnect()} disabled={disconnecting || removingRepository !== null}>
                    {disconnecting ? <LoaderCircle className="spin" size={15} /> : <Unplug size={15} />}
                    Disconnect
                  </button>
                </div>
              </>
            ) : (
              <div className="gh-connect-layout">
                <div className="gh-connect-copy">
                  <div className="gh-connect-icon"><Github size={25} /></div>
                  <h3>Connect your GitHub account</h3>
                  <p>Signing in with GitHub and granting the SRE agent repository access are separate steps. Connect a token here to enable repository verification and workspace-scoped PR creation.</p>
                  <div className="gh-security-note">
                    <ShieldCheck size={17} />
                    <span>Your token is sent to the API over your configured connection, verified with GitHub, encrypted at rest, and never displayed after saving. It is not stored in browser local storage.</span>
                  </div>
                </div>

                <form className="gh-token-form" onSubmit={handleConnect}>
                  <label htmlFor="github-token">GitHub Personal Access Token</label>
                  <input
                    id="github-token"
                    type="password"
                    value={token}
                    onChange={(event) => setToken(event.target.value)}
                    placeholder="ghp_… or github_pat_…"
                    autoComplete="new-password"
                    spellCheck={false}
                    maxLength={500}
                    required
                  />
                  <button className="button button-wide" type="submit" disabled={connecting || !token.trim()}>
                    {connecting ? <LoaderCircle className="spin" size={16} /> : <Github size={16} />}
                    {connecting ? "Verifying and connecting…" : "Connect GitHub"}
                  </button>
                  <small>Use a fine-grained token restricted to the repositories you intend to register. Grant repository Metadata (read), Contents (read and write), and Pull requests (read and write). For classic tokens, the <code>repo</code> scope is generally needed for private repositories.</small>
                </form>
              </div>
            )}
          </>
        )}
      </Panel>

      <Panel className="settings-capabilities">
        <div className="panel-heading">
          <div><span className="eyebrow">PLATFORM CONFIGURATION</span><h2>Connected capabilities</h2><p>Platform-level components managed by the server.</p></div>
        </div>
        {[
          [KeyRound, "Authentication", "Cookie-based API session and CSRF-protected mutations"],
          [Database, "Task delivery", "PostgreSQL-backed task processing and outbox"],
          [BrainCircuit, "AI investigation", "Gemini-backed worker integration, when configured server-side"],
          [GitBranch, "GitHub workflow", "Workspace-scoped repository access, pull-request sync and approval status"],
        ].map(([Icon, title, description]: any) => (
          <div className="capability-row" key={title}>
            <Icon size={18} />
            <div><b>{title}</b><small>{description}</small></div>
            <Status value="server_managed" />
          </div>
        ))}
      </Panel>
    </>
  );
}
