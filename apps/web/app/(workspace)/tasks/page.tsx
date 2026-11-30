"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ClipboardList, RefreshCw, Search } from "lucide-react";
import { endpoints } from "@/lib/api";
import { errorMessage, formatDate } from "@/lib/utils";
import { EmptyState, ErrorState, Loading, PageHeader, Panel, Status } from "@/components/ui";

type Task = {
  id: string;
  task_type: string;
  status: string;
  error?: string | null;
  created_at?: string;
  updated_at?: string;
  attempt_count?: number;
  completed_at?: string | null;
};

export default function TasksPage() {
  const [items, setItems] = useState<Task[]>([]);
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [lookupId, setLookupId] = useState("");
  const [selected, setSelected] = useState<any>(null);
  const [lookupError, setLookupError] = useState("");
  const [lookupBusy, setLookupBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      const result = await endpoints.tasks({ limit: 100, status: filter || undefined });
      setItems(result.items || []);
      setTotal(result.total || 0);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }, [filter]);

  useEffect(() => { void load(); }, [load]);

  async function lookup(event: FormEvent) {
    event.preventDefault();
    if (!lookupId.trim()) return;
    setLookupBusy(true);
    setLookupError("");
    setSelected(null);
    try {
      setSelected(await endpoints.task(lookupId.trim()));
    } catch (err) {
      setLookupError(errorMessage(err));
    } finally {
      setLookupBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Worker tasks"
        description="Workspace-scoped durable jobs, retries and execution outcomes."
        actions={<button className="button button-secondary" onClick={() => void load()} disabled={busy}><RefreshCw size={16}/> Refresh</button>}
      />
      <Panel>
        <div className="toolbar">
          <label className="filter-label" htmlFor="task-status">Status</label>
          <select id="task-status" className="select-control" value={filter} onChange={e => setFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="pending">Pending</option>
            <option value="processing">Processing</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
          <span className="subtle-note">{total} task{total === 1 ? "" : "s"}</span>
        </div>
        {error && <ErrorState message={error} onRetry={() => void load()} />}
        {busy ? <Loading label="Loading workspace tasks"/> : items.length ? (
          <div className="table-wrap"><table className="data-table">
            <thead><tr><th>Task</th><th>Status</th><th>Attempts</th><th>Created</th><th>Task ID</th></tr></thead>
            <tbody>{items.map(task => <tr key={task.id}>
              <td><strong>{task.task_type.replaceAll("_", " ")}</strong>{task.error && <small className="table-error">{task.error}</small>}</td>
              <td><Status value={task.status}/></td>
              <td>{task.attempt_count ?? 0}</td>
              <td>{formatDate(task.created_at)}</td>
              <td><button className="text-link mono" onClick={() => { setLookupId(task.id); setSelected(task); setLookupError(""); }}>{task.id}</button></td>
            </tr>)}</tbody>
          </table></div>
        ) : <EmptyState title="No tasks found" description="Tasks will appear when incident investigation or other workspace jobs are queued." icon={<ClipboardList/>}/>}
      </Panel>
      <Panel>
        <h2>Inspect task details</h2>
        <form className="toolbar" onSubmit={lookup}>
          <div className="search-field"><Search size={16}/><input value={lookupId} onChange={e => setLookupId(e.target.value)} placeholder="Paste a task ID" aria-label="Task ID" required/></div>
          <button className="button" disabled={lookupBusy || !lookupId.trim()}>{lookupBusy ? "Looking up…" : "Find task"}</button>
        </form>
        {lookupError && <ErrorState message={lookupError}/>}
        {selected && <div className="task-result">
          <div className="panel-heading"><div><span className="eyebrow">TASK RECORD</span><h3>{selected.task_type || "Worker task"}</h3><p className="mono">{selected.id || lookupId}</p></div><Status value={selected.status}/></div>
          <pre className="json-view">{JSON.stringify(selected, null, 2)}</pre>
        </div>}
      </Panel>
    </>
  );
}
