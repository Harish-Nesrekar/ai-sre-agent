"""Continuous, multi-target SRE detector with a durable local event outbox.

Targets are configured through MONITORED_TARGETS_JSON. Each target is an object:
    {"name":"demo-service","base_url":"http://demo:8000",
    "health_path":"/health","metrics_path":"/metrics"}

    The detector stores metric baselines, active incident state, and unsent API
    events in SQLite so a process restart does not discard pending notifications.
    """
from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests
from prometheus_client.parser import text_string_to_metric_families

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("incident-detector")

INCIDENT_API_URL = os.getenv(
    "INCIDENT_API_URL", "http://api:8000/incidents/events"
).rstrip("/")
DETECTOR_INGEST_TOKEN = os.getenv("DETECTOR_INGEST_TOKEN", "")
POLL_INTERVAL = max(1, float(os.getenv("POLL_INTERVAL_SECONDS", "5")))
SLOW_THRESHOLD = max(0.01, float(os.getenv("SLOW_REQUEST_THRESHOLD_SECONDS", "2")))
ERROR_RATE_THRESHOLD = min(1.0, max(0.0, float(os.getenv("ERROR_RATE_THRESHOLD", "0.05"))))
MIN_REQUESTS_FOR_ERROR_RATE = max(1, int(os.getenv("MIN_REQUESTS_FOR_ERROR_RATE", "10")))
RECOVERY_POLLS = max(1, int(os.getenv("RECOVERY_POLLS", "3")))
REQUEST_TIMEOUT = max(1, float(os.getenv("DETECTOR_REQUEST_TIMEOUT_SECONDS", "5")))
STATE_PATH = os.getenv("DETECTOR_STATE_PATH", "/var/lib/sre-detector/state.sqlite3")
OUTBOX_BATCH_SIZE = max(1, int(os.getenv("DETECTOR_OUTBOX_BATCH_SIZE", "50")))

DEFAULT_TARGETS = [{
    "name": "demo-service",
    "base_url": os.getenv("DEMO_BASE_URL", "http://demo:8000"),
    "health_path": "/health",
    "metrics_path": "/metrics",
}]


def load_targets() -> list[dict[str, str]]:
    raw = os.getenv("MONITORED_TARGETS_JSON", "").strip()

    if not raw:
        targets = DEFAULT_TARGETS
    else:
        try:
            targets = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                "MONITORED_TARGETS_JSON must be valid JSON"
            ) from exc

    if not isinstance(targets, list) or not targets:
        raise RuntimeError(
            "MONITORED_TARGETS_JSON must be a non-empty JSON array"
        )

    result: list[dict[str, str]] = []
    names: set[str] = set()

    for item in targets:
        if not isinstance(item, dict):
            raise RuntimeError(
                "Every monitored target must be a JSON object"
            )

        name = str(item.get("name", "")).strip()
        base_url = str(item.get("base_url", "")).strip().rstrip("/") + "/"
        health_path = str(item.get("health_path", "/health")).strip()
        metrics_path = str(item.get("metrics_path", "/metrics")).strip()

        if not name or not base_url.startswith(("http://", "https://")):
            raise RuntimeError(
                "Each target requires a name and an HTTP(S) base_url"
            )

        if name in names:
            raise RuntimeError(f"Duplicate monitored target name: {name}")

        if not health_path.startswith("/") or not metrics_path.startswith("/"):
            raise RuntimeError(
                "Target health_path and metrics_path must start with '/'"
            )

        names.add(name)
        result.append({
            "name": name,
            "base_url": base_url,
            "health_path": health_path,
            "metrics_path": metrics_path,
        })

    return result


@dataclass
class MetricSnapshot:
    requests: dict[tuple[str, str], float]
    latency: dict[str, dict[str, float]]


class StateStore:
    """SQLite-backed detector state and transactional delivery outbox."""

    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, timeout=10)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("PRAGMA busy_timeout=10000")
        self.connection.executescript("""
        CREATE TABLE IF NOT EXISTS detector_state (
            state_key TEXT PRIMARY KEY,
            state_value TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS detector_outbox (
            id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            event_state TEXT NOT NULL,
            payload TEXT NOT NULL,
            created_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at REAL NOT NULL DEFAULT 0,
            last_error TEXT
        );
        CREATE INDEX IF NOT EXISTS detector_outbox_due_idx
        ON detector_outbox(next_attempt_at, created_at);
        """)
        self.connection.commit()

    def get_json(self, key: str, default: Any = None) -> Any:
        row = self.connection.execute(
            "SELECT state_value FROM detector_state WHERE state_key=?", (key,)
        ).fetchone()
        return json.loads(row["state_value"]) if row else default

    def set_json(self, key: str, value: Any) -> None:
        self.connection.execute(
            """INSERT INTO detector_state(state_key,state_value,updated_at)
            VALUES(?,?,?) ON CONFLICT(state_key) DO UPDATE SET
            state_value=excluded.state_value, updated_at=excluded.updated_at""",
            (key, json.dumps(value, separators=(",", ":")), time.time()),
        )
        self.connection.commit()

    def enqueue(self, fingerprint: str, event_state: str, payload: dict[str, Any]) -> None:
        event_id = str(uuid.uuid4())
        with self.connection:
            self.connection.execute(
                """INSERT OR IGNORE INTO detector_outbox
                (id,fingerprint,event_state,payload,created_at)
                VALUES(?,?,?,?,?)""",
                (event_id, fingerprint, event_state,
                json.dumps(payload, separators=(",", ":")), time.time()),
            )

    def due_events(self, limit: int) -> list[sqlite3.Row]:
        return self.connection.execute(
    """SELECT * FROM detector_outbox
    WHERE next_attempt_at <= ? ORDER BY created_at LIMIT ?""",
    (time.time(), limit),
).fetchall()

    def mark_delivered(self, event_id: str) -> None:
        with self.connection:
            self.connection.execute("DELETE FROM detector_outbox WHERE id=?", (event_id,))

    def mark_failed(self, row: sqlite3.Row, error: str) -> None:
        attempts = int(row["attempts"]) + 1
        delay = min(300, 2 ** min(attempts, 8))
        with self.connection:
            self.connection.execute(
                """UPDATE detector_outbox
                SET attempts=?, next_attempt_at=?, last_error=? WHERE id=?""",
                (attempts, time.time() + delay, error[:2000], row["id"]),
            )

    def close(self) -> None:
        self.connection.close()


def collect_metrics(metrics_url: str) -> MetricSnapshot:
    response = requests.get(metrics_url, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()

    requests_by_label: dict[tuple[str, str], float] = {}
    latency: dict[str, dict[str, float]] = {}

    for family in text_string_to_metric_families(response.text):
        for sample in family.samples:
            labels = sample.labels

            if sample.name in (
                "demo_requests_total",
                "http_requests_total",
                "http_server_requests_seconds_count",
            ):
                endpoint = labels.get("endpoint", labels.get("path", "unknown"))
                status = labels.get("status", labels.get("status_code", "unknown"))
                key = (endpoint, status)
                requests_by_label[key] = (
                    requests_by_label.get(key, 0.0) + float(sample.value)
                )

            elif (
                sample.name.endswith("_duration_seconds_sum")
                or sample.name.endswith("_request_duration_seconds_sum")
            ):
                endpoint = labels.get("endpoint", labels.get("path", "unknown"))
                latency.setdefault(endpoint, {"sum": 0.0, "count": 0.0})
                latency[endpoint]["sum"] += float(sample.value)

            elif (
                sample.name.endswith("_duration_seconds_count")
                or sample.name.endswith("_request_duration_seconds_count")
            ):
                endpoint = labels.get("endpoint", labels.get("path", "unknown"))
                latency.setdefault(endpoint, {"sum": 0.0, "count": 0.0})
                latency[endpoint]["count"] += float(sample.value)

    return MetricSnapshot(
        requests=requests_by_label,
        latency=latency,
    )


def _fingerprint(service: str, incident_type: str, endpoint: str | None,
status_code: int | None) -> str:
    raw = f"{service}|{incident_type}|{endpoint or ''}|{status_code or ''}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, raw))


def make_event(target: dict[str, str], incident_type: str, *,
endpoint: str | None = None, status_code: int | None = None,
severity: str = "warning", details: dict[str, Any] | None = None,
state: str = "active") -> tuple[str, dict[str, Any]]:
    fingerprint = _fingerprint(target["name"], incident_type, endpoint, status_code)
    now = time.time()
    payload = {
        "fingerprint": fingerprint,
        "state": state,
        "incident_type": incident_type,
        "service": target["name"],
        "endpoint": endpoint,
        "status_code": status_code,
        "severity": severity,
        "detected_at": now,
        "details": {
            **(details or {}),
            "source": "continuous-detector",
            "target": target["base_url"],
        },
    }
    return fingerprint, payload


def _emit(store: StateStore, target: dict[str, str], incident_type: str,
*, endpoint: str | None = None, status_code: int | None = None,
severity: str = "warning", details: dict[str, Any] | None = None) -> str:
    fingerprint, payload = make_event(
        target, incident_type, endpoint=endpoint, status_code=status_code,
        severity=severity, details=details, state="active",
    )
    active = store.get_json("active_incidents", {})
    current = active.get(fingerprint, {})
    current["service"] = target["name"]
    current["healthy_polls"] = 0
    current["last_seen_at"] = time.time()
    current["details"] = payload["details"]
    active[fingerprint] = current
    store.set_json("active_incidents", active)
    store.enqueue(fingerprint, "active", payload)
    logger.warning("Incident detected: %s service=%s endpoint=%s",
    incident_type, target["name"], endpoint)
    return fingerprint


def _resolve_healthy(
    store: StateStore,
    target: dict[str, str],
    observed_fingerprints: set[str],
    recovery_scope: str = "http",
) -> None:
    active = store.get_json("active_incidents", {})
    changed = False

    for fingerprint, state in list(active.items()):
        if state.get("service") not in (None, target["name"]):
            continue

        incident_scope = state.get("details", {}).get(
            "recovery_scope", "http"
        )
        if incident_scope != recovery_scope:
            continue

        if fingerprint in observed_fingerprints:
            state["healthy_polls"] = 0
            changed = True
            continue

        state["healthy_polls"] = int(state.get("healthy_polls", 0)) + 1
        changed = True

        if state["healthy_polls"] >= RECOVERY_POLLS:
            payload = {
                "fingerprint": fingerprint,
                "state": "resolved",
                "service": target["name"],
                "resolved_at": time.time(),
                "details": {
                    "source": "continuous-detector",
                    "recovery_confirmed_after_polls": RECOVERY_POLLS,
                },
            }
            store.enqueue(fingerprint, "resolved", payload)
            del active[fingerprint]
            logger.info("Incident recovery confirmed: %s", fingerprint)

    if changed:
        store.set_json("active_incidents", active)


def detect_changes(
    target: dict[str, str],
    previous: dict[str, Any],
    current: MetricSnapshot,
    store: StateStore,
    additional_observed: set[str] | None = None,
) -> None:
    observed: set[str] = set(additional_observed or ())

    requests_now = current.requests
    requests_before = {
        (item[0], item[1]): value
        for item, value in (
            ((k[0], k[1]), v)
            for k, v in previous.get("requests", {}).items()
        )
    }

    all_keys = set(requests_now) | set(requests_before)
    deltas: dict[str, dict[str, float]] = {}

    for endpoint, status in all_keys:
        current_count = requests_now.get((endpoint, status), 0.0)
        previous_count = requests_before.get((endpoint, status), 0.0)
        delta = current_count - previous_count

        if delta < 0:
            # Counter reset/restart: use the current value for this interval.
            delta = max(0.0, current_count)

        if delta <= 0:
            continue

        group = deltas.setdefault(
            endpoint,
            {"total": 0.0, "errors": 0.0},
        )
        group["total"] += delta

        if status.isdigit() and int(status) >= 500:
            group["errors"] += delta
            code = int(status)
            incident_type = (
                "dependency_error" if code == 503 else "application_error"
            )

            fingerprint = _emit(
                store,
                target,
                incident_type,
                endpoint=endpoint,
                status_code=code,
                severity="critical",
                details={
                    "new_errors": delta,
                    "status_code": code,
                },
            )
            observed.add(fingerprint)

    # Evaluate error rates independently of individual 5xx events.
    for endpoint, counts in deltas.items():
        if counts["total"] < MIN_REQUESTS_FOR_ERROR_RATE:
            continue

        rate = counts["errors"] / counts["total"]

        if rate >= ERROR_RATE_THRESHOLD and counts["errors"] > 0:
            fingerprint = _emit(
                store,
                target,
                "high_error_rate",
                endpoint=endpoint,
                severity="critical",
                details={
                    "error_rate": round(rate, 4),
                    "errors": counts["errors"],
                    "requests": counts["total"],
                    "threshold": ERROR_RATE_THRESHOLD,
                },
            )
            observed.add(fingerprint)

    # Evaluate latency independently of error-rate detection.
    for endpoint, current_data in current.latency.items():
        previous_data = previous.get("latency", {}).get(
            endpoint,
            {"sum": 0.0, "count": 0.0},
        )

        new_count = (
            current_data["count"] - float(previous_data.get("count", 0))
        )
        new_sum = (
            current_data["sum"] - float(previous_data.get("sum", 0))
        )

        if new_count < 0 or new_sum < 0:
            # Histogram counter reset/restart.
            new_count = current_data["count"]
            new_sum = current_data["sum"]

        if new_count <= 0:
            continue

        average = new_sum / new_count

        if average > SLOW_THRESHOLD:
            fingerprint = _emit(
                store,
                target,
                "slow_request",
                endpoint=endpoint,
                severity="warning",
                details={
                    "average_duration_seconds": round(average, 3),
                    "threshold_seconds": SLOW_THRESHOLD,
                    "new_requests": new_count,
                },
            )
            observed.add(fingerprint)

    # Recovery evaluation must run once after all signals are collected.
    _resolve_healthy(store, target, observed)


def check_health(target: dict[str, str], store: StateStore) -> bool:
    url = urljoin(target["base_url"], target["health_path"].lstrip("/"))

    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()

        try:
            body = response.json()
        except ValueError:
            body = {}

        if isinstance(body, dict) and str(body.get("status", "")).lower() in (
            "unhealthy", "error", "failed"
        ):
            raise requests.HTTPError(
                f"Health endpoint reported status: {body.get('status')}"
            )

        return True

    except requests.RequestException as exc:
        _emit(
            store,
            target,
            "service_unavailable",
            severity="critical",
            details={"url": url, "error": str(exc)},
        )
        return False


def deliver_pending_incidents(store: StateStore) -> None:
    for row in store.due_events(OUTBOX_BATCH_SIZE):
        try:
            payload = json.loads(row["payload"])

            response = requests.post(
                INCIDENT_API_URL,
                json=payload,
                headers={
                    "X-Detector-Token": DETECTOR_INGEST_TOKEN,
                    "X-Detector-Event-ID": row["id"],
                },
                timeout=REQUEST_TIMEOUT,
            )
            response.raise_for_status()

            body = response.json()

            if not isinstance(body, dict) or body.get("accepted") is not True:
                raise ValueError(
                    "Incident API did not confirm event acceptance"
                )

            if payload.get("state") == "active" and not body.get("id"):
                raise ValueError(
                    "Incident API accepted an active event without an incident id"
                )

            store.mark_delivered(row["id"])
            logger.info(
                "Delivered %s incident event %s; incident_id=%s",
                payload.get("state"),
                row["id"],
                body.get("id"),
            )

        except (requests.RequestException, ValueError) as exc:
            store.mark_failed(row, str(exc))
            logger.exception(
                "Incident delivery failed; durable outbox will retry"
            )


def _snapshot_to_json(snapshot: MetricSnapshot) -> dict[str, Any]:
    return {
"requests": {f"{k[0]}\u001f{k[1]}": v for k, v in snapshot.requests.items()},
"latency": snapshot.latency,
}


def _snapshot_from_json(value: dict[str, Any]) -> dict[str, Any]:
    return {
"requests": {
    tuple(key.split("\u001f", 1)): float(amount)
    for key, amount in value.get("requests", {}).items()
},
"latency": value.get("latency", {}),
}


def monitor_target(target: dict[str, str], store: StateStore) -> None:
    health_ok = check_health(target, store)
    health_fingerprint = _fingerprint(target["name"], "service_unavailable", None, None)
    additional_observed = set() if health_ok else {health_fingerprint}
    metrics_url = urljoin(target["base_url"], target["metrics_path"].lstrip("/"))
    try:
        snapshot = collect_metrics(metrics_url)
        previous_raw = store.get_json(f"snapshot:{target['name']}")
        if previous_raw is not None:
            previous = _snapshot_from_json(previous_raw)
            detect_changes(target, previous, snapshot, store, additional_observed)
            store.set_json(f"snapshot:{target['name']}", _snapshot_to_json(snapshot))
        else:
            _resolve_healthy(store, target, additional_observed)
            store.set_json(f"snapshot:{target['name']}", _snapshot_to_json(snapshot))
    except requests.RequestException as exc:
        if health_ok:
            _emit(store, target, "metrics_unavailable", severity="warning",
            details={"metrics_url": metrics_url, "error": str(exc)})
            _resolve_healthy(store, target, additional_observed)


def main() -> None:
    targets = load_targets()
    store = StateStore(STATE_PATH)

    logger.info(
        "Detector started: targets=%s poll_interval=%ss",
        [target["name"] for target in targets],
        POLL_INTERVAL,
    )

    try:
        while True:
            cycle_started = time.monotonic()

            for target in targets:
                try:
                    monitor_target(target, store)
                except Exception:
                    logger.exception(
                        "Monitoring cycle failed for target %s",
                        target["name"],
                    )

            try:
                deliver_pending_incidents(store)
            except Exception:
                logger.exception("Unexpected incident delivery failure")

            elapsed = time.monotonic() - cycle_started
            time.sleep(max(0.0, POLL_INTERVAL - elapsed))

    finally:
        store.close()


if __name__ == "__main__":
    main()
