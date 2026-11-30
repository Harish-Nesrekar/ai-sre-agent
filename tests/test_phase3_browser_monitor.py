"""Regression tests for the Phase 3 browser monitor's durable incident lifecycle."""
import importlib.util
import json
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("BROWSER_MONITOR_TOKEN", "test-browser-monitor-token")

spec = importlib.util.spec_from_file_location(
    "phase3_browser_monitor", ROOT / "apps" / "browser-monitor" / "main.py"
)
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


def target():
    return {
        "id": "target-123",
        "repository": "owner/repository",
        "target_url": "https://example.com",
    }


def test_browser_errors_are_classified_and_persisted(tmp_path):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    try:
        monitor.record_active(
            connection, target(), "pageerror", "TypeError: x is undefined",
            "https://example.com/app", "TypeError: x is undefined\\n at app.js:10",
        )
        incident = connection.execute("SELECT * FROM incidents").fetchone()
        queued = connection.execute("SELECT payload FROM outbox").fetchone()
        assert incident["incident_type"] == "javascript_runtime_error"
        assert json.loads(queued["payload"])["incident_type"] == "javascript_runtime_error"
        details = json.loads(incident["details"])
        assert details["repository"] == "owner/repository"
        assert details["browser_event_type"] == "pageerror"
    finally:
        connection.close()


def test_navigation_errors_are_not_mislabeled_as_javascript_errors(tmp_path):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    try:
        monitor.record_active(
            connection, target(), "navigation", "net::ERR_CONNECTION_TIMED_OUT",
            "https://example.com", "",
        )
        incident = connection.execute("SELECT incident_type FROM incidents").fetchone()
        payload = json.loads(connection.execute("SELECT payload FROM outbox").fetchone()[0])
        assert incident[0] == "browser_navigation_error"
        assert payload["incident_type"] == "browser_navigation_error"
    finally:
        connection.close()


def test_incident_recovers_only_after_configured_healthy_polls(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    monkeypatch.setattr(monitor, "RECOVERY_POLLS", 2)
    connection = monitor.db()
    try:
        monitor.record_active(
            connection, target(), "pageerror", "TypeError: broken",
            "https://example.com", "TypeError: broken",
        )
        connection.commit()
        monitor.finish_poll(connection, "target-123", set())
        state = connection.execute("SELECT active, healthy_polls FROM incidents").fetchone()
        assert tuple(state) == (1, 1)
        monitor.finish_poll(connection, "target-123", set())
        state = connection.execute("SELECT active, healthy_polls FROM incidents").fetchone()
        assert tuple(state) == (0, 2)
        states = [json.loads(row[0])["state"] for row in connection.execute("SELECT payload FROM outbox ORDER BY created_at")]
        assert states == ["active", "resolved"]
    finally:
        connection.close()


class FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            error = monitor.requests.HTTPError(f"HTTP {self.status_code}")
            error.response = self
            raise error


def test_permanent_outbox_rejection_does_not_block_later_events(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    calls = []

    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("poison", "{}", 1.0),
    )
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("healthy", "{}", 2.0),
    )
    connection.commit()

    def post(url, **kwargs):
        event_id = kwargs["headers"]["X-Detector-Event-ID"]
        calls.append(event_id)
        return FakeResponse(400 if event_id == "poison" else 200)

    monkeypatch.setattr(monitor.requests, "post", post)
    try:
        monitor.deliver(connection)
        assert calls == ["poison", "healthy"]
        poison = connection.execute(
            "SELECT dead_lettered_at, last_error FROM outbox WHERE event_id='poison'"
        ).fetchone()
        assert poison["dead_lettered_at"] is not None
        assert "Permanent API rejection" in poison["last_error"]
        assert connection.execute(
            "SELECT 1 FROM outbox WHERE event_id='healthy'"
        ).fetchone() is None
    finally:
        connection.close()


def test_transient_outbox_failure_is_retried_with_backoff(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("transient", "{}", time.time()),
    )
    connection.commit()
    calls = []

    def post(url, **kwargs):
        calls.append(kwargs["headers"]["X-Detector-Event-ID"])
        return FakeResponse(503)

    monkeypatch.setattr(monitor.requests, "post", post)
    try:
        monitor.deliver(connection)
        row = connection.execute(
            "SELECT attempts,next_attempt_at,dead_lettered_at FROM outbox WHERE event_id='transient'"
        ).fetchone()
        assert row["attempts"] == 1
        assert row["next_attempt_at"] > time.time()
        assert row["dead_lettered_at"] is None
        monitor.deliver(connection)
        assert calls == ["transient"]
    finally:
        connection.close()



def test_transient_failure_preserves_event_order_for_same_incident(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("active-event", json.dumps({"fingerprint": "same"}), 1.0),
    )
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("resolved-event", json.dumps({"fingerprint": "same"}), 2.0),
    )
    connection.commit()
    calls = []

    def post(url, **kwargs):
        calls.append(kwargs["headers"]["X-Detector-Event-ID"])
        return FakeResponse(503)

    monkeypatch.setattr(monitor.requests, "post", post)
    try:
        monitor.deliver(connection)
        assert calls == ["active-event"]
        remaining = connection.execute(
            "SELECT event_id FROM outbox ORDER BY created_at"
        ).fetchall()
        assert [row["event_id"] for row in remaining] == [
            "active-event", "resolved-event"
        ]
    finally:
        connection.close()



def test_target_interval_is_respected(tmp_path):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    target_data = {
        "id": "target-interval",
        "check_interval_seconds": 300,
    }
    try:
        assert monitor.target_is_due(connection, target_data, now=1000)
        monitor.mark_target_checked(connection, "target-interval", checked_at=1000)
        assert not monitor.target_is_due(connection, target_data, now=1299)
        assert monitor.target_is_due(connection, target_data, now=1300)
    finally:
        connection.close()



def test_redirect_response_is_not_treated_as_success(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("redirected", json.dumps({"fingerprint": "redirect-fp"}), time.time()),
    )
    connection.commit()
    calls = []

    def post(url, **kwargs):
        calls.append(kwargs.get("allow_redirects"))
        return FakeResponse(302)

    monkeypatch.setattr(monitor.requests, "post", post)
    try:
        monitor.deliver(connection)
        row = connection.execute(
            "SELECT attempts,dead_lettered_at FROM outbox WHERE event_id='redirected'"
        ).fetchone()
        assert calls == [False]
        assert row["attempts"] == 1
        assert row["dead_lettered_at"] is None
    finally:
        connection.close()



def test_auth_failure_is_retried_instead_of_dead_lettered(tmp_path, monkeypatch):
    monitor.STATE_PATH = str(tmp_path / "monitor.sqlite3")
    connection = monitor.db()
    connection.execute(
        "INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
        ("auth-failure", json.dumps({"fingerprint": "auth-fp"}), time.time()),
    )
    connection.commit()
    monkeypatch.setattr(
        monitor.requests,
        "post",
        lambda *a, **k: FakeResponse(401),
    )
    try:
        monitor.deliver(connection)
        row = connection.execute(
            "SELECT attempts,dead_lettered_at,next_attempt_at FROM outbox WHERE event_id='auth-failure'"
        ).fetchone()
        assert row["attempts"] == 1
        assert row["dead_lettered_at"] is None
        assert row["next_attempt_at"] > time.time()
    finally:
        connection.close()
