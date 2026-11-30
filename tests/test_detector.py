import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from apps.detector import main as detector


class DetectorDurableOutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = detector.StateStore(str(Path(self.temp_dir.name) / "state.sqlite3"))
        self.target = {
            "name": "test-service",
            "base_url": "http://service:8000/",
            "health_path": "/health",
            "metrics_path": "/metrics",
        }

    def tearDown(self):
        self.store.close()
        self.temp_dir.cleanup()

    @patch("apps.detector.main.requests.post")
    def test_successful_delivery_removes_event_from_outbox(self, mock_post):
        mock_post.return_value = Mock(status_code=200, json=lambda: {"accepted": True, "id": "incident-123"})
        mock_post.return_value.raise_for_status.return_value = None
        detector._emit(self.store, self.target, "application_error", endpoint="/demo/ok", status_code=500)

        self.assertEqual(len(self.store.due_events(10)), 1)
        detector.deliver_pending_incidents(self.store)
        self.assertEqual(len(self.store.due_events(10)), 0)
        self.assertEqual(mock_post.call_count, 1)
        self.assertEqual(mock_post.call_args.kwargs["headers"]["X-Detector-Token"], detector.DETECTOR_INGEST_TOKEN)

    @patch("apps.detector.main.requests.post")
    def test_failed_delivery_remains_durable_and_increments_attempts(self, mock_post):
        mock_post.side_effect = detector.requests.ConnectionError("API unavailable")
        detector._emit(self.store, self.target, "application_error", endpoint="/demo/ok", status_code=500)
        event_id = self.store.due_events(1)[0]["id"]

        detector.deliver_pending_incidents(self.store)
        row = self.store.connection.execute("SELECT attempts,last_error FROM detector_outbox WHERE id=?", (event_id,)).fetchone()
        self.assertEqual(row["attempts"], 1)
        self.assertIn("API unavailable", row["last_error"])

    @patch("apps.detector.main.requests.post")
    def test_failed_delivery_can_be_retried_successfully(self, mock_post):
        failed = detector.requests.ConnectionError("Temporary outage")
        success = Mock(status_code=200, json=lambda: {"accepted": True, "id": "incident-456"})
        success.raise_for_status.return_value = None
        mock_post.side_effect = [failed, success]
        detector._emit(self.store, self.target, "application_error", endpoint="/demo/ok", status_code=500)

        detector.deliver_pending_incidents(self.store)
        self.store.connection.execute("UPDATE detector_outbox SET next_attempt_at=0")
        self.store.connection.commit()
        detector.deliver_pending_incidents(self.store)

        self.assertEqual(len(self.store.due_events(10)), 0)
        self.assertEqual(mock_post.call_count, 2)

    def test_outbox_survives_store_reopen(self):
        detector._emit(self.store, self.target, "application_error", endpoint="/demo/ok", status_code=500)
        self.store.close()
        self.store = detector.StateStore(str(Path(self.temp_dir.name) / "state.sqlite3"))
        self.assertEqual(len(self.store.due_events(10)), 1)
        payload = json.loads(self.store.due_events(1)[0]["payload"])
        self.assertEqual(payload["state"], "active")
        self.assertEqual(payload["service"], "test-service")
    def test_http_recovery_does_not_resolve_browser_incident(self):
        browser_target = {
            **self.target,
            "name": "browser:test-service",
        }

        fingerprint = detector._emit(
            self.store,
            browser_target,
            "javascript_runtime_error",
            endpoint="/",
            severity="critical",
            details={
                "recovery_scope": "browser",
                "error": "ReferenceError: getApplicationHealth is not defined",
            },
        )

        detector._resolve_healthy(
            self.store,
            self.target,
            observed_fingerprints=set(),
            recovery_scope="browser",
        )

        active = self.store.get_json("active_incidents", {})
        self.assertIn(fingerprint, active)
        for _ in range(detector.RECOVERY_POLLS):
            detector._resolve_healthy(
            self.store,
            self.target,
            observed_fingerprints=set(),
            recovery_scope="browser",
        )

        active = self.store.get_json("active_incidents", {})
        self.assertNotIn(fingerprint, active)

    def test_http_recovery_does_not_resolve_browser_incident(self):
        fingerprint = detector._emit(
            self.store,
            self.target,
            "javascript_runtime_error",
            endpoint="/",
            severity="critical",
            details={
                "recovery_scope": "browser",
                "error": "ReferenceError: getApplicationHealth is not defined",
            },
        )

    # HTTP recovery must not resolve a browser incident.
        for _ in range(detector.RECOVERY_POLLS):
            detector._resolve_healthy(
                self.store,
                self.target,
                observed_fingerprints=set(),
                recovery_scope="http",
            )

        active = self.store.get_json("active_incidents", {})
        self.assertIn(fingerprint, active)

        # Successful browser observations can resolve it.
        for _ in range(detector.RECOVERY_POLLS):
            detector._resolve_healthy(
                self.store,
                self.target,
                observed_fingerprints=set(),
                recovery_scope="browser",
            )

        active = self.store.get_json("active_incidents", {})
        self.assertNotIn(fingerprint, active)

if __name__ == "__main__":
    unittest.main()
