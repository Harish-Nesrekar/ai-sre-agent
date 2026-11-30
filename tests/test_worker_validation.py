
import ast
import importlib.util
import os
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
WORKER_DIR = ROOT / "apps" / "worker"
WORKER_FILE = WORKER_DIR / "main.py"

# The worker requires DATABASE_URL during module initialization.
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql://test:test@localhost:5432/test",
)

# Resolve repository_tools.py from the worker directory regardless of pytest's
# import path ordering.
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

spec = importlib.util.spec_from_file_location(
    "sre_worker_validation_under_test",
    WORKER_FILE,
)
if spec is None or spec.loader is None:
    raise RuntimeError("Could not load worker module for validation tests")

worker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = worker
spec.loader.exec_module(worker)


CRASH_TEST = '''
import unittest
from fastapi.testclient import TestClient
from apps.demo.main import app

class TestDemoCrashEndpoint(unittest.TestCase):
    def test_demo_crash(self):
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/demo/crash")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(
            response.json(),
            {"detail": "Simulated application failure"}
        )
'''

OK_TEST = '''
import unittest
from fastapi.testclient import TestClient
from apps.demo.main import app

class TestDemoOKEndpoint(unittest.TestCase):
    def test_demo_ok(self):
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/demo/ok")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "success")
'''

STATUS_ONLY_TEST = '''
import unittest
from fastapi.testclient import TestClient
from apps.demo.main import app

class TestDemoCrashEndpoint(unittest.TestCase):
    def test_demo_crash(self):
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/demo/crash")
        self.assertEqual(response.status_code, 500)
'''


def test_valid_crash_reproduction_with_dictionary():
    assert worker.validate_reproduction_test(
        CRASH_TEST,
        "/demo/crash",
        500,
        {"detail": "Simulated application failure"},
    ) is True


def test_valid_demo_ok_regression():
    assert worker.validate_reproduction_test(
        OK_TEST,
        "/demo/ok",
        200,
        {"status": "success"},
    ) is True


def test_valid_status_only_reproduction():
    assert worker.validate_reproduction_test(
        STATUS_ONLY_TEST,
        "/demo/crash",
        500,
    ) is True


def test_rejects_unsupported_endpoint():
    with pytest.raises(ValueError, match="Unsupported reproduction endpoint"):
        worker.validate_reproduction_test(
            CRASH_TEST,
            "/admin/delete",
            500,
        )


def test_rejects_wrong_expected_status():
    with pytest.raises(ValueError, match="expected HTTP status"):
        worker.validate_reproduction_test(
            CRASH_TEST,
            "/demo/crash",
            503,
            {"detail": "Simulated application failure"},
        )



def test_rejects_unsupported_python_syntax():
    needle = "        response = client.get"

    assert needle in CRASH_TEST, "Test injection point not found"

    malicious_test = CRASH_TEST.replace(
        needle,
        "        if True:\n"
        "            pass\n"
        "        response = client.get",
        1,
    )

    with pytest.raises(ValueError, match="unsupported Python syntax"):
        worker.validate_reproduction_test(
            malicious_test,
            "/demo/crash",
            500,
            {"detail": "Simulated application failure"},
        )



def test_rejects_additional_import():
    invalid_test = CRASH_TEST.replace(
        "import unittest",
        "import unittest\\nimport subprocess",
    )

    with pytest.raises(ValueError):
        worker.validate_reproduction_test(
            invalid_test,
            "/demo/crash",
            500,
            {"detail": "Simulated application failure"},
        )


def test_rejects_mismatched_json_contract():
    with pytest.raises(ValueError, match="JSON assertion"):
        worker.validate_reproduction_test(
            CRASH_TEST,
            "/demo/crash",
            500,
            {"detail": "Incorrect response"},
        )


def test_accepts_safe_patch_source():
    source = '''
    import json

    def handler():
        return json.dumps({"ok": True})
        '''
    result = worker.validate_patched_source(source)
    assert isinstance(result, ast.Module)


def test_rejects_dangerous_patch_call():
    source = '''
    def handler():
        return eval("1 + 1")
        '''
    with pytest.raises(ValueError, match="disallowed call"):
        worker.validate_patched_source(source)


def test_rejects_disallowed_patch_import():
    source = '''
    import subprocess

    def handler():
        return True
        '''
    with pytest.raises(ValueError, match="disallowed module"):
        worker.validate_patched_source(source)


def test_rejects_relative_patch_import():
    source = '''
    from .internal import helper

    def handler():
        return helper()
        '''
    with pytest.raises(ValueError, match="disallowed module"):
        worker.validate_patched_source(source)


class FakeGeminiAPIError(Exception):
    def __init__(self, code):
        super().__init__(f"Gemini API error {code}")
        self.code = code


class FakeGeminiResponse:
    def __init__(self, text='{"ok": true}'):
        self.text = text


class FakeGeminiModels:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.requested_models = []

    def generate_content(self, model, contents, config):
        self.requested_models.append(model)
        outcome = self.outcomes.pop(0)

        if isinstance(outcome, Exception):
            raise outcome

        return outcome


class FakeGeminiClient:
    def __init__(self, outcomes):
        self.models = FakeGeminiModels(outcomes)


def test_gemini_success_without_fallback(monkeypatch):
    client = FakeGeminiClient([FakeGeminiResponse()])

    monkeypatch.setattr(worker, "GEMINI_MODEL", "primary-model")
    monkeypatch.setattr(worker, "GEMINI_FALLBACK_MODEL", "")
    monkeypatch.setattr(worker, "GEMINI_MAX_ATTEMPTS", 2)

    response, model = worker.generate_gemini_response(client, "test")

    assert response.text == '{"ok": true}'
    assert model == "primary-model"
    assert client.models.requested_models == ["primary-model"]


def test_gemini_uses_fallback_after_primary_transient_failure(monkeypatch):
    client = FakeGeminiClient([
        FakeGeminiAPIError(503),
        FakeGeminiResponse(),
    ])

    monkeypatch.setattr(worker, "APIError", FakeGeminiAPIError)
    monkeypatch.setattr(worker, "GEMINI_MODEL", "primary-model")
    monkeypatch.setattr(worker, "GEMINI_FALLBACK_MODEL", "fallback-model")
    monkeypatch.setattr(worker, "GEMINI_MAX_ATTEMPTS", 1)

    response, model = worker.generate_gemini_response(client, "test")

    assert response.text == '{"ok": true}'
    assert model == "fallback-model"
    assert client.models.requested_models == [
        "primary-model",
        "fallback-model",
    ]


def test_gemini_transient_failure_is_retryable(monkeypatch):
    client = FakeGeminiClient([FakeGeminiAPIError(503)])

    monkeypatch.setattr(worker, "APIError", FakeGeminiAPIError)
    monkeypatch.setattr(worker, "GEMINI_MODEL", "primary-model")
    monkeypatch.setattr(worker, "GEMINI_FALLBACK_MODEL", "")
    monkeypatch.setattr(worker, "GEMINI_MAX_ATTEMPTS", 1)

    with pytest.raises(worker.RetryableGeminiError):
        worker.generate_gemini_response(client, "test")


def test_gemini_permanent_error_is_not_retried(monkeypatch):
    client = FakeGeminiClient([FakeGeminiAPIError(400)])

    monkeypatch.setattr(worker, "APIError", FakeGeminiAPIError)
    monkeypatch.setattr(worker, "GEMINI_MODEL", "primary-model")
    monkeypatch.setattr(worker, "GEMINI_FALLBACK_MODEL", "")
    monkeypatch.setattr(worker, "GEMINI_MAX_ATTEMPTS", 2)

    with pytest.raises(FakeGeminiAPIError):
        worker.generate_gemini_response(client, "test")

        assert len(client.models.requested_models) == 1


def test_gemini_rejects_empty_response(monkeypatch):
    client = FakeGeminiClient([FakeGeminiResponse("   ")])

    monkeypatch.setattr(worker, "GEMINI_MODEL", "primary-model")
    monkeypatch.setattr(worker, "GEMINI_FALLBACK_MODEL", "")

    with pytest.raises(ValueError, match="empty response"):
        worker.generate_gemini_response(client, "test")


def test_gemini_rejects_malformed_json():
    with pytest.raises(ValueError, match="invalid JSON"):
        worker.parse_gemini_json("{not-valid-json}")


def make_analysis(classification="genuine_defect", confidence=0.95):
    return {
        "summary": "Test incident",
        "root_cause": "Test root cause",
        "evidence": [],
        "severity": "high",
        "confidence": confidence,
        "recommended_remediation": [],
        "reproduction_test": "Test reproduction",
        "reproduction_test_code": "",
        "incident_classification": classification,
    }


@pytest.mark.parametrize(
    "classification",
    ["uncertain", "intentional_simulation"],
)
def test_patch_generation_rejects_non_genuine_classification(classification):
    result = worker.generate_and_verify_patch(
        client=None,
        incident={"endpoint": "/demo/ok", "status_code": 500},
        analysis=make_analysis(classification=classification),
        model=None,
    )

    assert result["status"] == "not_supported"


@pytest.mark.parametrize("confidence", [0.0, 0.50, 0.79, True])
def test_patch_generation_rejects_low_or_invalid_confidence(confidence):
    result = worker.generate_and_verify_patch(
        client=None,
        incident={"endpoint": "/demo/ok", "status_code": 500},
        analysis=make_analysis(confidence=confidence),
        model=None,
    )

    assert result["status"] == "not_supported"


def test_patch_generation_rejects_unsupported_endpoint():
    result = worker.generate_and_verify_patch(
        client=None,
        incident={"endpoint": "/demo/crash", "status_code": 500},
        analysis=make_analysis(),
        model=None,
    )

    assert result["status"] == "not_supported"


def test_classification_safeguard_marks_unsupported_incident_uncertain():
    analysis = make_analysis()

    result = worker.apply_classification_safeguard(
        analysis,
        {"endpoint": "/api/orders", "status_code": 500},
        logs="Internal server error",
        repository_context={},
    )

    assert result["incident_classification"] == "uncertain"
    assert result["evidence"]


def test_classification_safeguard_detects_intentional_simulation():
    analysis = make_analysis()

    source = (
        "/demo/crash: intentional demonstration exception"
    )
    logs = "intentional demonstration exception"

    result = worker.apply_classification_safeguard(
        analysis,
        {"endpoint": "/demo/crash", "status_code": 500},
        logs=logs,
        repository_context={"relevant_source_files": source},
    )

    assert result["incident_classification"] == "intentional_simulation"


def test_classification_safeguard_uses_demo_regression_contract(monkeypatch):
    analysis = make_analysis()

    regression_contract = """
    self.client.get("/demo/ok")
    self.assertEqual(response.status_code, 200)
    self.assertEqual(response.json()["status"], "success")
    """

    monkeypatch.setattr(
        worker,
        "load_regression_test",
        lambda: regression_contract,
    )

    result = worker.apply_classification_safeguard(
        analysis,
        {"endpoint": "/demo/ok", "status_code": 500},
        logs="HTTP 500",
        repository_context={},
    )

    assert result["incident_classification"] == "genuine_defect"



def test_demo_ok_missing_regression_contract_fails_closed(monkeypatch):
    analysis = make_analysis()
    monkeypatch.setattr(worker, "load_regression_test", lambda: "")

    result = worker.apply_classification_safeguard(
        analysis,
        {"endpoint": "/demo/ok", "status_code": 500},
        logs="HTTP 500",
        repository_context={},
    )
    assert result["incident_classification"] == "uncertain"

def test_javascript_patch_source_is_accepted_for_isolated_sandbox_validation():
    source = "export function healthy() { return true; }"
    assert worker.validate_patched_source(source, language="javascript") == source


def test_javascript_patch_source_rejects_nul_bytes():
    with pytest.raises(ValueError, match="NUL byte"):
        worker.validate_patched_source("export const value = '\x00';", language="javascript")


def _browser_incident(source, path="app.js", line_number=1, error_name="missing"):
    source_lines = source.splitlines()
    source_line = (
        source_lines[line_number - 1]
        if 1 <= line_number <= len(source_lines)
        else ""
    )
    column_number = source_line.index(error_name) + 1 if error_name in source_line else 1
    return {
        "endpoint": None,
        "status_code": None,
        "details": {
            "source": "playwright-browser-monitor",
            "browser_event_type": "pageerror",
            "repository": "owner/repository",
            "correlated_source_path": path,
            "message": f"ReferenceError: {error_name} is not defined",
            "stack": (
                f"ReferenceError: {error_name} is not defined\n"
                f"    at check (https://owner.github.io/site/{path}:"
                f"{line_number}:{column_number})"
            ),
        },
    }


def _browser_source_item(source, path="app.js"):
    import hashlib
    return {
        "path": path,
        "source": source,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
    }


def test_browser_pageerror_requires_exact_repository_source_correlation():
    source = "const result = missing();"
    incident = _browser_incident(source)
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": ["Correlated JavaScript page error"],
        "recommended_remediation": [],
    }

    blocked = worker.apply_classification_safeguard(
        analysis.copy(), incident, "", {}, source_files=[]
    )
    assert blocked["incident_classification"] == "uncertain"

    allowed = worker.apply_classification_safeguard(
        analysis.copy(),
        incident,
        "",
        {},
        source_files=[_browser_source_item(source)],
    )
    assert allowed["incident_classification"] == "genuine_defect"
    assert any("SHA-256-verified source line" in item for item in allowed["evidence"])


def test_browser_explicit_intentional_bug_marker_overrides_ai_genuine_classification():
    source = "// INTENTIONAL BUG: controlled browser simulation\nconst result = missing();"
    incident = _browser_incident(source, line_number=2)
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": [],
        "recommended_remediation": [],
    }

    result = worker.apply_classification_safeguard(
        analysis,
        incident,
        "",
        {},
        source_files=[_browser_source_item(source)],
    )
    assert result["incident_classification"] == "intentional_simulation"
    assert any("explicit intentional" in item for item in result["evidence"])


def test_browser_stack_line_must_exist_in_immutable_source():
    source = "const result = missing();"
    incident = _browser_incident(source, line_number=9)
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": [],
        "recommended_remediation": [],
    }

    result = worker.apply_classification_safeguard(
        analysis,
        incident,
        "",
        {},
        source_files=[_browser_source_item(source)],
    )
    assert result["incident_classification"] == "uncertain"


def test_browser_source_digest_must_match_before_classification():
    source = "const result = missing();"
    incident = _browser_incident(source)
    item = _browser_source_item(source)
    item["source_sha256"] = "0" * 64
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": [],
        "recommended_remediation": [],
    }

    result = worker.apply_classification_safeguard(
        analysis,
        incident,
        "",
        {},
        source_files=[item],
    )
    assert result["incident_classification"] == "uncertain"


def test_browser_uncertain_model_classification_is_not_promoted():
    source = "const result = missing();"
    incident = _browser_incident(source)
    analysis = {
        "incident_classification": "uncertain",
        "evidence": [],
        "recommended_remediation": [],
    }

    result = worker.apply_classification_safeguard(
        analysis,
        incident,
        "",
        {},
        source_files=[_browser_source_item(source)],
    )
    assert result["incident_classification"] == "uncertain"


def test_browser_console_error_without_source_location_is_not_patch_eligible():
    source = "const result = missing();"
    incident = _browser_incident(source)
    incident["details"]["browser_event_type"] = "console"
    incident["details"]["stack"] = ""
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": [],
        "recommended_remediation": [],
    }

    result = worker.apply_classification_safeguard(
        analysis,
        incident,
        "",
        {},
        source_files=[_browser_source_item(source)],
    )
    assert result["incident_classification"] == "uncertain"

def test_browser_source_hint_strips_github_pages_target_prefix():
    incident = {
        "details": {
            "source": "playwright-browser-monitor",
            "target_url": "https://owner.github.io/site/",
            "stack": "ReferenceError: missing\\n at check (https://owner.github.io/site/app.js:7:20)",
        }
    }
    candidates = [
        {"path": "index.html", "source": "<html></html>"},
        {"path": "app.js", "source": "function check(){ missing(); }"},
        {"path": "other/app.js", "source": "function check(){ return true; }"},
    ]
    match = worker.browser_source_path_hint(incident, candidates)
    assert match["path"] == "app.js"


def test_browser_source_hint_does_not_fall_back_to_ambiguous_basename():
    incident = {
        "details": {
            "source": "playwright-browser-monitor",
            "target_url": "https://owner.github.io/site/",
            "stack": "ReferenceError: missing\\n at check (https://owner.github.io/site/assets/unknown.js:7:20)",
        }
    }
    candidates = [
        {"path": "apps/one/app.js", "source": "one"},
        {"path": "apps/two/app.js", "source": "two"},
    ]
    assert worker.browser_source_path_hint(incident, candidates) is None


def test_browser_navigation_failure_is_not_eligible_for_code_repair():
    analysis = {
        "incident_classification": "genuine_defect",
        "evidence": [],
        "recommended_remediation": [],
    }
    incident = {
        "details": {
            "source": "playwright-browser-monitor",
            "browser_event_type": "navigation",
            "repository": "owner/repository",
        },
    }
    result = worker.apply_classification_safeguard(analysis, incident, "", {})
    assert result["incident_classification"] == "uncertain"
