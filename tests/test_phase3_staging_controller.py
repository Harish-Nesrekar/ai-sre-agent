"""Unit tests for the staging controller's API-mediated verification contract."""
import base64
import importlib.util
import json
import os
import sys
import types
from pathlib import Path
from uuid import UUID

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("STAGING_CONTROLLER_TOKEN", "test-staging-token")


class FakeDockerClient:
    def ping(self):
        return True


docker_stub = types.ModuleType("docker")
docker_stub.from_env = lambda: FakeDockerClient()
docker_stub.errors = types.SimpleNamespace(NotFound=type("NotFound", (Exception,), {}))
sys.modules["docker"] = docker_stub

spec = importlib.util.spec_from_file_location(
    "phase3_staging_controller_under_test",
    ROOT / "staging_controller" / "main.py",
)
controller = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = controller
spec.loader.exec_module(controller)


SHA = "a" * 40
WORKSPACE_ID = UUID("11111111-1111-4111-8111-111111111111")


def deploy_body(**overrides):
    values = {
        "deployment_id": "deployment-1",
        "workspace_id": WORKSPACE_ID,
        "repository": "owner/repo",
        "pull_request_number": 7,
        "head_sha": SHA,
        "approval_mode": "dual",
    }
    values.update(overrides)
    return controller.DeployRequest(**values)


class FakeResponse:
    def __init__(self, value):
        self.body = json.dumps(value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.body[:limit]


def test_staging_controller_requests_verified_source_from_api_without_github_token(monkeypatch):
    calls = []
    source = "from fastapi import FastAPI\napp = FastAPI()\n"

    def fake_urlopen(request, timeout):
        calls.append((request, timeout))
        return FakeResponse({
            "repository": "owner/repo",
            "pull_request_number": 7,
            "head_sha": SHA,
            "source_base64": base64.b64encode(source.encode()).decode("ascii"),
        })

    monkeypatch.setattr(controller, "TOKEN", "staging-internal-token")
    monkeypatch.setattr(controller, "STAGING_API_URL", "http://api:8000")
    monkeypatch.setattr(controller.urllib.request, "urlopen", fake_urlopen)

    result = controller.get_verified_source(deploy_body())

    assert result == source.encode()
    request, timeout = calls[0]
    payload = json.loads(request.data)
    assert request.full_url == "http://api:8000/internal/staging/source"
    assert request.get_header("Authorization") == "Bearer staging-internal-token"
    assert payload == {
        "workspace_id": str(WORKSPACE_ID),
        "repository": "owner/repo",
        "pull_request_number": 7,
        "head_sha": SHA,
        "approval_mode": "dual",
    }
    assert "github_token" not in payload


def test_staging_controller_rejects_api_response_for_different_commit(monkeypatch):
    monkeypatch.setattr(controller, "TOKEN", "staging-internal-token")
    monkeypatch.setattr(
        controller.urllib.request,
        "urlopen",
        lambda *a, **k: FakeResponse({
            "repository": "owner/repo",
            "pull_request_number": 7,
            "head_sha": "b" * 40,
            "source_base64": base64.b64encode(b"print(1)").decode("ascii"),
        }),
    )

    with pytest.raises(HTTPException) as error:
        controller.get_verified_source(deploy_body())
    assert error.value.status_code == 409


def test_staging_controller_preserves_api_approval_rejection(monkeypatch):
    def reject(*args, **kwargs):
        raise controller.urllib.error.HTTPError(
            "http://api:8000/internal/staging/source",
            409,
            "Conflict",
            {},
            None,
        )

    monkeypatch.setattr(controller, "TOKEN", "staging-internal-token")
    monkeypatch.setattr(controller.urllib.request, "urlopen", reject)

    with pytest.raises(HTTPException) as error:
        controller.get_verified_source(deploy_body())
    assert error.value.status_code == 409


def test_staging_revalidates_pr_after_health_check_before_activation():
    source = (ROOT / "staging_controller" / "main.py").read_text()
    deploy_body_source = source[source.index("def _deploy_locked"):source.index('@app.post("/deploy")')]
    health_index = deploy_body_source.index("if not health_check(created_container)")
    verify_indices = [
        index for index in range(len(deploy_body_source))
        if deploy_body_source.startswith("get_verified_source(body)", index)
    ]
    activation_index = deploy_body_source.index("INSERT OR REPLACE INTO staging_deployments")
    assert len(verify_indices) == 2
    assert health_index < verify_indices[1] < activation_index


def test_staging_controller_has_no_github_credential_field_or_direct_github_client():
    source = (ROOT / "staging_controller" / "main.py").read_text()
    assert "github_token" not in source
    assert "https://api.github.com" not in source
    assert "STAGING_API_URL" in source
