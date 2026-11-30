from pathlib import Path
import ast

ROOT = Path(__file__).resolve().parents[1]

def test_internal_repository_discovery_route_exists():
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    tree = ast.parse(source)
    assert any(isinstance(n, ast.AsyncFunctionDef) and n.name == "discover_repository_sources" for n in tree.body)
    assert '"/internal/repository-sources"' in source

def test_patch_submission_is_path_and_sha_bound():
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    assert "source_path" in source and "base_sha" in source and "source_sha256" in source
    assert "Default branch advanced after source discovery" in source

def test_worker_uses_remote_discovery_not_demo_source_constant():
    source = (ROOT / "apps/worker/main.py").read_text()
    assert "discover_repository_sources" in source
    assert "selected_path" in source
    assert "apps/demo/main.py" not in source[source.index("def generate_and_verify_patch"):source.index("def investigate_incident")]

def test_api_middleware_authenticates_both_internal_endpoints():
    source = (ROOT / "apps/api/main.py").read_text()
    assert '"/internal/patch-submissions", "/internal/repository-sources"' in source

def test_source_discovery_supports_javascript_and_typescript():
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    assert '".js"' in source and '".mjs"' in source and '".cjs"' in source
    assert '".ts"' in source and '".mts"' in source and '".cts"' in source


def test_worker_selects_language_specific_sandbox_and_regression_test():
    source = (ROOT / "apps/worker/main.py").read_text()
    assert 'call_sandbox(sandbox_files, language=language)' in source
    assert 'tests/patch-verification.test.js' in source
    assert 'tests/patch-verification.test.ts' in source
    assert 'playwright-browser-monitor' in source


def test_browser_monitor_has_dedicated_incident_authentication():
    source = (ROOT / "apps/api/main.py").read_text()
    assert 'x-browser-monitor-token' in source
    assert 'hmac.compare_digest' in source


def test_browser_monitor_uses_network_isolated_egress_proxy():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "browser-monitor:" in compose
    assert "egress-proxy:" in compose
    assert "monitor-network:" in compose
    assert "egress-network:" in compose
    monitor_section = compose.split("  browser-monitor:", 1)[1].split("  detector:", 1)[0]
    assert "networks: [monitor-network]" in monitor_section
    assert "BROWSER_MONITOR_EGRESS_PROXY: http://egress-proxy:3128" in monitor_section


def test_browser_investigation_discovers_remote_sources_before_classification():
    source = (ROOT / "apps/worker/main.py").read_text()
    investigate = source[source.index("def investigate_incident"):source.index("def process_task")]
    assert "remote_discovery = discover_repository_sources" in investigate
    assert "CONNECTED GITHUB REPOSITORY SOURCE SNAPSHOT" in investigate
    assert "discovery=remote_discovery" in investigate


def test_internal_browser_target_route_is_registered():
    route_source = (ROOT / "apps/api/monitoring_routes.py").read_text()
    api_source = (ROOT / "apps/api/main.py").read_text()
    assert '@router.get("/internal/browser-monitor/targets")' in route_source
    assert "app.include_router(monitoring_router)" in api_source
    assert '"/internal/browser-monitor/targets"' in api_source


def test_egress_proxy_blocks_private_and_reserved_destinations():
    proxy = (ROOT / "egress-proxy/squid.conf").read_text()
    assert "http_access deny blocked_dst" in proxy
    for network in ("10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"):
        assert network in proxy
    assert "acl Safe_ports port 443" in proxy
    assert "http_access deny !Safe_ports" in proxy


def _load_safe_source_path_policy():
    """Load the pure path-policy function without importing API dependencies."""
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    tree = ast.parse(source)
    wanted_assignments = {
        "_EXCLUDED_PARTS",
        "_EXCLUDED_NAMES",
        "_SUPPORTED_SOURCE_SUFFIXES",
        "_ROOT_BROWSER_SUFFIXES",
    }
    nodes = [
        node for node in tree.body
        if (
            isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id in wanted_assignments
                for target in node.targets
            )
        )
        or (isinstance(node, ast.FunctionDef) and node.name == "_safe_source_path")
    ]
    namespace = {}
    module = ast.Module(body=nodes, type_ignores=[])
    exec(compile(module, "github_patch_routes_path_policy.py", "exec"), namespace)
    return namespace["_safe_source_path"]


def test_source_discovery_accepts_root_level_browser_entrypoints():
    safe_source_path = _load_safe_source_path_policy()
    assert safe_source_path("app.js")
    assert safe_source_path("index.mjs")
    assert safe_source_path("main.ts")
    assert safe_source_path("apps/web/app.js")
    assert safe_source_path("apps/api/main.py")


def test_source_discovery_rejects_unsafe_root_and_nested_paths():
    safe_source_path = _load_safe_source_path_policy()
    for path in (
        "main.py",
        "package.json",
        "../app.js",
        "/app.js",
        "\\app.js",
        ".github/workflows/build.js",
        "apps/web/node_modules/pkg/index.js",
        "apps/web/tests/app.test.js",
        "apps/web/.next/static/app.js",
    ):
        assert not safe_source_path(path), path



def test_browser_source_discovery_is_bound_to_exact_stack_path():
    api_source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    worker_source = (ROOT / "apps/worker/main.py").read_text()
    submit_source = (ROOT / "apps/worker/worker_patch_submit.py").read_text()
    assert "source_hint: str | None" in api_source
    assert "source_hint=source_hint" in worker_source
    assert '"source_hint": source_hint' in submit_source
    assert "def browser_source_path_candidates" in worker_source
    assert "def browser_source_path_hint" in worker_source


def test_browser_patch_does_not_use_local_checkout_as_authoritative_source():
    source = (ROOT / "apps/worker/main.py").read_text()
    investigate = source[source.index("def investigate_incident"):source.index("def process_task")]
    assert "workspace GitHub snapshot is authoritative" in investigate
    assert "correlated_source_path" in investigate



def test_patch_submission_rechecks_default_branch_before_pr_creation():
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    submission = source[source.index("async def submit_verified_patch"): ]
    assert "latest_base_sha" in submission
    assert "Default branch advanced before pull request creation" in submission



def test_repository_source_snapshot_filters_credential_material():
    source = (ROOT / "apps/api/github_patch_routes.py").read_text()
    assert "from source_safety import contains_secret_material" in source
    assert "if contains_secret_material(source)" in source


def _patch_branch_policy():
    source = (ROOT / "apps" / "api" / "github_patch_routes.py").read_text()
    tree = ast.parse(source)
    node = next(
        item for item in tree.body
        if isinstance(item, ast.FunctionDef)
        and item.name == "_patch_branch_comparison_is_safe"
    )
    namespace = {"Any": object}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "patch_branch_policy.py", "exec"), namespace)
    return namespace["_patch_branch_comparison_is_safe"]


def test_patch_branch_policy_accepts_only_one_commit_and_one_modified_source_file():
    validate = _patch_branch_policy()
    comparison = {
        "status": "ahead",
        "ahead_by": 1,
        "behind_by": 0,
        "total_commits": 1,
        "files": [{"filename": "app.js", "status": "modified"}],
    }
    assert validate(comparison, "app.js")


def test_patch_branch_policy_rejects_unrelated_files():
    validate = _patch_branch_policy()
    comparison = {
        "status": "ahead",
        "ahead_by": 1,
        "behind_by": 0,
        "total_commits": 1,
        "files": [
            {"filename": "app.js", "status": "modified"},
            {"filename": "README.md", "status": "modified"},
        ],
    }
    assert not validate(comparison, "app.js")


def test_patch_branch_policy_rejects_added_files_and_extra_commits():
    validate = _patch_branch_policy()
    base = {
        "status": "ahead",
        "ahead_by": 1,
        "behind_by": 0,
        "total_commits": 1,
        "files": [{"filename": "app.js", "status": "added"}],
    }
    assert not validate(base, "app.js")
    extra_commit = {**base, "files": [{"filename": "app.js", "status": "modified"}], "ahead_by": 2, "total_commits": 2}
    assert not validate(extra_commit, "app.js")


def test_staging_controller_never_receives_github_credentials():
    controller = (ROOT / "staging_controller" / "main.py").read_text()
    api = (ROOT / "apps" / "api" / "main.py").read_text()
    assert "github_token" not in controller
    assert '"/internal/staging/source"' in api
    assert "STAGING_CONTROLLER_TOKEN" in api
    assert '"workspace_id": str(workspace_id)' in api
    assert '"github_token": github_token' not in api


def test_staging_api_revalidates_live_github_and_dashboard_approval():
    api = (ROOT / "apps" / "api" / "main.py").read_text()
    endpoint = api[api.index('def internal_staging_source'):api.index('@app.post("/pull-requests/sync")')]
    assert "github_pull_and_approvals" in endpoint
    assert "registered_workspace_repositories" in endpoint
    assert "evaluate_approval_gate" in endpoint
    assert "dashboard_approvals" in endpoint
    assert "staging_pr_shape_error" in endpoint
    assert "contents/apps/demo/main.py" in endpoint
