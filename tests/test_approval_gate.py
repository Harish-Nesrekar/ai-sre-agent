import ast
import os
import sys
from pathlib import Path

os.environ.setdefault(
    "DATABASE_URL",
    "postgresql://test:test@localhost/test",
)

# Locate the repository root regardless of whether this test is run from
# the root tests/ directory or the nested ai-sre-solo-dual/tests/ directory.
TEST_PATH = Path(__file__).resolve()
ROOT = next(
    (parent for parent in TEST_PATH.parents if (parent / "apps" / "api" / "main.py").is_file()),
    None,
)
if ROOT is None:
    raise RuntimeError(
        f"Could not locate repository root containing apps/api/main.py from {TEST_PATH}"
    )

API_DIR = ROOT / "apps" / "api"
API_FILE = API_DIR / "main.py"
SOURCE = API_FILE.read_text()

# Import the workspace-scoped GitHub runtime. Tests replace its GitHub
# transport function, so no real network request or token is used.
sys.path.insert(0, str(API_DIR))
import workspace_github_runtime as github_runtime


# ---------------- POLICY TESTS ----------------

def evaluate(state, stored, current, github, dashboard, mode="dual"):
    tree = ast.parse(SOURCE)
    node = next(
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef)
        and item.name == "evaluate_approval_gate"
    )

    function_source = "\n".join(
        SOURCE.splitlines()[node.lineno - 1 : node.end_lineno]
    )
    namespace = {}
    exec(function_source, namespace)

    return namespace["evaluate_approval_gate"](
        state, stored, current, github, dashboard, mode
    )


def test_requires_github_approval():
    assert evaluate("open", "abc", "abc", [], ["approved"])[0] is False


def test_requires_dashboard_approval():
    assert evaluate("open", "abc", "abc", ["reviewer"], [])[0] is False


def test_rejection_overrides_approval():
    assert evaluate(
        "open", "abc", "abc",
        ["reviewer"],
        ["approved", "rejected"],
    )[0] is False


def test_stale_dashboard_approval_is_rejected():
    allowed, reason = evaluate(
        "open", "old", "new",
        ["reviewer"],
        ["approved"],
    )
    assert not allowed
    assert "head changed" in reason


def test_closed_pr_is_rejected():
    assert evaluate(
        "closed", "abc", "abc",
        ["reviewer"],
        ["approved"],
    )[0] is False


def test_both_approvals_for_current_sha_pass():
    assert evaluate(
        "open", "abc", "abc",
        ["reviewer"],
        ["approved"],
    ) == (True, "Approvals verified for current commit")


def test_solo_mode_allows_dashboard_approval_without_github():
    allowed, reason = evaluate(
        "open", "abc", "abc",
        [],
        ["approved"],
        "solo",
    )
    assert allowed
    assert "no independent GitHub review is claimed" in reason


def test_solo_mode_still_requires_dashboard_approval():
    assert evaluate(
        "open", "abc", "abc",
        [],
        [],
        "solo",
    )[0] is False


def test_invalid_mode_fails_closed():
    assert evaluate(
        "open", "abc", "abc",
        ["reviewer"],
        ["approved"],
        "invalid",
    )[0] is False


# ---------------- WORKSPACE GITHUB REVIEW TESTS ----------------

def review(login, state, sha="current-sha"):
    return {
        "user": {"login": login},
        "state": state,
        "commit_id": sha,
    }


def collect_approvers(reviews):
    pull = {
        "user": {"login": "pr-author"},
        "head": {"sha": "current-sha"},
    }
    calls = []

    def fake_github_get(token, path):
        calls.append((token, path))
        if path.endswith("/pulls/7"):
            return pull
        if path.endswith("/pulls/7/reviews?per_page=100&page=1"):
            return reviews
        raise AssertionError(f"Unexpected GitHub endpoint: {path}")

    original_github_get = github_runtime.github_get
    github_runtime.github_get = fake_github_get
    try:
        result = github_runtime.github_pull_and_approvals(
            "test-workspace-token",
            "owner/repository",
            7,
        )
    finally:
        github_runtime.github_get = original_github_get

    # Verify the helper uses the supplied workspace token for both requests.
    assert len(calls) == 2
    assert all(token == "test-workspace-token" for token, _ in calls)
    return result


def test_pr_author_approval_is_excluded():
    _, _, approvers, _ = collect_approvers([
        review("pr-author", "APPROVED")
    ])
    assert approvers == []


def test_independent_reviewer_approval_is_included():
    _, _, approvers, _ = collect_approvers([
        review("independent-reviewer", "APPROVED")
    ])
    assert approvers == ["independent-reviewer"]


def test_latest_review_state_overrides_previous_approval():
    _, _, approvers, _ = collect_approvers([
        review("reviewer", "APPROVED"),
        review("reviewer", "CHANGES_REQUESTED"),
    ])
    assert approvers == []


def test_old_commit_approval_is_ignored():
    _, _, approvers, _ = collect_approvers([
        review("reviewer", "APPROVED", "old-sha")
    ])
    assert approvers == []


def test_no_reviews_returns_empty_approver_list():
    _, _, approvers, _ = collect_approvers([])
    assert approvers == []


def test_multiple_independent_reviewers_are_included():
    _, _, approvers, _ = collect_approvers([
        review("reviewer-b", "APPROVED"),
        review("pr-author", "APPROVED"),
        review("reviewer-a", "APPROVED"),
    ])
    assert approvers == ["reviewer-a", "reviewer-b"]


def test_workspace_github_helper_returns_current_head_sha():
    pull, head_sha, approvers, changes_requested = collect_approvers([
        review("independent-reviewer", "APPROVED")
    ])
    assert pull["head"]["sha"] == "current-sha"
    assert head_sha == "current-sha"
    assert approvers == ["independent-reviewer"]
    assert changes_requested is False



def test_current_commit_changes_requested_blocks_even_if_another_review_approved():
    _, _, approvers, changes_requested = collect_approvers([
        review("reviewer-a", "APPROVED"),
        review("reviewer-b", "CHANGES_REQUESTED"),
    ])
    assert approvers == ["reviewer-a"]
    assert changes_requested is True
