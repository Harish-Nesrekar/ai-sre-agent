from pathlib import Path
import ast

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "apps/api/main.py").read_text()

# Extract only evaluate_approval_gate, without depending on
# the name or existence of the next function in main.py.
TREE = ast.parse(SOURCE)

NODE = next(
    node
    for node in TREE.body
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    and node.name == "evaluate_approval_gate"
)

FUNCTION_SOURCE = "\n".join(
    SOURCE.splitlines()[NODE.lineno - 1:NODE.end_lineno]
)

NAMESPACE = {}
exec(FUNCTION_SOURCE, NAMESPACE)
gate = NAMESPACE["evaluate_approval_gate"]


def test_dual_requires_both():
    assert gate("open", "sha", "sha", [], ["approved"], "dual")[0] is False
    assert gate("open", "sha", "sha", ["reviewer"], [], "dual")[0] is False
    assert gate("open", "sha", "sha", ["reviewer"], ["approved"], "dual")[0] is True


def test_solo_requires_dashboard_confirmation_but_not_github_review():
    ok, message = gate("open", "sha", "sha", [], ["approved"], "solo")
    assert ok is True
    assert "no independent GitHub review is claimed" in message


def test_solo_rejection_overrides_approval():
    assert gate("open", "sha", "sha", [], ["approved", "rejected"], "solo")[0] is False


def test_both_modes_reject_stale_commit():
    assert gate("open", "old", "new", ["reviewer"], ["approved"], "dual")[0] is False
    assert gate("open", "old", "new", [], ["approved"], "solo")[0] is False


def test_both_modes_reject_closed_pr():
    assert gate("closed", "sha", "sha", ["reviewer"], ["approved"], "dual")[0] is False
    assert gate("closed", "sha", "sha", [], ["approved"], "solo")[0] is False


def test_invalid_mode_fails_closed():
    assert gate("open", "sha", "sha", ["reviewer"], ["approved"], "other")[0] is False