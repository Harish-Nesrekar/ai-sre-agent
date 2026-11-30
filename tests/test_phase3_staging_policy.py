"""Unit tests for the API's fixed demo-staging PR shape policy."""
from apps.api.staging_policy import staging_pr_shape_error

REPOSITORY = "owner/repo"
SHA = "a" * 40


def valid_pull():
    return {
        "state": "open",
        "draft": False,
        "head": {
            "sha": SHA,
            "repo": {"full_name": REPOSITORY},
        },
        "base": {
            "ref": "main",
            "repo": {"full_name": REPOSITORY},
        },
    }


def valid_repo():
    return {"default_branch": "main"}


def valid_files():
    return [{"filename": "apps/demo/main.py", "status": "modified"}]


def test_staging_accepts_only_the_supported_single_modified_demo_file():
    assert staging_pr_shape_error(
        valid_pull(), valid_repo(), REPOSITORY, SHA, valid_files()
    ) is None


def test_staging_rejects_closed_or_draft_pull_requests():
    pull = valid_pull()
    pull["state"] = "closed"
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409

    pull = valid_pull()
    pull["draft"] = True
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409


def test_staging_rejects_stale_head_or_non_default_base():
    pull = valid_pull()
    pull["head"]["sha"] = "b" * 40
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409

    pull = valid_pull()
    pull["base"]["ref"] = "release"
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409


def test_staging_rejects_forked_pull_requests():
    pull = valid_pull()
    pull["head"]["repo"]["full_name"] = "fork/repo"
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409


def test_staging_rejects_added_files_or_multiple_file_changes():
    assert staging_pr_shape_error(
        valid_pull(),
        valid_repo(),
        REPOSITORY,
        SHA,
        [{"filename": "apps/demo/main.py", "status": "added"}],
    )[0] == 422

    assert staging_pr_shape_error(
        valid_pull(),
        valid_repo(),
        REPOSITORY,
        SHA,
        valid_files() + [{"filename": "README.md", "status": "modified"}],
    )[0] == 422


def test_staging_rejects_malformed_pull_request_metadata():
    pull = valid_pull()
    pull["head"] = "not-an-object"
    assert staging_pr_shape_error(
        pull, valid_repo(), REPOSITORY, SHA, valid_files()
    )[0] == 409

    assert staging_pr_shape_error(
        valid_pull(), valid_repo(), REPOSITORY, SHA, [None]
    )[0] == 422
