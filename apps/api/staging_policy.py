"""Pure staging PR-shape policy shared by the API and unit tests."""


def staging_pr_shape_error(pull, repository_info, repository, expected_sha, files):
    """Return (HTTP status, reason) unless a PR is safe for demo staging."""
    if not isinstance(pull, dict) or pull.get("state") != "open":
        return 409, "Only open pull requests can be staged."
    if pull.get("draft"):
        return 409, "Draft pull requests cannot be staged."

    head = pull.get("head") or {}
    base = pull.get("base") or {}
    if not isinstance(head, dict) or not isinstance(base, dict):
        return 409, "Pull request metadata is incomplete."
    if head.get("sha") != expected_sha:
        return 409, "Pull request head changed; staging must be retried after approval."
    default_branch = (
        repository_info.get("default_branch")
        if isinstance(repository_info, dict)
        else None
    )
    if (
        not default_branch
        or base.get("ref") != default_branch
        or (base.get("repo") or {}).get("full_name") != repository
        or (head.get("repo") or {}).get("full_name") != repository
    ):
        return 409, (
            "Staging requires a non-fork pull request targeting this "
            "repository's default branch."
        )

    if (
        not isinstance(files, list)
        or len(files) != 1
        or not isinstance(files[0], dict)
        or files[0].get("filename") != "apps/demo/main.py"
        or files[0].get("status") != "modified"
    ):
        return 422, (
            "Staging accepts exactly one existing-file modification: "
            "apps/demo/main.py."
        )
    return None
