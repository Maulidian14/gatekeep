"""Tests for GitHubClient — all HTTP is mocked via httpx.MockTransport.

No real GitHub API calls are made here.
"""

from __future__ import annotations

import json

import httpx
import pytest

from gatekeep.github_client import GitHubClient, GitHubError

REPO = "octo/demo"
TOKEN = "test-token-for-mock-transport"


def _pr_payload(**overrides):
    payload = {
        "number": 42,
        "title": "Add login helper",
        "body": "Small helper for the auth flow.",
        "user": {"login": "octo"},
        "base": {"ref": "main"},
        "head": {"ref": "feature/login", "sha": "abc1234"},
        "labels": [{"name": "bug"}, {"name": "triage"}],
    }
    payload.update(overrides)
    return payload


def _files_payload():
    return [
        {
            "filename": "src/auth.py",
            "status": "modified",
            "additions": 10,
            "deletions": 2,
            "patch": "@@ -1,2 +1,10 @@\n+def login(): pass",
        },
        {
            "filename": "README.md",
            "status": "modified",
            "additions": 1,
            "deletions": 0,
            "patch": "@@ -1,0 +1,1 @@\n+# hi",
        },
    ]


def _comments_payload():
    return [
        {"user": {"login": "reviewer"}, "body": "Looks good."},
        {"user": {"login": "octo"}, "body": "Thanks!"},
    ]


def _check_runs_payload(conclusions=("success",)):
    return {
        "total_count": len(conclusions),
        "check_runs": [
            {"name": f"ci-{i}", "status": "completed", "conclusion": c}
            for i, c in enumerate(conclusions)
        ],
    }


def make_transport(
    *,
    check_runs=None,
    combined_state=None,
    fail_first: int = 0,
    pr_status: int = 200,
):
    """Build a MockTransport serving a fake PR #42; record all requests."""
    calls: list[httpx.Request] = []
    state = {"failures_left": fail_first}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if state["failures_left"] > 0:
            state["failures_left"] -= 1
            return httpx.Response(500, json={"message": "boom"})
        if path == f"/repos/{REPO}/pulls/42":
            return httpx.Response(pr_status, json=_pr_payload())
        if path == f"/repos/{REPO}/pulls/42/files":
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, json=_files_payload() if page == 1 else [])
        if path == f"/repos/{REPO}/issues/42/comments":
            if request.method == "POST":
                return httpx.Response(
                    201,
                    json={"html_url": f"https://github.com/{REPO}/pull/42#issuecomment-1"},
                )
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, json=_comments_payload() if page == 1 else [])
        if path == f"/repos/{REPO}/issues/42/labels":
            return httpx.Response(200, json=[{"name": "triage: low-risk"}])
        if path == f"/repos/{REPO}/commits/abc1234/check-runs":
            if check_runs is not None:
                return httpx.Response(200, json=_check_runs_payload(check_runs))
            return httpx.Response(200, json={"total_count": 0, "check_runs": []})
        if path == f"/repos/{REPO}/commits/abc1234/status":
            return httpx.Response(200, json={"state": combined_state or "success"})
        return httpx.Response(404, json={"message": "Not Found"})

    return httpx.MockTransport(handler), calls


def make_client(**kwargs):
    transport, calls = make_transport(**kwargs)
    client = GitHubClient(TOKEN, REPO, transport=transport, retry_backoff=0)
    return client, calls


def test_get_pr_full_shape():
    client, calls = make_client()
    pr = client.get_pr(42)

    assert pr.number == 42
    assert pr.title == "Add login helper"
    assert pr.body == "Small helper for the auth flow."
    assert pr.author == "octo"
    assert pr.base_branch == "main"
    assert pr.head_branch == "feature/login"
    assert pr.head_sha == "abc1234"
    assert pr.labels == ["bug", "triage"]
    assert len(pr.files) == 2
    assert pr.files[0].filename == "src/auth.py"
    assert pr.files[0].additions == 10
    assert pr.files[0].patch.startswith("@@")
    assert len(pr.comments) == 2
    assert pr.comments[0].author == "reviewer"
    assert pr.comments[1].body == "Thanks!"
    # No check-runs -> falls back to combined status "success".
    assert pr.ci_status == "passing"
    assert "src/auth.py" in pr.diff_text
    assert "def login" in pr.diff_text

    # Auth + Accept headers are sent on every request.
    req = calls[0]
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    assert req.headers["Accept"] == "application/vnd.github+json"


def test_get_pr_ci_passing_from_check_runs():
    client, _ = make_client(check_runs=("success", "success"))
    assert client.get_pr(42).ci_status == "passing"


def test_get_pr_ci_failing_from_check_runs():
    client, _ = make_client(check_runs=("success", "failure"))
    assert client.get_pr(42).ci_status == "failing"


def test_get_pr_ci_pending_from_check_runs():
    client, _ = make_client(check_runs=("success", None))
    assert client.get_pr(42).ci_status == "pending"


def test_get_pr_ci_unknown_when_no_runs_no_status():
    client, _ = make_client(combined_state="unknown")
    assert client.get_pr(42).ci_status == "unknown"


def test_get_pr_ci_falls_back_to_combined_status():
    client, _ = make_client(combined_state="failure")
    assert client.get_pr(42).ci_status == "failing"


def test_get_pr_files_pagination():
    """Files endpoint is paginated: page 1 full (100 items) -> page 2 fetched."""
    seen_pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"/repos/{REPO}/pulls/42":
            return httpx.Response(200, json=_pr_payload())
        if path == f"/repos/{REPO}/pulls/42/files":
            page = int(request.url.params.get("page", "1"))
            seen_pages.append(page)
            if page == 1:
                return httpx.Response(
                    200,
                    json=[
                        {
                            "filename": f"f{i}.py",
                            "status": "added",
                            "additions": 1,
                            "deletions": 0,
                            "patch": "",
                        }
                        for i in range(100)
                    ],
                )
            return httpx.Response(200, json=_files_payload())
        if path == f"/repos/{REPO}/issues/42/comments":
            return httpx.Response(200, json=[])
        if path.endswith("/check-runs"):
            return httpx.Response(200, json={"total_count": 0, "check_runs": []})
        if path.endswith("/status"):
            return httpx.Response(200, json={"state": "success"})
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(
        TOKEN, REPO, transport=httpx.MockTransport(handler), retry_backoff=0
    )
    pr = client.get_pr(42)
    assert seen_pages == [1, 2]
    assert len(pr.files) == 102


def test_post_comment_returns_url_and_posts_body():
    client, calls = make_client()
    url = client.post_comment(42, "hello from gatekeep")
    assert url == f"https://github.com/{REPO}/pull/42#issuecomment-1"
    post_calls = [c for c in calls if c.method == "POST"]
    assert len(post_calls) == 1
    assert json.loads(post_calls[0].content) == {"body": "hello from gatekeep"}


def test_add_labels_posts_labels_and_skips_empty():
    client, calls = make_client()
    client.add_labels(42, ["triage: low-risk"])
    client.add_labels(42, [])  # no request for empty list
    post_calls = [c for c in calls if c.method == "POST"]
    assert len(post_calls) == 1
    assert json.loads(post_calls[0].content) == {"labels": ["triage: low-risk"]}


def test_retry_on_500_then_succeeds():
    client, calls = make_client(fail_first=2)
    pr = client.get_pr(42)
    assert pr.number == 42
    pr_calls = [c for c in calls if c.url.path.endswith("/pulls/42")]
    assert len(pr_calls) == 3  # 1 + 2 retries


def test_4xx_raises_github_error_without_retry():
    client, calls = make_client(pr_status=404)
    with pytest.raises(GitHubError) as excinfo:
        client.get_pr(42)
    assert excinfo.value.status_code == 404
    pr_calls = [c for c in calls if c.url.path.endswith("/pulls/42")]
    assert len(pr_calls) == 1  # no retry on 4xx


def test_persistent_500_raises_after_retries():
    client, calls = make_client(fail_first=99)
    with pytest.raises(GitHubError) as excinfo:
        client.get_pr(42)
    assert excinfo.value.status_code == 500
    pr_calls = [c for c in calls if c.url.path.endswith("/pulls/42")]
    assert len(pr_calls) == 3  # 1 + 2 retries, then give up


def test_timeout_retried_then_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow network")

    client = GitHubClient(
        TOKEN, REPO, transport=httpx.MockTransport(handler), retry_backoff=0
    )
    with pytest.raises(GitHubError, match="timed out"):
        client.get_pr(42)
