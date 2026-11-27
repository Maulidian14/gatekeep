"""GitHub API client for GATEKEEP.

Read-only PR fetching plus the two write actions the agent is allowed to
perform: posting a review comment and adding labels. It never merges,
approves, pushes, or touches CI configuration.

Retry policy (per contract): retry up to 2 times on 5xx responses and on
timeouts, with exponential backoff. 4xx responses raise GitHubError
immediately (no retry).
"""

from __future__ import annotations

import time

import httpx

from .http_util import make_client

MAX_RETRIES = 2  # retries after the first attempt (3 attempts total)


class GitHubError(Exception):
    """Raised for GitHub API failures (4xx, or 5xx after retries)."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GitHubClient:
    """Minimal GitHub REST client built on httpx."""

    def __init__(
        self,
        token: str,
        repo: str,
        api_base: str = "https://api.github.com",
        timeout: float = 30,
        transport: httpx.BaseTransport | None = None,
        retry_backoff: float = 0.5,
    ) -> None:
        self.token = token
        self.repo = repo
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._retry_backoff = retry_backoff
        if transport is not None:
            # Mock transport (tests): no proxy — the transport handles it.
            self._client = httpx.Client(
                base_url=self.api_base,
                timeout=timeout,
                transport=transport,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        else:
            # make_client honours the (sanitized) proxy env so the client
            # also works in sandboxes whose proxy URL httpx cannot parse raw.
            self._client = make_client(
                base_url=self.api_base,
                timeout=timeout,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )

    # -- low-level request with retry -------------------------------------

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        last_exc: Exception | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._client.request(method, path, **kwargs)
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt == MAX_RETRIES:
                    raise GitHubError(
                        f"GitHub request timed out after {MAX_RETRIES + 1} attempts: "
                        f"{method} {path}"
                    ) from exc
                time.sleep(self._retry_backoff * (2 ** attempt))
                continue
            except httpx.HTTPError as exc:
                raise GitHubError(f"GitHub request failed: {method} {path}: {exc}") from exc

            if resp.status_code >= 500:
                if attempt == MAX_RETRIES:
                    raise GitHubError(
                        f"GitHub API returned {resp.status_code} for "
                        f"{method} {path} after {MAX_RETRIES + 1} attempts",
                        status_code=resp.status_code,
                    )
                time.sleep(self._retry_backoff * (2 ** attempt))
                continue
            if 400 <= resp.status_code < 500:
                raise GitHubError(
                    f"GitHub API returned {resp.status_code} for {method} {path}: "
                    f"{resp.text[:500]}",
                    status_code=resp.status_code,
                )
            return resp
        raise GitHubError(f"GitHub request failed: {method} {path}") from last_exc

    def _get_paginated(self, path: str, params: dict | None = None) -> list[dict]:
        """GET a list endpoint, following ?page= until a short/empty page."""
        items: list[dict] = []
        page = 1
        while True:
            query = dict(params or {})
            query.update({"per_page": 100, "page": page})
            resp = self._request("GET", path, params=query)
            batch = resp.json()
            if not isinstance(batch, list):
                raise GitHubError(f"Unexpected response for GET {path}: not a list")
            items.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return items

    # -- public API ---------------------------------------------------------

    def get_pr(self, number: int) -> "PRInfo":
        from gatekeep.models import PRComment, PRFile, PRInfo

        pr = self._request("GET", f"/repos/{self.repo}/pulls/{number}").json()
        head_sha = pr["head"]["sha"]

        files_raw = self._get_paginated(f"/repos/{self.repo}/pulls/{number}/files")
        files = [
            PRFile(
                filename=f["filename"],
                status=f.get("status", ""),
                additions=int(f.get("additions", 0)),
                deletions=int(f.get("deletions", 0)),
                patch=f.get("patch", "") or "",
            )
            for f in files_raw
        ]

        comments_raw = self._get_paginated(f"/repos/{self.repo}/issues/{number}/comments")
        comments = [
            PRComment(author=c.get("user", {}).get("login", ""), body=c.get("body", "") or "")
            for c in comments_raw
        ]

        ci_status = self._ci_status(head_sha)
        diff_text = "\n".join(
            f"--- {f.filename} ---\n{f.patch}" for f in files if f.patch
        )

        return PRInfo(
            number=int(pr["number"]),
            title=pr.get("title", "") or "",
            body=pr.get("body", "") or "",
            author=pr.get("user", {}).get("login", ""),
            base_branch=pr.get("base", {}).get("ref", ""),
            head_branch=pr.get("head", {}).get("ref", ""),
            head_sha=head_sha,
            labels=[lbl.get("name", "") for lbl in pr.get("labels", [])],
            files=files,
            comments=comments,
            ci_status=ci_status,
            diff_text=diff_text,
        )

    def _ci_status(self, head_sha: str) -> str:
        """Derive ci_status from check-runs, falling back to combined status."""
        runs = self._request(
            "GET", f"/repos/{self.repo}/commits/{head_sha}/check-runs"
        ).json()
        check_runs = runs.get("check_runs", []) if isinstance(runs, dict) else []
        if check_runs:
            return self._status_from_check_runs(check_runs)

        status = self._request(
            "GET", f"/repos/{self.repo}/commits/{head_sha}/status"
        ).json()
        state = status.get("state") if isinstance(status, dict) else None
        return {
            "success": "passing",
            "failure": "failing",
            "error": "failing",
            "pending": "pending",
        }.get(state, "unknown")

    @staticmethod
    def _status_from_check_runs(check_runs: list[dict]) -> str:
        conclusions = [r.get("conclusion") for r in check_runs]
        statuses = [r.get("status") for r in check_runs]
        if any(c in ("failure", "cancelled", "timed_out", "action_required", "stale")
               for c in conclusions):
            return "failing"
        if any(s in ("in_progress", "queued", "waiting", "requested") for s in statuses) \
                or any(c is None for c in conclusions):
            return "pending"
        if all(c in ("success", "skipped", "neutral") for c in conclusions):
            return "passing"
        return "unknown"

    def post_comment(self, number: int, body: str) -> str:
        """Post a comment on the PR (issue comments endpoint). Returns its URL."""
        resp = self._request(
            "POST",
            f"/repos/{self.repo}/issues/{number}/comments",
            json={"body": body},
        )
        return resp.json().get("html_url", "")

    def add_labels(self, number: int, labels: list[str]) -> None:
        """Add labels to the PR. No-op for an empty list."""
        if not labels:
            return
        self._request(
            "POST",
            f"/repos/{self.repo}/issues/{number}/labels",
            json={"labels": list(labels)},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GitHubClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
