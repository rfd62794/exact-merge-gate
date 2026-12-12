"""The thin GitHub layer: read a pull request and merge it at an exact sha.

The merge call passes `sha`, so GitHub itself refuses (HTTP 409) if the head moved between our
check and the merge. The HTTP function is injected, so tests never touch the network.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

DEFAULT_API = "https://api.github.com"
METHODS = ("merge", "rebase", "squash")

# (method, url, headers, body) -> (status, parsed JSON or None)
HttpFn = Callable[[str, str, dict, bytes | None], tuple[int, object]]


def urllib_http(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, object]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return status, None


class GitHubError(RuntimeError):
    pass


@dataclass(frozen=True)
class PullRequest:
    number: int
    state: str
    head_sha: str
    author: str
    draft: bool


@dataclass(frozen=True)
class MergeResult:
    merged: bool
    message: str


class GitHub:
    def __init__(self, token: str, http: HttpFn = urllib_http, api: str = DEFAULT_API):
        self.token, self.http, self.api = token, http, api.rstrip("/")

    def _headers(self) -> dict:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "exact-merge-gate",
        }

    def pull(self, repo: str, number: int) -> PullRequest:
        status, data = self.http("GET", f"{self.api}/repos/{repo}/pulls/{number}",
                                 self._headers(), None)
        if status != 200 or not isinstance(data, dict):
            raise GitHubError(f"reading pull request #{number} failed (HTTP {status})")
        try:
            return PullRequest(
                number=number,
                state=str(data["state"]),
                head_sha=str(data["head"]["sha"]).lower(),
                author=str((data.get("user") or {}).get("login") or ""),
                draft=bool(data.get("draft")),
            )
        except (KeyError, TypeError) as exc:
            raise GitHubError(f"unexpected pull request shape: missing {exc}") from exc

    def merge(self, repo: str, number: int, sha: str, method: str = "merge") -> MergeResult:
        if method not in METHODS:
            raise GitHubError(f"merge method must be one of {', '.join(METHODS)}")
        body = json.dumps({"sha": sha, "merge_method": method}).encode("utf-8")
        headers = {**self._headers(), "Content-Type": "application/json"}
        status, data = self.http("PUT", f"{self.api}/repos/{repo}/pulls/{number}/merge",
                                 headers, body)
        message = str((data or {}).get("message") or "") if isinstance(data, dict) else ""
        if status == 200 and isinstance(data, dict) and data.get("merged"):
            return MergeResult(True, f"merged {sha[:12]} with method {method}")
        if status == 409:
            return MergeResult(False, f"GitHub refused: the head is no longer {sha[:12]} "
                                      f"({message or 'HTTP 409'})")
        if status == 405:
            return MergeResult(False, f"GitHub refused: not mergeable ({message or 'HTTP 405'})")
        return MergeResult(False, f"GitHub did not merge (HTTP {status}"
                                  f"{': ' + message if message else ''})")
