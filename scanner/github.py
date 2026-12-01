"""Minimal GitHub REST client. Only the scanning bot uses it."""
from __future__ import annotations

import json

import requests

API = "https://api.github.com"


class GitHub:
    def __init__(self, token: str, repo: str, dry_run: bool = False):
        self.repo = repo
        self.dry_run = dry_run
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2022-11-28"})

    def _req(self, method: str, path: str, **kw):
        r = self.s.request(method, f"{API}/repos/{self.repo}{path}", timeout=30, **kw)
        if r.status_code >= 400:
            raise RuntimeError(f"GitHub {method} {path} -> {r.status_code}: {r.text[:300]}")
        return r

    def _get_all(self, path: str) -> list:
        out, page = [], 1
        while True:
            batch = self._req("GET", path, params={"per_page": 100, "page": page}).json()
            out += batch
            if len(batch) < 100:
                return out
            page += 1

    def _write(self, method: str, path: str, body: dict):
        if self.dry_run:
            print(f"\n[dry-run] {method} {path}\n{json.dumps(body, indent=1)[:6000]}")
            return {"id": 0, "html_url": "(dry-run)"}
        return self._req(method, path, json=body).json()

    # reads
    def pr(self, n: int) -> dict:
        return self._req("GET", f"/pulls/{n}").json()

    def open_prs(self) -> list:
        return self._get_all("/pulls?state=open")

    def issues(self, state: str = "open") -> list:
        return [i for i in self._get_all(f"/issues?state={state}") if "pull_request" not in i]

    def create_issue(self, title: str, body: str) -> dict:
        return self._write("POST", "/issues", {"title": title, "body": body})

    def close_issue(self, number: int, comment: str) -> dict:
        self._write("POST", f"/issues/{number}/comments", {"body": comment})
        return self._write("PATCH", f"/issues/{number}", {"state": "closed"})

    def pr_files(self, n: int) -> list:
        return self._get_all(f"/pulls/{n}/files")

    def content(self, path: str, ref: str) -> str | None:
        r = self.s.get(f"{API}/repos/{self.repo}/contents/{path}", params={"ref": ref},
                       headers={"Accept": "application/vnd.github.raw+json"}, timeout=60)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        try:
            return r.content.decode("utf-8")
        except UnicodeDecodeError:
            return None  # binary

    def review_comments(self, n: int) -> list:
        return self._get_all(f"/pulls/{n}/comments")

    def reviews(self, n: int) -> list:
        return self._get_all(f"/pulls/{n}/reviews")

    def issue_comments(self, n: int) -> list:
        return self._get_all(f"/issues/{n}/comments")

    # writes
    def create_review(self, n: int, commit_id: str, body: str, comments: list) -> dict:
        return self._write("POST", f"/pulls/{n}/reviews",
                           {"commit_id": commit_id, "body": body, "event": "COMMENT", "comments": comments})

    def update_review(self, n: int, review_id: int, body: str) -> dict:
        return self._write("PUT", f"/pulls/{n}/reviews/{review_id}", {"body": body})

    def reply_to_review_comment(self, n: int, comment_id: int, body: str) -> dict:
        return self._write("POST", f"/pulls/{n}/comments/{comment_id}/replies", {"body": body})

    def review_comments_of(self, n: int, review_id: int) -> list:
        return [] if self.dry_run else self._get_all(f"/pulls/{n}/reviews/{review_id}/comments")

    def create_issue_comment(self, n: int, body: str) -> dict:
        return self._write("POST", f"/issues/{n}/comments", {"body": body})

    def update_issue_comment(self, comment_id: int, body: str) -> dict:
        return self._write("PATCH", f"/issues/comments/{comment_id}", {"body": body})

    def set_status(self, sha: str, state: str, description: str, context: str, target_url: str | None = None):
        body = {"state": state, "description": description[:140], "context": context}
        if target_url:
            body["target_url"] = target_url
        return self._write("POST", f"/statuses/{sha}", body)
