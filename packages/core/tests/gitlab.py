# SPDX-License-Identifier: Apache-2.0
"""The part of GitLab's API that the tests need, on top of a real Git repository.

Clusters can fetch from it over HTTP. Merging is refused, because the app must
never do that: tests call `merge` instead, in the role of the user.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

IDENTITY = {
    f"GIT_{role}_{key}": value
    for role in ("AUTHOR", "COMMITTER")
    for key, value in (("NAME", "Test"), ("EMAIL", "test@example.org"))
}


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class GitLab:
    """One project "group/project" with the branch "main"."""

    def __init__(
        self,
        folder: Path,
        files: dict[str, str],
        *,
        token="token",
        address="127.0.0.1",
        scopes=("api",),
    ):
        self.token = token
        self.scopes = list(scopes)
        self.repository = folder / "group/project.git"
        self.merge_requests: list[dict] = []
        self.requests: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self.repository.mkdir(parents=True)
        self.git("init", "--quiet", "--bare", "--initial-branch=main", ".")
        self.commit("main", None, "Start", files)
        self.server = ThreadingHTTPServer((address, 0), _handler(self))
        self.url = f"http://{address}:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def git(self, *arguments: str, stdin: bytes = b"", **env: str) -> str:
        done = subprocess.run(
            ["git", *arguments],
            cwd=self.repository,
            input=stdin,
            capture_output=True,
            env=os.environ | IDENTITY | {"GIT_CONFIG_GLOBAL": os.devnull} | env,
        )
        if done.returncode:
            raise Refused(404, done.stderr.decode())
        return done.stdout.decode()

    def head(self, branch: str) -> str:
        return self.git("rev-parse", "--verify", f"refs/heads/{branch}").strip()

    def read(self, path: str, branch: str = "main") -> str:
        return self.git("show", f"{self.head(branch)}:{path}")

    def commit(self, branch: str, parent: str | None, message: str, files: dict[str, str]) -> str:
        with tempfile.TemporaryDirectory() as folder:
            index = {"GIT_INDEX_FILE": f"{folder}/index"}
            if parent:
                self.git("read-tree", parent, **index)
            for path, content in files.items():
                blob = self.git("hash-object", "-w", "--stdin", stdin=content.encode()).strip()
                self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", **index)
            tree = self.git("write-tree", **index).strip()
        parents = ["-p", parent] if parent else []
        new = self.git("commit-tree", tree, *parents, "-m", message).strip()
        self.git("update-ref", f"refs/heads/{branch}", new)
        return new

    def merge(self, iid: int) -> None:
        """What the user does in the browser. Only for branches that main has not overtaken."""
        entry = self.merge_requests[iid - 1]
        source = self.head(entry["source_branch"])
        self.git("merge-base", "--is-ancestor", self.head(entry["target_branch"]), source)
        self.git("update-ref", f"refs/heads/{entry['target_branch']}", source)
        entry |= {"state": "merged", "merge_commit_sha": source}

    def api(self, method: str, parts: list[str], query: dict[str, str], body: dict):
        if method != "GET" and "api" not in self.scopes:
            raise Refused(403, "insufficient_scope")
        match method, parts:
            case "GET", []:
                return {"id": 1, "path_with_namespace": "group/project", "default_branch": "main"}
            case "GET", ["repository", "tree"]:
                folder = query.get("path", "")
                names = self.git("ls-tree", "-r", "--name-only", self.head(query["ref"])).split()
                inside = [n for n in names if not folder or n.startswith(f"{folder.rstrip('/')}/")]
                return [{"path": name, "type": "blob"} for name in inside]
            case "GET", ["repository", "branches", name]:
                return {"name": name, "commit": {"id": self.head(name)}}
            case "GET", ["repository", "files", path]:
                commit = self.head(query["ref"])
                content = self.git("show", f"{commit}:{path}")
                last = self.git("log", "-1", "--format=%H", commit, "--", path).strip()
                return {
                    "file_path": path,
                    "encoding": "base64",
                    "content": base64.b64encode(content.encode()).decode(),
                    "commit_id": commit,
                    "last_commit_id": last,
                }
            case "POST", ["repository", "commits"]:
                return self._commit(body)
            case "GET", ["merge_requests"]:
                keys = ("state", "source_branch", "target_branch")
                return [
                    entry
                    for entry in self.merge_requests
                    if all(query.get(key, "all") in ("all", entry[key]) for key in keys)
                ]
            case "POST", ["merge_requests"]:
                return self._open(body)
            case "GET", ["merge_requests", iid] if 0 < int(iid) <= len(self.merge_requests):
                return self.merge_requests[int(iid) - 1]
            case "GET", ["merge_requests", iid, "diffs"] if (
                0 < int(iid) <= len(self.merge_requests)
            ):
                return self._diffs(self.merge_requests[int(iid) - 1])
            case _, ["merge_requests", _, "merge"]:
                raise Refused(405, "the app must never merge")
        raise Refused(404, "404 Not Found")

    def _commit(self, body: dict) -> dict:
        branch = body["branch"]
        exists = f"refs/heads/{branch}" in self.git("for-each-ref", "--format=%(refname)").split()
        if exists and "start_branch" in body:
            raise Refused(400, f"A branch called '{branch}' already exists.")
        parent = self.head(branch if exists else body["start_branch"])
        files = {}
        for action in body["actions"]:
            path, expected = action["file_path"], action.get("last_commit_id")
            if action["action"] != "update":
                raise Refused(400, "only updates are supported here")
            self.git("cat-file", "-e", f"{parent}:{path}")
            if expected not in (
                None,
                self.git("log", "-1", "--format=%H", parent, "--", path).strip(),
            ):
                raise Refused(400, "The file has changed since you started editing it.")
            files[path] = action["content"]
        return {"id": self.commit(branch, parent, body["commit_message"], files)}

    def _diffs(self, entry: dict) -> list[dict]:
        base = self.git("merge-base", self.head(entry["target_branch"]), entry["sha"]).strip()
        names = self.git("diff", "--name-only", base, entry["sha"]).split()
        return [
            {
                "old_path": name,
                "new_path": name,
                "diff": self.git("diff", base, entry["sha"], "--", name),
            }
            for name in names
        ]

    def open_as(self, author: str, branch: str, title: str, files: dict[str, str]) -> dict:
        """A merge request of somebody else, for example Renovate."""
        self.commit(branch, self.head("main"), title, files)
        body = {"source_branch": branch, "target_branch": "main", "title": title}
        return self._open(body, author)

    def _open(self, body: dict, author: str = "hlidskjalf") -> dict:
        for entry in self.merge_requests:
            if entry["source_branch"] == body["source_branch"] and entry["state"] == "opened":
                raise Refused(409, "Another open merge request already exists for this branch")
        iid = len(self.merge_requests) + 1
        entry = {key: body[key] for key in ("source_branch", "target_branch", "title")}
        entry |= {"description": body.get("description", ""), "iid": iid, "state": "opened"}
        entry |= {"sha": self.head(body["source_branch"]), "merge_commit_sha": None}
        entry["author"] = {"username": author}
        entry["remove_source_branch"] = bool(body.get("remove_source_branch"))
        entry["web_url"] = f"{self.url}/group/project/-/merge_requests/{iid}"
        self.merge_requests.append(entry)
        return entry


def _handler(gitlab: GitLab) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: object) -> None:
            pass

        def _answer(self) -> None:
            address = urlsplit(self.path)
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            gitlab.requests.append((self.command, self.path))
            if address.path.startswith("/group/project.git/"):
                self._fetch(address.path, address.query, data)
                return
            try:
                if self.headers.get("PRIVATE-TOKEN") != gitlab.token:
                    raise Refused(401, "401 Unauthorized")
                parts = [unquote(part) for part in address.path.strip("/").split("/")]
                if parts == ["api", "v4", "personal_access_tokens", "self"]:
                    self._send(200, {"scopes": gitlab.scopes, "active": True})
                    return
                if parts[:3] != ["api", "v4", "projects"] or parts[3:4] != ["group/project"]:
                    raise Refused(404, "404 Project Not Found")
                query = {key: values[0] for key, values in parse_qs(address.query).items()}
                with gitlab._lock:
                    found = gitlab.api(self.command, parts[4:], query, json.loads(data or b"{}"))
                self._send(201 if self.command == "POST" else 200, found)
            except Refused as exc:
                self._send(exc.status, {"message": str(exc)})
            except (KeyError, ValueError) as exc:
                self._send(400, {"message": f"invalid: {exc}"})

        def _send(self, status: int, content: object) -> None:
            text = json.dumps(content).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)

        def _fetch(self, path: str, query: str, data: bytes) -> None:
            env = os.environ | {
                "GIT_PROJECT_ROOT": str(gitlab.repository.parent.parent),
                "GIT_HTTP_EXPORT_ALL": "1",
                "PATH_INFO": path,
                "QUERY_STRING": query,
                "REQUEST_METHOD": self.command,
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": str(len(data)),
                "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
                "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            }
            done = subprocess.run(["git", "http-backend"], input=data, capture_output=True, env=env)
            head, _, content = done.stdout.partition(b"\r\n\r\n")
            fields = dict(line.split(": ", 1) for line in head.decode().splitlines())
            self.send_response(int(fields.pop("Status", "200").split()[0]))
            for key, value in fields.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        do_GET = do_POST = do_PUT = _answer

    return Handler
