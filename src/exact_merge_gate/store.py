"""Where reports live: a directory, and optionally git notes so several machines share them.

Both stores are append-only. A red report is never replaced by a later green one; to get past
a red you push a new commit, which has a new sha and so starts with no reports at all.

Every read returns `(reports, errors)`. An unreadable file or note line is an error, not a
skip, because the unreadable thing might have been a red report. So is a report stored under
one commit that names another: it cannot be trusted to say what it is about.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from . import report as rpt

DEFAULT_NOTES_REF = "refs/notes/exact-merge-gate"

GitRunner = Callable[[Sequence[str], Path, str | None], tuple[int, str, str]]


def run_git(args: Sequence[str], cwd: Path, stdin: str | None = None) -> tuple[int, str, str]:
    """Run git and return (exit code, stdout, stderr). Never raises for a non-zero exit.

    Git runs in the C locale, because a few of its messages ("no note found") are matched
    below and would be translated otherwise."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd,
            input=stdin,
            capture_output=True,
            encoding="utf-8",
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except OSError as exc:
        return 127, "", str(exc)
    except ValueError as exc:  # output that is not UTF-8
        return 1, "", f"git output could not be decoded: {exc}"
    return proc.returncode, proc.stdout, proc.stderr


class StoreError(RuntimeError):
    pass


def _slug(repo: str) -> str:
    if not rpt.valid_repo(repo):
        raise StoreError(f"bad repo name {repo!r}")
    return repo.replace("/", "__")


def json_text(report: dict, indent: int | None = None) -> str:
    """A report as stored: one compact line (notes) or indented with a newline (files)."""
    if indent is None:
        return json.dumps(report, sort_keys=True, separators=(",", ":"))
    return json.dumps(report, indent=indent, sort_keys=True) + "\n"


def _misfiled(data: object, head: str) -> str | None:
    """Why a parsed entry stored under `head` cannot be used, or None."""
    if not isinstance(data, dict):
        return "is not a JSON object"
    if rpt.norm_sha(data.get("sha")) != head:
        return f"is stored under {head[:12]} but names commit {str(data.get('sha'))[:12]!r}"
    return None


class DirStore:
    """reports/<owner__name>/<sha>/<finished>-<verifier>-<key id>.json, one file per report."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def _dir(self, repo: str, sha: str) -> Path:
        clean = rpt.norm_sha(sha)
        if clean is None:
            raise StoreError(f"bad sha {sha!r}")
        return self.root / _slug(repo) / clean

    def save(self, report: dict) -> Path:
        folder = self._dir(report["repo"], report["sha"])
        folder.mkdir(parents=True, exist_ok=True)
        stamp = re.sub(r"[^0-9A-Za-z]", "", str(report.get("finished_at") or ""))
        who = re.sub(r"[^0-9A-Za-z._-]", "_", str(report.get("verifier") or "unknown"))
        base = f"{stamp}-{who}-{str(report.get('key_id') or 'unsigned')[:8]}"
        text = json_text(report, indent=1)
        for n in range(1000):
            path = folder / (f"{base}.json" if n == 0 else f"{base}-{n}.json")
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            except FileExistsError:
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            return path
        raise StoreError(f"too many reports named {base} in {folder}")

    def load(self, repo: str, sha: str) -> tuple[list[dict], list[str]]:
        folder = self._dir(repo, sha)
        if not folder.is_dir():
            return [], []
        head = folder.name
        reports, errors = [], []
        for path in sorted(folder.glob("*.json")):
            try:
                data = rpt.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(f"unreadable report {path.name}: {exc.__class__.__name__}")
                continue
            problem = _misfiled(data, head)
            if problem:
                errors.append(f"report {path.name} {problem}")
            else:
                reports.append(data)
        return reports, errors

    def other_shas(self, repo: str, sha: str) -> list[str]:
        folder = self.root / _slug(repo)
        if not folder.is_dir():
            return []
        head = rpt.norm_sha(sha)
        return sorted(p.name for p in folder.iterdir() if p.is_dir() and p.name != head)


class NotesStore:
    """Reports as JSON lines in a git note on the commit they are about.

    The note ref can be pushed and fetched like any ref. `sync()` merges with git's
    `cat_sort_uniq` strategy, which is exactly a union of report lines."""

    def __init__(self, workdir: Path, ref: str = DEFAULT_NOTES_REF, git: GitRunner = run_git,
                 lock_timeout: float = 30.0):
        if not ref.startswith("refs/notes/"):
            raise StoreError("the notes ref must live under refs/notes/")
        self.workdir, self.ref, self.git = Path(workdir), ref, git
        self.lock_timeout = lock_timeout

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Hold a lock file in the git directory while the notes ref is rewritten.

        `git notes add` reads the note, then replaces the ref without checking that nobody
        wrote in between, so two concurrent saves would lose one report (maybe a red one)."""
        code, out, err = self.git(["rev-parse", "--git-common-dir"], self.workdir, None)
        if code != 0:
            raise StoreError(f"not a git checkout: {err.strip() or code}")
        gitdir = Path(out.strip())
        if not gitdir.is_absolute():
            gitdir = self.workdir / gitdir
        lock = gitdir / ("exact-merge-gate-" + self.ref.replace("/", "-") + ".lock")
        deadline = time.monotonic() + self.lock_timeout
        while True:
            try:
                os.close(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
                break
            except FileExistsError:
                if time.monotonic() > deadline:
                    raise StoreError(f"{lock} is held by another process; if none is running, "
                                     "delete the file") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            lock.unlink(missing_ok=True)

    def _show(self, sha: str) -> tuple[str | None, str | None]:
        """(note text or None when there is no note, error or None)."""
        code, out, err = self.git(["notes", "--ref", self.ref, "show", sha], self.workdir, None)
        if code == 0:
            return out, None
        if "no note found" in err.lower():
            return None, None
        return None, f"git notes show failed: {err.strip() or code}"

    def save(self, report: dict) -> None:
        sha = rpt.norm_sha(report.get("sha"))
        if sha is None:
            raise StoreError("report has no full sha")
        with self._locked():
            text, error = self._show(sha)
            if error:
                raise StoreError(error)
            lines = [ln for ln in (text or "").splitlines() if ln.strip()]
            lines.append(json_text(report))
            code, _, err = self.git(
                ["notes", "--ref", self.ref, "add", "-f", "-F", "-", sha],
                self.workdir,
                "\n".join(lines) + "\n",
            )
        if code != 0:
            raise StoreError(f"git notes add failed: {err.strip() or code}")

    def load(self, repo: str, sha: str) -> tuple[list[dict], list[str]]:
        head = rpt.norm_sha(sha)
        if head is None:
            return [], [f"bad sha {sha!r}"]
        text, error = self._show(head)
        if error:
            return [], [error]
        reports, errors = [], []
        for number, line in enumerate((text or "").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                data = rpt.loads(line)
            except ValueError:
                errors.append(f"unreadable line {number} in the note on {head[:12]}")
                continue
            problem = _misfiled(data, head)
            if problem:
                errors.append(f"line {number} in the note on {head[:12]} {problem}")
            else:
                reports.append(data)
        return reports, errors

    def other_shas(self, repo: str, sha: str) -> list[str]:
        code, out, _ = self.git(["notes", "--ref", self.ref, "list"], self.workdir, None)
        if code != 0:
            return []
        head = rpt.norm_sha(sha)
        found = (line.split()[-1] for line in out.splitlines() if line.strip())
        return sorted(s for s in found if s != head)

    def sync(self, remote: str = "origin") -> None:
        """Fetch the remote's notes, union them into ours, and push the result."""
        with self._locked():
            self._sync(remote)

    def _sync(self, remote: str) -> None:
        incoming = self.ref + "-incoming"
        code, _, err = self.git(
            ["fetch", "--quiet", remote, f"+{self.ref}:{incoming}"], self.workdir, None
        )
        fetched = code == 0
        if not fetched and "couldn't find remote ref" not in err.lower():
            raise StoreError(f"git fetch failed: {err.strip() or code}")
        if fetched:
            have_local = self.git(["rev-parse", "-q", "--verify", self.ref], self.workdir, None)
            if have_local[0] != 0:
                code, _, err = self.git(["update-ref", self.ref, incoming], self.workdir, None)
            else:
                code, _, err = self.git(
                    ["notes", "--ref", self.ref, "merge", "-q", "-s", "cat_sort_uniq", incoming],
                    self.workdir,
                    None,
                )
            if code != 0:
                raise StoreError(f"merging notes failed: {err.strip() or code}")
            self.git(["update-ref", "-d", incoming], self.workdir, None)
        have_local = self.git(["rev-parse", "-q", "--verify", self.ref], self.workdir, None)
        if have_local[0] != 0:
            return
        code, _, err = self.git(["push", "--quiet", remote, f"{self.ref}:{self.ref}"],
                                self.workdir, None)
        if code != 0:
            raise StoreError(f"git push failed: {err.strip() or code}")


def load_all(stores: Sequence, repo: str, sha: str) -> tuple[list[dict], list[str], list[str]]:
    """Union of every store: (reports for sha, other shas, errors). A store that raises is
    recorded as an error, so the gate defers rather than deciding on a partial view."""
    reports: list[dict] = []
    others: set[str] = set()
    errors: list[str] = []
    for store in stores:
        try:
            found, errs = store.load(repo, sha)
            reports += found
            errors += errs
            others.update(store.other_shas(repo, sha))
        except Exception as exc:  # noqa: BLE001 - any failure is a lookup error
            errors.append(f"{store.__class__.__name__}: {exc}")
    return reports, sorted(others), errors
