"""Run a test command against the current HEAD and turn the result into a report.

The runner refuses to record when what it tested might not be HEAD: a dirty work tree before
the run, or a HEAD that moved while the tests ran.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import sys
import threading
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import report as rpt
from .store import GitRunner, run_git

# Flags that make a test runner run only what failed last time, or stop and resume there.
RERUN_FLAGS = frozenset({
    "--lf", "--last-failed", "--sw", "--stepwise", "--sw-skip", "--stepwise-skip",
    "--rerun-failed",
})

_PYTEST_PART = re.compile(r"(\d+) (passed|failed|errors?|skipped|deselected)\b")
_UNITTEST_RAN = re.compile(r"^Ran (\d+) tests? in ")
_UNITTEST_TAIL = re.compile(r"^(OK|FAILED)\b(?: \((.*)\))?")


class RecordError(RuntimeError):
    """Nothing was recorded, because the result could not be tied to HEAD."""


@dataclass(frozen=True)
class RunResult:
    exit_code: int | None  # None: killed by the timeout
    output_tail: list[str]
    started_at: datetime
    finished_at: datetime


def parse_counts(lines: Sequence[str]) -> tuple[dict, int]:
    """(counts, deselected) from a pytest or unittest summary. Unknown values stay None."""
    counts: dict = dict.fromkeys(rpt.COUNT_KEYS)
    deselected = 0
    for line in reversed(lines):
        parts = _PYTEST_PART.findall(line)
        if parts and (" in " in line or line.startswith("=")):
            counts = {k: 0 for k in rpt.COUNT_KEYS}
            for number, word in parts:
                key = {"error": "errors", "errors": "errors"}.get(word, word)
                if key == "deselected":
                    deselected = int(number)
                else:
                    counts[key] = int(number)
            return counts, deselected
    ran = None
    for i, line in enumerate(lines):
        match = _UNITTEST_RAN.match(line.strip())
        if match:
            ran = int(match.group(1))
            for tail in lines[i + 1 :]:
                status = _UNITTEST_TAIL.match(tail.strip())
                if status:
                    extra = dict(
                        (k.strip(), int(v))
                        for k, v in re.findall(r"(\w+)=(\d+)", status.group(2) or "")
                    )
                    failed, errors = extra.get("failures", 0), extra.get("errors", 0)
                    skipped = extra.get("skipped", 0)
                    counts = {
                        "passed": max(ran - failed - errors - skipped, 0),
                        "failed": failed,
                        "errors": errors,
                        "skipped": skipped,
                    }
                    break
    return counts, deselected


def is_rerun_only(argv: Sequence[str]) -> bool:
    """Does the command use a rerun flag? Words inside one argument are checked too, so
    `sh -c "pytest --lf"` and `make test ARGS=--lf` count."""
    return any(word in RERUN_FLAGS for arg in argv for word in re.split(r"[\s=]+", str(arg)))


def run_command(argv: Sequence[str], cwd: Path, timeout: float | None = None,
                echo: Callable[[str], None] | None = None) -> RunResult:
    """Run `argv`, streaming its output through `echo`, keeping the last lines.

    On POSIX the command gets its own process group and a timeout kills the whole group, so
    a wrapper (`uv run pytest`, `sh -c ...`) cannot leave its children running."""
    echo = echo or (lambda line: print(line, end="", file=sys.stderr))
    started = datetime.now(UTC)
    tail: deque[str] = deque(maxlen=200)
    posix = os.name != "nt"
    try:
        proc = subprocess.Popen(
            list(argv), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            errors="replace", start_new_session=posix,
        )
    except OSError as exc:
        raise RecordError(f"could not start {argv[0]!r}: {exc}") from exc
    killed = threading.Event()

    def kill_all() -> None:
        try:
            if posix:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            pass  # already gone

    def on_timeout() -> None:
        killed.set()
        kill_all()

    timer = threading.Timer(timeout, on_timeout) if timeout else None
    if timer:
        timer.start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            echo(line)
            tail.append(line.rstrip("\n"))
        code = proc.wait()
    except BaseException:
        kill_all()  # interrupted: do not leave the tests running in the background
        raise
    finally:
        if timer:
            timer.cancel()
    return RunResult(None if killed.is_set() else code, list(tail), started, datetime.now(UTC))


def _git_out(git: GitRunner, args: list[str], cwd: Path) -> str:
    code, out, err = git(args, cwd, None)
    if code != 0:
        raise RecordError(f"git {' '.join(args)} failed: {err.strip() or code}")
    return out


def head_sha(cwd: Path, git: GitRunner = run_git) -> str:
    sha = rpt.norm_sha(_git_out(git, ["rev-parse", "HEAD"], cwd).strip())
    if sha is None:
        raise RecordError("could not read a full HEAD sha")
    return sha


def record(
    argv: Sequence[str],
    *,
    repo: str,
    verifier: str,
    builder: str | None,
    cwd: Path,
    tier: str = "full",
    timeout: float | None = None,
    expires_in: timedelta | None = None,
    rerun_only: bool = False,
    git: GitRunner = run_git,
    runner: Callable[..., RunResult] = run_command,
    warn: Callable[[str], None] | None = None,
) -> dict:
    """Run the tests and return an unsigned report for the HEAD they ran on."""
    warn = warn or (lambda msg: print(f"exact-merge-gate: {msg}", file=sys.stderr))
    if not argv:
        raise RecordError("no test command given (put it after --)")
    if tier not in rpt.TIERS:
        raise RecordError(f"tier must be one of {', '.join(rpt.TIERS)}")
    before = head_sha(cwd, git)
    dirty = _git_out(git, ["status", "--porcelain"], cwd).strip()
    if dirty:
        raise RecordError("the work tree has uncommitted or untracked changes; the tests would "
                          "not be testing HEAD. Commit or stash them first.")
    if is_rerun_only(argv) and not rerun_only:
        warn("the command only reruns failed tests; marking the report rerun_only")
        rerun_only = True
    result = runner(argv, cwd, timeout)
    after = head_sha(cwd, git)
    if after != before:
        raise RecordError(f"HEAD moved during the run ({before[:12]} -> {after[:12]}); "
                          "nothing recorded")
    counts, deselected = parse_counts(result.output_tail)
    if deselected and tier == "full":
        warn(f"{deselected} tests were deselected; recording this run as tier partial")
        tier = "partial"
    outcome = {None: "expired", 0: "pass"}.get(result.exit_code, "fail")
    return rpt.make(
        repo=repo,
        sha=before,
        tier=tier,
        outcome=outcome,
        verifier=verifier,
        builder=builder,
        started_at=result.started_at,
        finished_at=result.finished_at,
        counts=counts,
        command=shlex.join(argv),
        rerun_only=rerun_only,
        expires_at=(result.finished_at + expires_in) if expires_in else None,
    )
