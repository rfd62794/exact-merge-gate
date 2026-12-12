import sys
from datetime import UTC, datetime, timedelta

import pytest
from conftest import git

from exact_merge_gate import report as rpt
from exact_merge_gate.record import RecordError, RunResult, is_rerun_only, parse_counts, record

PY = sys.executable


def rec(repo, argv, **kw):
    kw.setdefault("repo", "acme/widgets")
    kw.setdefault("verifier", "verifier-a")
    kw.setdefault("builder", "alice")
    return record(argv, cwd=repo, warn=lambda m: None, **kw)


@pytest.mark.parametrize(
    ("lines", "counts", "deselected"),
    [
        (["...", "12 passed, 1 skipped in 0.31s"], (12, 0, 0, 1), 0),
        (["==== 3 failed, 9 passed, 2 errors in 1.0s ===="], (9, 3, 2, 0), 0),
        (["1 error in 0.1s"], (0, 0, 1, 0), 0),
        (["5 passed, 7 deselected in 0.2s"], (5, 0, 0, 0), 7),
        (["Ran 4 tests in 0.001s", "", "OK"], (4, 0, 0, 0), 0),
        (["Ran 6 tests in 0.1s", "", "FAILED (failures=1, errors=1, skipped=1)"],
         (3, 1, 1, 1), 0),
        (["all good"], (None, None, None, None), 0),
    ],
)
def test_parse_counts(lines, counts, deselected):
    got, desel = parse_counts(lines)
    assert tuple(got[k] for k in rpt.COUNT_KEYS) == counts and desel == deselected


def test_rerun_flags_are_detected():
    assert is_rerun_only(["pytest", "--lf"]) and is_rerun_only(["pytest", "--last-failed"])
    assert not is_rerun_only(["pytest", "-q"])


def test_records_a_pass_for_head(repo):
    report = rec(repo, [PY, "-c", "print('2 passed in 0.01s')"])
    assert report["sha"] == git(repo, "rev-parse", "HEAD")
    assert report["outcome"] == "pass" and report["tier"] == "full"
    assert report["counts"]["passed"] == 2 and report["builder"] == "alice"
    assert rpt.problems({**report, "key_id": "k", "signature": "s"}) == []


def test_records_a_fail(repo):
    assert rec(repo, [PY, "-c", "raise SystemExit(1)"])["outcome"] == "fail"


def test_timeout_records_expired(repo):
    report = rec(repo, [PY, "-c", "import time; time.sleep(10)"], timeout=0.3)
    assert report["outcome"] == "expired"


def test_expiry_is_set_from_finish(repo):
    report = rec(repo, [PY, "-c", "pass"], expires_in=timedelta(hours=2))
    finished = rpt.parse_time(report["finished_at"])
    assert rpt.parse_time(report["expires_at"]) - finished == timedelta(hours=2)


@pytest.mark.parametrize("dirt", ["untracked.txt", "README.txt"])
def test_refuses_a_dirty_work_tree(repo, dirt):
    (repo / dirt).write_text("changed\n")
    with pytest.raises(RecordError, match="uncommitted"):
        rec(repo, [PY, "-c", "pass"])


def test_refuses_when_head_moves_during_the_run(repo):
    def runner(argv, cwd, timeout):
        (cwd / "sneaky.txt").write_text("x")
        git(cwd, "add", ".")
        git(cwd, "commit", "-qm", "moved")
        now = datetime.now(UTC)
        return RunResult(0, ["1 passed in 0.1s"], now, now)

    with pytest.raises(RecordError, match="HEAD moved"):
        rec(repo, ["pytest"], runner=runner)


def test_rerun_command_is_marked_rerun_only(repo):
    assert rec(repo, [PY, "-c", "pass", "--lf"])["rerun_only"] is True


def test_deselected_tests_downgrade_full_to_partial(repo):
    report = rec(repo, [PY, "-c", "print('3 passed, 4 deselected in 0.1s')"])
    assert report["tier"] == "partial"


def test_missing_command_and_bad_tier_refused(repo):
    with pytest.raises(RecordError):
        rec(repo, [])
    with pytest.raises(RecordError):
        rec(repo, [PY], tier="quick")
    with pytest.raises(RecordError, match="could not start"):
        rec(repo, ["definitely-not-a-real-command-xyz"])


@pytest.mark.parametrize("argv", [["pytest", "--sw-skip"], ["pytest", "--stepwise-skip"],
                                  ["sh", "-c", "pytest -q --lf"], ["make", "test ARGS=--lf"]])
def test_rerun_flags_are_found_inside_wrapped_commands(argv):
    assert is_rerun_only(argv)


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_timeout_kills_the_children_of_a_wrapper(repo):
    import time

    child = "import time; time.sleep(30)"
    wrapper = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    start = time.monotonic()
    report = rec(repo, [PY, "-c", wrapper], timeout=0.5)
    assert report["outcome"] == "expired"
    assert time.monotonic() - start < 10
