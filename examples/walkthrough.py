"""A walkthrough of the gate's main rules, using the library directly.

Run it with:  uv run python examples/walkthrough.py

It makes a throwaway git repo and two keys in a temp directory, records test reports for a
commit, and prints what the gate decides in each situation. Nothing leaves the temp directory.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from exact_merge_gate import Facts, decide, keys, parse_identities
from exact_merge_gate import report as rpt
from exact_merge_gate.record import record as run_and_record
from exact_merge_gate.record import run_command
from exact_merge_gate.store import DirStore

GIT_ENV = ["-c", "user.name=alice", "-c", "user.email=alice@example.com"]


def git(cwd: Path, *args: str) -> str:
    out = subprocess.run(["git", *GIT_ENV, *args], cwd=cwd, check=True,
                         capture_output=True, text=True)
    return out.stdout.strip()


def record(argv, **kw):
    """Run the tests quietly (the library streams their output by default)."""
    def quiet(cmd, cwd, timeout):
        return run_command(cmd, cwd, timeout, echo=lambda line: None)

    return run_and_record(argv, runner=quiet, **kw)


def show(title: str, decision) -> None:
    verdict = "ALLOW" if decision.allow else "defer"
    print(f"{title:<46} {verdict:<6} {decision.reason}")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work = root / "app"
        work.mkdir()
        git(work, "init", "-q", "-b", "main")
        (work / "test_app.py").write_text("def test_ok():\n    assert True\n")
        git(work, "add", ".")
        git(work, "commit", "-qm", "first")
        head = git(work, "rev-parse", "HEAD")

        # Two verifiers on two machines; only their public keys go in the trust file.
        priv_a, pub_a = keys.generate()
        priv_b, pub_b = keys.generate()
        trust = keys.parse_trust(keys.trust_line("verifier-a", pub_a)
                                 + keys.trust_line("verifier-b", pub_b))
        identities = parse_identities('[groups]\nmachine-a = ["alice", "verifier-a"]\n'
                                      'machine-b = ["verifier-b"]\n')
        store = DirStore(root / "reports")

        def facts(builder="alice", sha=head):
            reports, errors = store.load("demo/app", sha)
            return Facts(head=sha, builder=builder, repo="demo/app", reports=tuple(reports),
                         other_shas=tuple(store.other_shas("demo/app", sha)),
                         lookup_errors=tuple(errors))

        show("1. nothing recorded yet", decide(facts(), trust, identities))

        # A stand-in for a test suite: prints a pytest-style summary and exits 0.
        suite = [sys.executable, "-c", "print('1 passed in 0.01s')"]

        # verifier-a runs on alice's own machine: the run is real, but not independent.
        store.save(rpt.sign(record(suite, repo="demo/app", verifier="verifier-a",
                                   builder="alice", cwd=work), priv_a))
        show("2. pass from a verifier on alice's machine", decide(facts(), trust, identities))

        # Someone writes a green report by hand and signs it with a key nobody trusts.
        rogue_priv, _ = keys.generate()
        forged = rpt.sign({**store.load("demo/app", head)[0][0], "verifier": "verifier-b"},
                          rogue_priv)
        store.save(forged)
        show("3. plus a forged green claiming verifier-b", decide(facts(), trust, identities))

        # verifier-b runs the full suite on its own machine and signs with its own key.
        store.save(rpt.sign(record(suite, repo="demo/app", verifier="verifier-b",
                                   builder="alice", cwd=work), priv_b))
        show("4. plus an independent signed full pass", decide(facts(), trust, identities))

        # A new commit lands on the branch: the old reports are for the old sha.
        (work / "more.py").write_text("x = 1\n")
        git(work, "add", ".")
        git(work, "commit", "-qm", "second")
        new_head = git(work, "rev-parse", "HEAD")
        show("5. the head moved", decide(facts(sha=new_head), trust, identities))

        # On the new head, verifier-b passes but another run fails: red always blocks.
        store.save(rpt.sign(record(suite, repo="demo/app", verifier="verifier-b",
                                   builder="alice", cwd=work), priv_b))
        failing = [sys.executable, "-c", "raise SystemExit(1)"]
        store.save(rpt.sign(record(failing, repo="demo/app", verifier="verifier-a",
                                   builder="alice", cwd=work), priv_a))
        show("6. new head: one pass and one fail", decide(facts(sha=new_head), trust, identities))


if __name__ == "__main__":
    main()
