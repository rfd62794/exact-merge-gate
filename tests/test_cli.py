"""End to end through the CLI, with a fake GitHub. Nothing here touches the network."""

import json
import sys
from pathlib import Path

import pytest
from conftest import Signer, git, signed

from exact_merge_gate import keys
from exact_merge_gate.cli import main
from exact_merge_gate.store import DirStore

PY = sys.executable


@pytest.fixture
def setup(tmp_path, repo):
    """A repo whose committed trust file trusts verifier-a, plus verifier-a's key on disk."""
    key_path, _, raw_pub = keys.write_keypair(tmp_path / "keys", "verifier-a")
    (repo / ".exact-merge-gate").mkdir()
    (repo / ".exact-merge-gate" / "trusted_keys").write_text(keys.trust_line("verifier-a", raw_pub))
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "trust verifier-a")
    env = {"EXACT_MERGE_GATE_HOME": str(tmp_path / "home"), "EXACT_MERGE_GATE_REPO": "acme/app"}
    return repo, key_path, env


def cli(env, *args, **kw):
    return main(list(args), env=env, **kw)


def record_pass(repo, key_path, env, *extra):
    return cli(env, "record", "--workdir", str(repo), "--verifier", "verifier-a",
               "--key", str(key_path), *extra, "--", PY, "-c", "print('3 passed in 0.1s')")


def test_keygen_prints_a_trust_line(tmp_path, capsys):
    assert main(["keygen", "--name", "verifier-a", "--out", str(tmp_path)], env={}) == 0
    line = capsys.readouterr().out
    assert keys.parse_trust(line).owners
    assert main(["keygen", "--name", "verifier-a", "--out", str(tmp_path)], env={}) == 1


def test_record_then_check(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    capsys.readouterr()
    assert cli(env, "check", "--workdir", str(repo), "--head", head, "--builder", "alice") == 0
    assert capsys.readouterr().out.startswith("allow:")
    assert cli(env, "check", "--workdir", str(repo), "--head", head,
               "--builder", "verifier-a") == 4
    assert "self-verification" in capsys.readouterr().out


def test_record_fail_exit_code_and_red_blocks(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    assert cli(env, "record", "--workdir", str(repo), "--verifier", "verifier-a",
               "--key", str(key_path), "--", PY, "-c", "raise SystemExit(1)") == 1
    capsys.readouterr()
    assert cli(env, "check", "--workdir", str(repo), "--head", head, "--builder", "alice",
               "--json") == 4
    out = json.loads(capsys.readouterr().out)
    assert out["allow"] is False and out["exit_code"] == 4 and "fail report" in out["reason"]


def test_record_refuses_dirty_tree(setup, capsys):
    repo, key_path, env = setup
    (repo / "scratch.txt").write_text("x")
    assert record_pass(repo, key_path, env) == 3
    assert "nothing recorded" in capsys.readouterr().err


def test_check_with_notes_only(setup, capsys, tmp_path):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env, "--notes", "--store", str(tmp_path / "a")) == 0
    assert cli(env, "check", "--workdir", str(repo), "--head", head, "--builder", "alice",
               "--notes", "--store", str(tmp_path / "empty")) == 0


def test_missing_trust_file_defers(setup, capsys):
    repo, _, env = setup
    assert cli(env, "check", "--workdir", str(repo), "--head", "a" * 40, "--builder", "alice",
               "--trust", "nope") == 4
    assert "lookup failed" in capsys.readouterr().out


def test_explicit_missing_identities_file_defers(setup, capsys):
    repo, _, env = setup
    assert cli(env, "check", "--workdir", str(repo), "--head", "a" * 40, "--builder", "alice",
               "--identities", "missing.toml") == 4


def test_trust_ref_ignores_a_trust_file_edited_in_the_work_tree(setup, capsys):
    """A pull request that adds its own key to the trust file must not trust itself."""
    repo, _, env = setup
    head = git(repo, "rev-parse", "HEAD")
    mallory = Signer("verifier-m")
    trust = repo / ".exact-merge-gate" / "trusted_keys"
    trust.write_text(trust.read_text() + mallory.line)
    reports = Path(env["EXACT_MERGE_GATE_HOME"]) / "reports"
    DirStore(reports).save(signed(mallory, repo="acme/app", sha=head))
    args = ["check", "--workdir", str(repo), "--head", head, "--builder", "alice"]
    assert cli(env, *args) == 0                       # the edited work tree trusts mallory
    assert cli(env, *args, "--trust-ref", "main") == 4  # the protected branch does not
    assert "unknown key" in capsys.readouterr().out


def test_trust_ref_reads_identities_at_the_ref(setup, capsys):
    repo, key_path, env = setup
    (repo / ".exact-merge-gate" / "identities.toml").write_text(
        '[groups]\nmachine-a = ["alice", "verifier-a"]\n')
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "identities")
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    capsys.readouterr()
    assert cli(env, "check", "--workdir", str(repo), "--head", head, "--builder", "alice",
               "--trust-ref", "main") == 4
    assert "shares a machine" in capsys.readouterr().out


# --- merge ----------------------------------------------------------------------------------------

class FakeGitHub:
    def __init__(self, head, *, state="open", draft=False, author="alice", merge_status=200):
        self.head, self.state, self.draft, self.author = head, state, draft, author
        self.merge_status = merge_status
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, json.loads(body) if body else None))
        if method == "GET":
            return 200, {"state": self.state, "draft": self.draft,
                         "head": {"sha": self.head}, "user": {"login": self.author}}
        if self.merge_status == 200:
            return 200, {"merged": True, "sha": "c" * 40}
        return self.merge_status, {"message": "Head branch was modified"}

    @property
    def puts(self):
        return [c for c in self.calls if c[0] == "PUT"]


def merge(env, repo, http, *extra):
    env = {**env, "GITHUB_TOKEN": "test-token"}
    return main(["merge", "--workdir", str(repo), "--pr", "7", *extra], env=env, http=http)


def test_merge_passes_the_exact_sha_and_never_squashes_by_default(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head)
    assert merge(env, repo, fake) == 0
    _, url, headers, body = fake.puts[0]
    assert url.endswith("/repos/acme/app/pulls/7/merge")
    assert body == {"sha": head, "merge_method": "merge"}
    assert headers["Authorization"] == "Bearer test-token"
    assert "test-token" not in capsys.readouterr().out


def test_merge_method_is_configurable(setup):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head)
    assert merge(env, repo, fake, "--method", "rebase") == 0
    assert fake.puts[0][3]["merge_method"] == "rebase"


def test_merge_defers_without_calling_merge_when_there_is_no_proof(setup, capsys):
    repo, _, env = setup
    fake = FakeGitHub(git(repo, "rev-parse", "HEAD"))
    assert merge(env, repo, fake) == 4
    assert fake.puts == [] and "no report" in capsys.readouterr().out


def test_merge_uses_pr_author_as_builder(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head, author="verifier-a")
    assert merge(env, repo, fake) == 4
    assert fake.puts == [] and "self-verification" in capsys.readouterr().out


def test_merge_defers_when_github_reports_the_head_moved(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    assert merge(env, repo, FakeGitHub(head, merge_status=409)) == 4
    assert "no longer" in capsys.readouterr().out


def test_merge_defers_when_expected_head_differs(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head)
    assert merge(env, repo, fake, "--head", "d" * 40) == 4
    assert fake.puts == [] and "head moved" in capsys.readouterr().out


@pytest.mark.parametrize(("kw", "word"), [({"state": "closed"}, "closed"),
                                          ({"draft": True}, "draft")])
def test_merge_defers_on_closed_or_draft(setup, capsys, kw, word):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head, **kw)
    assert merge(env, repo, fake) == 4
    assert fake.puts == [] and word in capsys.readouterr().out


def test_merge_without_token_defers(setup, capsys):
    repo, _, env = setup
    fake = FakeGitHub("a" * 40)
    assert main(["merge", "--workdir", str(repo), "--pr", "7"], env=env, http=fake) == 4
    assert fake.calls == [] and "GITHUB_TOKEN" in capsys.readouterr().out


def test_merge_lookup_failure_defers(setup, capsys):
    repo, _, env = setup
    assert merge(env, repo, lambda *a: (500, None)) == 4
    assert "lookup failed" in capsys.readouterr().out
