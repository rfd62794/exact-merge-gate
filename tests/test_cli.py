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
TRUST_REF = ("--trust-ref", "main")  # read the trust file from the protected branch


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


def check(env, repo, head, *extra, builder="alice"):
    return cli(env, "check", "--workdir", str(repo), "--head", head, "--builder", builder,
               *TRUST_REF, *extra)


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
    assert check(env, repo, head) == 0
    assert capsys.readouterr().out.startswith("allow:")
    assert check(env, repo, head, builder="verifier-a") == 4
    assert "self-verification" in capsys.readouterr().out


def test_record_fail_exit_code_and_red_blocks(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    assert cli(env, "record", "--workdir", str(repo), "--verifier", "verifier-a",
               "--key", str(key_path), "--", PY, "-c", "raise SystemExit(1)") == 1
    capsys.readouterr()
    assert check(env, repo, head, "--json") == 4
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
    assert check(env, repo, head, "--notes", "--store", str(tmp_path / "empty")) == 0


def test_missing_trust_file_defers(setup, capsys, tmp_path):
    repo, _, env = setup
    assert check(env, repo, "a" * 40, "--trust", "nope") == 4
    assert "lookup failed" in capsys.readouterr().out
    assert cli(env, "check", "--workdir", str(repo), "--head", "a" * 40, "--builder", "alice",
               "--trust", str(tmp_path / "nope")) == 4
    assert "lookup failed" in capsys.readouterr().out


def test_explicit_missing_identities_file_defers(setup, capsys):
    repo, _, env = setup
    assert check(env, repo, "a" * 40, "--identities", "missing.toml") == 4
    assert "lookup failed" in capsys.readouterr().out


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
    assert cli(env, *args, "--trust-ref", "main") == 4  # the protected branch does not trust it
    assert "unknown key" in capsys.readouterr().out
    assert cli(env, *args) == 4  # and the edited work tree is never read at all
    assert "inside the work tree" in capsys.readouterr().out


def test_trust_file_in_the_work_tree_is_refused_even_through_dot_dot(setup, capsys):
    repo, _, env = setup
    sub = repo / "sub"
    sub.mkdir()
    assert cli(env, "check", "--workdir", str(sub), "--head", "a" * 40, "--builder", "alice",
               "--trust", "../.exact-merge-gate/trusted_keys") == 4
    assert "inside the work tree" in capsys.readouterr().out


def test_identities_in_the_work_tree_are_refused(setup, capsys, tmp_path):
    """Deleting a group from an in-tree identities file would make a verifier look
    independent, so even an outside trust file does not make an in-tree one safe."""
    repo, key_path, env = setup
    outside = tmp_path / "trusted_keys"
    outside.write_text((repo / ".exact-merge-gate" / "trusted_keys").read_text())
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    capsys.readouterr()
    base = ["check", "--workdir", str(repo), "--head", head, "--builder", "alice",
            "--trust", str(outside)]
    assert cli(env, *base) == 0  # identities default to the trust file's folder, outside
    assert cli(env, *base, "--identities", ".exact-merge-gate/identities.toml") == 4
    assert "inside the work tree" in capsys.readouterr().out


def test_outside_a_git_checkout_the_trust_file_is_read_from_disk(setup, capsys, tmp_path):
    repo, key_path, env = setup
    outside = tmp_path / "cfg"
    outside.mkdir()
    (outside / "trusted_keys").write_text((repo / ".exact-merge-gate" / "trusted_keys")
                                          .read_text())
    (outside / "identities.toml").write_text('[groups]\nm = ["alice", "verifier-a"]\n')
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    capsys.readouterr()
    assert cli(env, "check", "--workdir", str(outside), "--head", head, "--builder", "alice",
               "--trust", "trusted_keys") == 4
    assert "shares a machine" in capsys.readouterr().out  # the sibling identities file counts


def test_trust_ref_reads_identities_at_the_ref(setup, capsys):
    repo, key_path, env = setup
    (repo / ".exact-merge-gate" / "identities.toml").write_text(
        '[groups]\nmachine-a = ["alice", "verifier-a"]\n')
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "identities")
    head = git(repo, "rev-parse", "HEAD")
    assert record_pass(repo, key_path, env) == 0
    capsys.readouterr()
    assert check(env, repo, head) == 4
    assert "shares a machine" in capsys.readouterr().out


# --- merge ----------------------------------------------------------------------------------------

class FakeGitHub:
    def __init__(self, head, *, state="open", draft=False, author="alice", merge_status=200,
                 commits=None):
        self.head, self.state, self.draft, self.author = head, state, draft, author
        self.merge_status = merge_status
        self.commits = commits if commits is not None else [
            {"sha": head, "author": {"login": author}, "committer": {"login": "web-flow"}}]
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, json.loads(body) if body else None))
        if method == "GET" and "/commits?" in url:
            page = int(url.rsplit("page=", 1)[1])
            return 200, self.commits[(page - 1) * 100 : page * 100]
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
    return main(["merge", "--workdir", str(repo), "--pr", "7", *TRUST_REF, *extra], env=env,
                http=http)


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


def test_merge_treats_every_commit_author_as_a_builder(setup, capsys):
    """verifier-a pushed a commit onto alice's pull request: it may not verify that head."""
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    commits = [{"sha": "1" * 40, "author": {"login": "alice"}, "committer": {"login": "alice"}},
               {"sha": head, "author": {"login": "Verifier-A"},
                "committer": {"login": "web-flow"}}]
    fake = FakeGitHub(head, commits=commits)
    assert merge(env, repo, fake) == 4
    assert fake.puts == [] and "self-verification" in capsys.readouterr().out


def test_merge_defers_on_commits_github_cannot_attribute(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    commits = [{"sha": head, "author": None, "committer": {"login": "web-flow"}}]
    fake = FakeGitHub(head, commits=commits)
    assert merge(env, repo, fake) == 4
    assert fake.puts == [] and "links to no account" in capsys.readouterr().out
    assert merge(env, repo, fake, "--builder", "alice") == 0  # the operator names the builder


def test_merge_reads_every_page_of_commits(setup, capsys):
    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    commits = [{"sha": f"{i:040x}", "author": {"login": "alice"},
                "committer": {"login": "alice"}} for i in range(150)]
    commits[-1]["author"] = {"login": "verifier-a"}
    assert merge(env, repo, FakeGitHub(head, commits=commits)) == 4
    assert "self-verification" in capsys.readouterr().out
    too_many = commits[:1] * 250
    assert merge(env, repo, FakeGitHub(head, commits=too_many)) == 4
    assert "cannot list them all" in capsys.readouterr().out


def test_merge_network_failure_defers_without_a_traceback(setup, capsys):
    from exact_merge_gate.github import GitHubError

    repo, key_path, env = setup
    head = git(repo, "rev-parse", "HEAD")
    record_pass(repo, key_path, env)
    fake = FakeGitHub(head)

    def flaky(method, url, headers, body):
        if method == "PUT":
            raise GitHubError("PUT request got no answer: timed out")
        return fake(method, url, headers, body)

    assert merge(env, repo, flaky) == 4
    assert "unknown whether GitHub merged" in capsys.readouterr().out


def test_unexpected_errors_defer_with_exit_4(setup, capsys):
    repo, _, env = setup

    def broken_http(*_):
        raise RuntimeError("boom")

    assert merge(env, repo, broken_http) == 4
    assert "internal error" in capsys.readouterr().out


def test_merge_rejects_a_repo_that_is_not_owner_slash_name(setup, capsys):
    repo, _, env = setup
    fake = FakeGitHub("a" * 40)
    env = {**env, "EXACT_MERGE_GATE_REPO": "acme/app/../../user"}
    assert merge(env, repo, fake) == 4
    assert fake.calls == [] and "owner/name" in capsys.readouterr().out


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_hours_and_timeouts_must_be_positive(setup, value):
    repo, key_path, env = setup
    with pytest.raises(SystemExit) as exc:
        check(env, repo, "a" * 40, "--max-age-hours", value)
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        record_pass(repo, key_path, env, "--timeout", value)


def test_record_reports_a_store_it_could_not_save_to(setup, capsys, tmp_path):
    repo, key_path, env = setup
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    assert record_pass(repo, key_path, env, "--store", str(blocker / "reports")) == 3
    assert "could not be saved everywhere" in capsys.readouterr().err
