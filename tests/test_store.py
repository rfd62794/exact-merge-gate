import json

import pytest
from conftest import HEAD, OTHER, git, signed

from exact_merge_gate.store import DirStore, NotesStore, StoreError, load_all


def test_dir_store_roundtrip_and_append_only(tmp_path, verifier):
    store = DirStore(tmp_path)
    first, second = signed(verifier), signed(verifier, outcome="fail")
    p1, p2 = store.save(first), store.save(second)
    assert p1 != p2  # same name stem, never overwritten
    reports, errors = store.load("acme/widgets", HEAD)
    assert errors == [] and sorted(r["outcome"] for r in reports) == ["fail", "pass"]


def test_dir_store_missing_dir_is_empty_not_an_error(tmp_path):
    assert DirStore(tmp_path / "nope").load("acme/widgets", HEAD) == ([], [])


def test_dir_store_unreadable_report_is_an_error(tmp_path, verifier):
    store = DirStore(tmp_path)
    path = store.save(signed(verifier))
    (path.parent / "broken.json").write_text("{not json")
    (path.parent / "list.json").write_text("[1, 2]")
    reports, errors = store.load("acme/widgets", HEAD)
    assert len(reports) == 1 and len(errors) == 2


def test_dir_store_other_shas(tmp_path, verifier):
    store = DirStore(tmp_path)
    store.save(signed(verifier))
    store.save(signed(verifier, sha=OTHER))
    assert store.other_shas("acme/widgets", HEAD) == [OTHER]


@pytest.mark.parametrize("repo", ["../x", "a/../b", "a/b/c", ""])
def test_dir_store_rejects_bad_repo_names(tmp_path, repo):
    with pytest.raises(StoreError):
        DirStore(tmp_path).load(repo, HEAD)


def test_notes_store_roundtrip(repo, verifier):
    sha = git(repo, "rev-parse", "HEAD")
    store = NotesStore(repo)
    assert store.load("acme/widgets", sha) == ([], [])
    store.save(signed(verifier, sha=sha))
    store.save(signed(verifier, sha=sha, outcome="fail"))
    reports, errors = store.load("acme/widgets", sha)
    assert errors == [] and [r["outcome"] for r in reports] == ["pass", "fail"]


def test_notes_store_corrupt_line_is_an_error(repo, verifier):
    sha = git(repo, "rev-parse", "HEAD")
    git(repo, "notes", "--ref", "refs/notes/exact-merge-gate", "add", "-m",
        json.dumps(signed(verifier, sha=sha)) + "\n\n{oops", sha)
    reports, errors = NotesStore(repo).load("acme/widgets", sha)
    assert len(reports) == 1 and "unreadable line" in errors[0]


def test_notes_store_other_shas(repo, verifier):
    first = git(repo, "rev-parse", "HEAD")
    NotesStore(repo).save(signed(verifier, sha=first))
    (repo / "b.txt").write_text("b")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "second")
    second = git(repo, "rev-parse", "HEAD")
    assert NotesStore(repo).other_shas("acme/widgets", second) == [first]


def test_notes_ref_must_be_under_refs_notes(repo):
    with pytest.raises(StoreError):
        NotesStore(repo, ref="refs/heads/main")


def test_sync_unions_reports_from_two_machines(tmp_path, repo, verifier, other_verifier):
    sha = git(repo, "rev-parse", "HEAD")
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    git(repo, "remote", "add", "origin", str(remote))
    git(repo, "push", "-q", "origin", "main")
    machine_b = tmp_path / "machine-b"
    git(tmp_path, "clone", "-q", str(remote), str(machine_b))

    a, b = NotesStore(repo), NotesStore(machine_b)
    a.save(signed(verifier, sha=sha))
    a.sync("origin")                      # first push creates the remote ref
    b.save(signed(other_verifier, sha=sha, outcome="fail"))
    b.sync("origin")                      # fetch a's note, union, push
    a.sync("origin")                      # a picks up b's red
    for store in (a, b):
        reports, errors = store.load("acme/widgets", sha)
        assert errors == []
        assert sorted(r["verifier"] for r in reports) == ["verifier-a", "verifier-b"]


def test_sync_with_nothing_anywhere_is_fine(tmp_path, repo):
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    git(repo, "remote", "add", "origin", str(remote))
    NotesStore(repo).sync("origin")


def test_load_all_turns_exceptions_into_errors(tmp_path, verifier):
    class Broken:
        def load(self, repo, sha):
            raise OSError("disk on fire")

    good = DirStore(tmp_path)
    good.save(signed(verifier))
    reports, others, errors = load_all([good, Broken()], "acme/widgets", HEAD)
    assert len(reports) == 1 and others == [] and "disk on fire" in errors[0]


def test_dir_store_report_naming_another_commit_is_an_error(tmp_path, verifier):
    """A red whose sha was damaged must not vanish silently: it might have blocked."""
    store = DirStore(tmp_path)
    path = store.save(signed(verifier))
    bad = {**signed(verifier, outcome="fail"), "sha": OTHER}
    (path.parent / "moved.json").write_text(json.dumps(bad))
    (path.parent / "nosha.json").write_text(json.dumps({"outcome": "fail"}))
    reports, errors = store.load("acme/widgets", HEAD)
    assert len(reports) == 1 and len(errors) == 2
    assert all("stored under" in e for e in errors)


def test_dir_store_duplicate_keys_are_an_error(tmp_path, verifier):
    store = DirStore(tmp_path)
    path = store.save(signed(verifier))
    text = path.read_text().replace('"outcome": "pass"', '"outcome": "fail", "outcome": "pass"')
    path.write_text(text)
    reports, errors = store.load("acme/widgets", HEAD)
    assert reports == [] and "unreadable" in errors[0]


def test_notes_line_naming_another_commit_is_an_error(repo, verifier):
    sha = git(repo, "rev-parse", "HEAD")
    git(repo, "notes", "--ref", "refs/notes/exact-merge-gate", "add", "-m",
        json.dumps(signed(verifier, sha=OTHER, outcome="fail")), sha)
    reports, errors = NotesStore(repo).load("acme/widgets", sha)
    assert reports == [] and "stored under" in errors[0]


def test_concurrent_note_saves_lose_nothing(repo, verifier):
    import threading

    sha = git(repo, "rev-parse", "HEAD")
    store = NotesStore(repo)
    failures = []

    def save(i):
        try:
            store.save(signed(verifier, sha=sha, command=f"run {i}"))
        except Exception as exc:  # noqa: BLE001
            failures.append(exc)

    threads = [threading.Thread(target=save, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    reports, errors = store.load("acme/widgets", sha)
    assert failures == [] and errors == []
    assert sorted(r["command"] for r in reports) == [f"run {i}" for i in range(8)]


def test_a_stuck_lock_is_reported(repo, verifier):
    sha = git(repo, "rev-parse", "HEAD")
    (repo / ".git" / "exact-merge-gate-refs-notes-exact-merge-gate.lock").write_text("")
    with pytest.raises(StoreError, match="held by another process"):
        NotesStore(repo, lock_timeout=0.1).save(signed(verifier, sha=sha))

