"""Shared helpers. Every key is generated at test time; none is committed."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from exact_merge_gate import keys
from exact_merge_gate import report as rpt

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
HEAD = "a" * 40
OTHER = "b" * 40


@pytest.fixture(autouse=True)
def isolated_git(tmp_path_factory, monkeypatch):
    """Git in tests never reads the developer's config and always has an identity."""
    cfg = tmp_path_factory.mktemp("gitcfg") / "config"
    cfg.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "builder-1")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "builder-1@example.com")


class Signer:
    """One identity with a fresh key pair."""

    def __init__(self, identity: str):
        self.identity = identity
        self.priv, self.pub = keys.generate()

    @property
    def line(self) -> str:
        return keys.trust_line(self.identity, self.pub)


@pytest.fixture
def verifier():
    return Signer("verifier-a")


@pytest.fixture
def other_verifier():
    return Signer("verifier-b")


def trust_of(*signers: Signer) -> keys.TrustStore:
    return keys.parse_trust("".join(s.line for s in signers))


def unsigned(**over) -> dict:
    fields = {
        "repo": "acme/widgets",
        "sha": HEAD,
        "tier": "full",
        "outcome": "pass",
        "verifier": "verifier-a",
        "builder": None,
        "started_at": NOW - timedelta(minutes=10),
        "finished_at": NOW - timedelta(minutes=5),
        "counts": {"passed": 12, "failed": 0, "errors": 0, "skipped": 1},
        "command": "pytest -q",
    }
    fields.update(over)
    return rpt.make(**fields)


def signed(signer: Signer, **over) -> dict:
    over.setdefault("verifier", signer.identity)
    return rpt.sign(unsigned(**over), signer.priv)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path) -> Path:
    """A git repo with one commit."""
    path = tmp_path / "work"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    (path / "README.txt").write_text("hello\n")
    git(path, "add", ".")
    git(path, "commit", "-qm", "first")
    return path
