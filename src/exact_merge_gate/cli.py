"""Command line: keygen, record, check, merge, sync.

Exit codes: 0 allow (or merged, or a pass recorded), 4 defer (nothing merged), 1 a non-pass
was recorded or keygen failed, 2 bad usage, 3 record refused and wrote nothing.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__, keys
from . import report as rpt
from .gate import DEFER, Decision, Facts, Identities, Policy, decide, parse_identities
from .github import DEFAULT_API, METHODS, GitHub, GitHubError, HttpFn, urllib_http
from .record import RecordError, record
from .store import DEFAULT_NOTES_REF, DirStore, GitRunner, NotesStore, StoreError, load_all
from .store import run_git as default_git

DEFAULT_TRUST = ".exact-merge-gate/trusted_keys"
DEFAULT_IDENTITIES = ".exact-merge-gate/identities.toml"
REFUSED = 3


def _home(env: Mapping[str, str]) -> Path:
    return Path(env.get("EXACT_MERGE_GATE_HOME") or Path.home() / ".exact-merge-gate")


def _parser(env: Mapping[str, str]) -> argparse.ArgumentParser:
    home = _home(env)
    stores = argparse.ArgumentParser(add_help=False)
    stores.add_argument("--store", type=Path,
                        default=Path(env.get("EXACT_MERGE_GATE_STORE") or home / "reports"),
                        help="report directory (default: %(default)s)")
    stores.add_argument("--notes", action="store_true",
                        help="also read/write reports as git notes in --workdir")
    stores.add_argument("--notes-ref", default=DEFAULT_NOTES_REF)
    stores.add_argument("--workdir", type=Path, default=Path("."),
                        help="the git checkout (default: current directory)")
    stores.add_argument("--repo", default=env.get("EXACT_MERGE_GATE_REPO"),
                        help="repository name, e.g. owner/name")

    gate = argparse.ArgumentParser(add_help=False)
    gate.add_argument("--trust", default=DEFAULT_TRUST, help="trusted keys file")
    gate.add_argument("--trust-ref", help="read --trust and --identities from this git ref "
                                          "(for example origin/main) instead of the work tree")
    gate.add_argument("--identities", help=f"identity groups file (default: {DEFAULT_IDENTITIES} "
                                           "when present)")
    gate.add_argument("--max-age-hours", type=float, help="ignore passes older than this")
    gate.add_argument("--no-require-builder", action="store_true",
                      help="allow without knowing who built the head (not recommended)")
    gate.add_argument("--require-groups", action="store_true",
                      help="builder and verifier must both appear in the identities file")
    gate.add_argument("--json", action="store_true", help="print the decision as JSON")

    parser = argparse.ArgumentParser(prog="exact-merge-gate", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create a signing key pair and print its trust line")
    p.add_argument("--name", required=True, help="the identity this key speaks for")
    p.add_argument("--out", type=Path, default=home / "keys")

    p = sub.add_parser("record", parents=[stores],
                       help="run the tests for HEAD and store a signed report")
    p.add_argument("--verifier", required=True, help="who ran the tests (the key's identity)")
    p.add_argument("--key", type=Path, required=True, help="the verifier's private key file")
    p.add_argument("--builder", help="who built this commit, if known")
    p.add_argument("--tier", default="full", choices=rpt.TIERS)
    p.add_argument("--timeout", type=float, help="seconds before the run counts as expired")
    p.add_argument("--expires-in-hours", type=float, help="the report stops counting after this")
    p.add_argument("--rerun-only", action="store_true",
                   help="mark this run as a rerun of failed tests (never merge proof)")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="-- test command")

    p = sub.add_parser("check", parents=[stores, gate], help="allow (0) or defer (4) a head")
    p.add_argument("--head", required=True, help="the full sha that would be merged")
    p.add_argument("--builder", help="who built the head")

    p = sub.add_parser("merge", parents=[stores, gate],
                       help="check, then merge a GitHub pull request at its exact head")
    p.add_argument("--pr", type=int, required=True)
    p.add_argument("--head", help="expected head sha; defer if the pull request moved")
    p.add_argument("--builder", help="who built the head (default: the pull request author)")
    p.add_argument("--method", default="merge", choices=METHODS)
    p.add_argument("--api-url", default=DEFAULT_API)
    p.add_argument("--token-env", default="GITHUB_TOKEN",
                   help="environment variable holding the token (never printed)")

    p = sub.add_parser("sync", help="fetch, union and push the git notes holding reports")
    p.add_argument("--remote", default="origin")
    p.add_argument("--notes-ref", default=DEFAULT_NOTES_REF)
    p.add_argument("--workdir", type=Path, default=Path("."))
    return parser


def _stores(args, git: GitRunner) -> list:
    out: list = [DirStore(args.store)]
    if args.notes:
        out.append(NotesStore(args.workdir, args.notes_ref, git))
    return out


def _read_config(args, git: GitRunner, path: str, required: bool) -> str | None:
    """Text of a config file, from the work tree or from --trust-ref. None when an optional
    file is absent; raises on any other failure."""
    if args.trust_ref:
        spec = f"{args.trust_ref}:{path}"
        if git(["cat-file", "-e", spec], args.workdir, None)[0] != 0:
            if required:
                raise FileNotFoundError(f"{path} not found at {args.trust_ref}")
            return None
        code, out, err = git(["show", spec], args.workdir, None)
        if code != 0:
            raise OSError(f"git show {spec} failed: {err.strip()}")
        return out
    full = args.workdir / path if not Path(path).is_absolute() else Path(path)
    if not full.exists() and not required:
        return None
    return full.read_text(encoding="utf-8")


def _policy(args) -> Policy:
    return Policy(
        require_builder=not args.no_require_builder,
        require_groups=args.require_groups,
        max_age=timedelta(hours=args.max_age_hours) if args.max_age_hours else None,
    )


def _decide(args, head: str, builder: str | None, git: GitRunner,
            now: datetime | None) -> Decision:
    if not args.repo:
        return Decision(False, "no --repo given")
    try:
        trust = keys.parse_trust(_read_config(args, git, args.trust, required=True) or "")
        ids_text = _read_config(args, git, args.identities or DEFAULT_IDENTITIES,
                                required=bool(args.identities))
        identities = parse_identities(ids_text) if ids_text else Identities()
    except Exception as exc:  # noqa: BLE001 - any config failure defers
        return Decision(False, f"lookup failed: trust or identities file: {exc}")
    reports, others, errors = load_all(_stores(args, git), args.repo, head)
    facts = Facts(head=head, builder=builder, repo=args.repo, reports=tuple(reports),
                  other_shas=tuple(others), lookup_errors=tuple(errors))
    return decide(facts, trust, identities, _policy(args), now)


def _emit(decision: Decision, as_json: bool, extra: dict | None = None) -> int:
    if as_json:
        print(json.dumps({"allow": decision.allow, "reason": decision.reason,
                          "exit_code": decision.exit_code, **(extra or {})}))
    else:
        print(("allow: " if decision.allow else "defer: ") + decision.reason)
    return decision.exit_code


def _cmd_keygen(args) -> int:
    try:
        key_path, pub_path, raw_pub = keys.write_keypair(args.out, args.name)
    except keys.KeyFileError as exc:
        print(f"exact-merge-gate: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {key_path} (private, keep it secret) and {pub_path}", file=sys.stderr)
    print(f"key id {keys.key_id(raw_pub)}; add this line to your trusted keys file:",
          file=sys.stderr)
    print(keys.trust_line(args.name, raw_pub), end="")
    return 0


def _cmd_record(args, git: GitRunner) -> int:
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not args.repo:
        print("exact-merge-gate: --repo is required", file=sys.stderr)
        return 2
    try:
        raw_priv = keys.load_private(args.key)
        unsigned = record(
            cmd, repo=args.repo, verifier=args.verifier, builder=args.builder,
            cwd=args.workdir, tier=args.tier, timeout=args.timeout,
            expires_in=timedelta(hours=args.expires_in_hours) if args.expires_in_hours else None,
            rerun_only=args.rerun_only, git=git,
        )
        signed = rpt.sign(unsigned, raw_priv)
        for store in _stores(args, git):
            store.save(signed)
    except (RecordError, keys.KeyFileError, StoreError) as exc:
        print(f"exact-merge-gate: {exc}; nothing recorded", file=sys.stderr)
        return REFUSED
    print(f"recorded {signed['outcome']} ({signed['tier']}) for {signed['sha'][:12]} "
          f"by {signed['verifier']}, key {signed['key_id']}")
    return 0 if signed["outcome"] == "pass" else 1


def _cmd_check(args, git: GitRunner, now: datetime | None) -> int:
    return _emit(_decide(args, args.head, args.builder, git, now), args.json)


def _cmd_merge(args, git: GitRunner, http: HttpFn, env: Mapping[str, str],
               now: datetime | None) -> int:
    def defer(reason: str) -> int:
        return _emit(Decision(False, reason), args.json)

    token = env.get(args.token_env)
    if not token:
        return defer(f"no GitHub token in ${args.token_env}")
    if not args.repo:
        return defer("no --repo given")
    gh = GitHub(token, http=http, api=args.api_url)
    try:
        pr = gh.pull(args.repo, args.pr)
    except GitHubError as exc:
        return defer(f"lookup failed: {exc}")
    if pr.state != "open":
        return defer(f"pull request #{pr.number} is {pr.state}")
    if pr.draft:
        return defer(f"pull request #{pr.number} is a draft")
    if args.head and rpt.norm_sha(args.head) != pr.head_sha:
        return defer(f"the head moved: pull request is at {pr.head_sha[:12]}, "
                     f"expected {str(args.head)[:12]}")
    decision = _decide(args, pr.head_sha, args.builder or pr.author or None, git, now)
    if not decision.allow:
        return _emit(decision, args.json)
    try:
        result = gh.merge(args.repo, pr.number, pr.head_sha, args.method)
    except GitHubError as exc:
        return defer(str(exc))
    if not result.merged:
        return defer(result.message)
    return _emit(Decision(True, f"{decision.reason}; {result.message}", decision.proof),
                 args.json, {"merged": True})


def _cmd_sync(args, git: GitRunner) -> int:
    try:
        NotesStore(args.workdir, args.notes_ref, git).sync(args.remote)
    except StoreError as exc:
        print(f"exact-merge-gate: {exc}", file=sys.stderr)
        return 1
    print(f"synced {args.notes_ref} with {args.remote}")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    git: GitRunner = default_git,
    http: HttpFn = urllib_http,
    env: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> int:
    env = os.environ if env is None else env
    args = _parser(env).parse_args(argv)
    if args.command == "keygen":
        return _cmd_keygen(args)
    if args.command == "record":
        return _cmd_record(args, git)
    if args.command == "check":
        return _cmd_check(args, git, now)
    if args.command == "merge":
        return _cmd_merge(args, git, http, env, now)
    if args.command == "sync":
        return _cmd_sync(args, git)
    return DEFER  # pragma: no cover - argparse requires a command


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
