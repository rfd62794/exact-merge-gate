# exact-merge-gate

A small merge gate for teams of coding agents and humans. It lets a pull request merge only
when a stored test report proves the full test suite passed on the exact commit being merged,
run by someone other than the person or agent who built it, and signed so it cannot be forged.
Merge bots usually trust a green status check. This one trusts a signed report keyed by commit
sha, and when anything is unclear it defers instead of merging.

## The problem

When several agents (or people) build and merge each other's work, "CI is green" hides a lot
of questions:

- Green for which commit? A status can belong to the previous push.
- Green from what run? A targeted run of a few tests, or a rerun of only the tests that failed
  last time, is not the same as the full suite.
- Green according to whom? A builder who also verifies its own work, possibly under a second
  name on the same machine, is not an independent check.
- Green written by whom? A status or a JSON file anyone with push access can write is not
  evidence.

exact-merge-gate turns those questions into one pure function, `decide()`, that allows a merge
only on positive proof and gives a plain reason for every deferral.

## Install

From git for now (Python 3.11 or newer):

```bash
uv tool install git+https://github.com/rfd62794/exact-merge-gate
# or: pip install git+https://github.com/rfd62794/exact-merge-gate
```

The only runtime dependency is `cryptography` (for Ed25519).

## 60-second quickstart

This makes a throwaway repo, records a signed passing report as `verifier-a`, and asks the gate
whether `alice` (the builder) may merge, then whether `verifier-a` may merge its own work.

```bash
cd "$(mktemp -d)"
exact-merge-gate keygen --name verifier-a --out keys > trusted_keys

git init -q app && cd app
printf 'import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n' > test_ok.py
git add . && git -c user.name=alice -c user.email=alice@example.com commit -qm first

exact-merge-gate record --repo demo/app --verifier verifier-a \
  --key ../keys/verifier-a.key --store ../reports -- python3 -m unittest -q

HEAD_SHA=$(git rev-parse HEAD)
exact-merge-gate check --repo demo/app --head "$HEAD_SHA" --builder alice \
  --trust ../trusted_keys --store ../reports; echo "exit $?"
exact-merge-gate check --repo demo/app --head "$HEAD_SHA" --builder verifier-a \
  --trust ../trusted_keys --store ../reports; echo "exit $?"
```

The last two commands print:

```text
allow: full pass on 1adb049934e2 by verifier-a (key 266717088f8c6265)
exit 0
defer: no merge proof for 1adb049934e2: self-verification: verifier verifier-a is the builder
exit 4
```

(Your sha and key id will differ.) The quickstart keeps the trust file outside the repository.
In a real project you keep it on your protected branch and pass `--trust-ref origin/main`; see
the trust model below. For a tour of the other rules (forged reports, a moved head,
a red report, a verifier on the builder's machine) run `uv run python examples/walkthrough.py`
from a clone.

## How it works

### Commands

| Command | What it does | Exit codes |
| --- | --- | --- |
| `keygen --name N` | Writes `N.key` (mode 600) and `N.pub`, prints the trust line | 0, 1 |
| `record ... -- CMD` | Runs `CMD` on the current `HEAD`, signs and stores a report | 0 pass, 1 non-pass recorded, 3 refused or not saved everywhere |
| `check --head SHA --builder B` | Decides; prints `allow:` or `defer:` and a reason | 0 allow, 4 defer |
| `merge --pr N` | Reads the PR and its commits from GitHub, checks its head, then merges with `sha=<head>` | 0 merged, 4 deferred |
| `sync` | Fetches, unions and pushes the git notes that hold reports | 0, 1 |

`record` refuses (and writes nothing) when the work tree has uncommitted or untracked changes,
or when `HEAD` moves while the tests run, because then the result would not be about `HEAD`. It
marks a run as `rerun_only` when the command uses `--lf`, `--last-failed`, `--sw`,
`--stepwise`, `--sw-skip` or `--stepwise-skip` (also inside a wrapped command such as
`sh -c "pytest --lf"`), and downgrades a `full` run to `partial` when pytest reports deselected
tests. With `--timeout`, the whole process group is killed, so `uv run pytest` or a shell
wrapper cannot leave the tests running.

`merge` calls GitHub's REST merge endpoint with the `sha` parameter, so GitHub itself refuses
(HTTP 409) if the branch moved between the check and the merge. The default method is `merge`;
`--method rebase` or `--method squash` must be asked for. The token is read from
`$GITHUB_TOKEN` (or `--token-env`) and never printed.

The builder defaults to the PR author, and every author and committer of the PR's commits
counts as a builder too (GitHub's own `web-flow` committer aside): someone who pushed a commit
onto another person's PR built part of its head and may not verify it. If GitHub cannot link a
commit's author or committer to an account, `merge` defers unless you name the builder with
`--builder`. A network error before the merge call defers; one during it defers and says that
the outcome is unknown. `check` and `merge` answer exit code 4 for any unexpected error, never a
traceback.

### The decision

`decide(facts, trust, identities, policy, now)` is pure: no files, no network, no clock unless
you pass one. It allows only when one report:

1. is for exactly the head sha (full 40 or 64 hex; a short sha never matches),
2. is tier `full` with outcome `pass`, and not `rerun_only`,
3. is well formed and signed by a key the trust file lists for the verifier it names,
4. has no failures or errors in its counts and did not run zero tests,
5. has not expired, is not older than `--max-age-hours` if set, and did not finish in the future,
6. comes from a verifier who is not a builder, and not in the same identity group as one (the
   builder passed to the gate, any other contributor such as a commit author on the PR, or the
   builder named in the report).

It defers, with a reason and exit code 4, on everything else, including:

- no report for the head, or reports only for other commits (the head moved),
- any `fail` or `error` report for the head from anyone, signed or not (red always blocks;
  a forged red can delay a merge but never cause one),
- an unknown outcome value for the head,
- an unsigned, forged, altered or wrongly attributed green (ignored, never counted),
- a key that the trust file lists under two identities, or an identity listed in two groups,
- an unknown builder (unless `--no-require-builder`),
- a report that names a different builder than the gate was told,
- any lookup error: an unreadable report file or note line (duplicate JSON keys included), a
  report filed under one commit that names another, a missing trust file, a git error,
- a trust or identities file read from the work tree without `--trust-ref` (see below).

A `pass` that is rejected never blocks; a better report for the same head can still allow.
An `expired` run (the test command hit `--timeout`) is not proof and does not block.

### Report format

One JSON object per run. The verifier signs the canonical JSON of every field except
`signature`: exactly Python's `json.dumps(body, sort_keys=True, separators=(",", ":"),
ensure_ascii=True)`, so keys sorted by code point, no whitespace, and every non-ASCII character
escaped as `\uXXXX` (a surrogate pair above U+FFFF). The signature covers the parsed values, so
any change to a value, a key or a JSON type (`1`, `1.0`, `true`) breaks it:

```json
{
  "format": "exact-merge-gate/report/v1",
  "repo": "demo/app",
  "sha": "1adb049934e2a923451a980ee3e05548ce7ba3ea",
  "tier": "full",
  "outcome": "pass",
  "verifier": "verifier-a",
  "builder": null,
  "started_at": "2026-12-12T23:07:00Z",
  "finished_at": "2026-12-12T23:07:00Z",
  "counts": {"passed": 1, "failed": 0, "errors": 0, "skipped": 0},
  "command": "python3 -m unittest -q",
  "rerun_only": false,
  "expires_at": null,
  "key_id": "266717088f8c6265",
  "signature": "<base64 Ed25519 signature>"
}
```

`tier` is one of `full`, `targeted`, `partial`. `outcome` is one of `pass`, `fail`, `error`,
`expired`. Counts are parsed from pytest or unittest output when possible and are `null` when
unknown. `key_id` is the first 16 hex digits of the sha256 of the raw public key.

### Storage

- **Directory** (`--store`, default `~/.exact-merge-gate/reports`):
  `<owner__name>/<sha>/<finished>-<verifier>-<keyid>.json`, one file per report, never
  overwritten.
- **Git notes** (`--notes`): JSON lines in a note on the commit, under
  `refs/notes/exact-merge-gate`. `exact-merge-gate sync` fetches the remote's notes, merges
  them with git's `cat_sort_uniq` strategy (a union of report lines) and pushes, so several
  machines can share reports through any git remote.

Both stores are append-only. To get past a red report, push a new commit.

### Trust model

- **Trust file** (`.exact-merge-gate/trusted_keys`), one line per key:
  `verifier-a ed25519:<base64 public key>`. It decides which identity each key speaks for, so it
  should live on your protected default branch and change only through a reviewed merge. Pass
  `--trust-ref origin/main` to read it (and the identities file) from that ref. Without
  `--trust-ref`, `check` and `merge` refuse (exit 4) a trust or identities file inside the git
  work tree, because the work tree may hold the very change being judged, which could add its
  own key or drop a group. A file outside any checkout (an absolute path you control) is read
  from disk.
- **Identities file** (`identities.toml` next to the trust file, optional), groups of names
  that share a machine or install:

  ```toml
  [groups]
  machine-a = ["alice", "builder-1"]
  machine-b = ["verifier-a"]
  ```

  A verifier in the builder's group is not independent. `--require-groups` makes an unlisted
  builder or verifier a deferral.
- **Keys** stay on the verifier's machine with mode 600; `record` refuses a key file other users
  can read. Several keys may share one identity (for rotation): add a line, and remove the old
  one when you are done with it.
- **The test command runs the change's own code.** `record` does not sandbox it: the tests run
  as the user who holds the signing key and can write the report store, so a hostile change
  could read the key or delete a red report. Run untrusted changes in a container or as a
  separate user that cannot read the key or the store, and sign outside it.
- **The stores are append-only by convention.** Anyone who can write the report directory, or
  force-push the notes ref on your remote, can delete a red report. Protect both.

## Comparison with existing tools

These are good tools, and several are far more complete. The difference here is narrow: what
counts as evidence.

- **bors-ng** pioneered testing the merge result before landing it on GitHub. It is no longer
  maintained, and its authors point users to GitHub merge queue.
- **Kodiak** and **Bulldozer** are GitHub apps that merge (and update) pull requests once the
  branch protection requirements are met. They trust the status checks GitHub reports.
- **Zuul** and **Prow** are full gating and CI systems with speculative merge testing. They run
  as several services (Zuul) or on Kubernetes (Prow), which is a lot to stand up for a small
  team.
- **Marge-bot** rebases and merges merge requests after CI passes, for GitLab only.
- **GitHub merge queue** is built in, tests pull requests against the latest base, and is the
  right default for most teams on GitHub. Like the bots above, it trusts whatever writes the
  required status checks.

exact-merge-gate is a single command with no server. It does not run your CI; it asks for a
signed report from a named, independent verifier for the exact sha, and can sit in front of any
of the above or be used on its own.

## Limits and non-goals

- **It tests the head, not the merge result.** If the base branch moved, the head can pass and
  still break after merging. Rebase before recording, require the branch to be up to date in
  branch protection, or put a merge queue after this gate.
- **A signature proves who wrote a report, not that the tests are good.** A verifier with a
  stolen key, or a verifier that lies, can sign a false pass. Independence and the trust file
  limit who can do that; they do not make it impossible.
- **The identities file only knows what you declare.** If one machine runs two names that are not
  grouped, the gate cannot tell.
- **Red is permanent for a sha.** A flaky test that fails once blocks that commit. This is on
  purpose; push a fix or a new commit.
- **Tier is the verifier's signed claim.** `record` catches common cases (deselected tests,
  rerun flags), not every way to run fewer tests. Running one test file still records `full`,
  and the change under test controls its own test configuration (it can skip or delete tests).
  A pass after retries from a plugin such as pytest-rerunfailures counts as a pass.
- **Unknown counts are allowed.** When `record` cannot parse a test summary, the counts are
  `null` and a zero exit code is still a pass. A command that runs nothing and exits 0 would
  pass; review the `command` field when you add a verifier.
- No GitHub App, webhook server, queue, or GitLab support. `merge` is a thin REST call.
- No key revocation lists or rotation chains; remove a key from the trust file to revoke it.

## Development

```bash
uv sync
uv run pytest -q
uv run ruff check .
```

## License

MIT. Copyright (c) 2026 Robert Floyd Dugger (RFD IT Services). See [LICENSE](LICENSE).
