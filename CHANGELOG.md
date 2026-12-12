# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-12

### Added

- Pure `decide()` merge decision: allows only on a signed, independent, full-tier pass for the
  exact head sha; defers with a reason (exit code 4) on any doubt.
- Report format v1, signed with Ed25519 over canonical JSON.
- Trust file (`identity ed25519:<key>` lines) and optional identities file grouping names that
  share a machine or install.
- Directory store and git notes store, with `sync` to share notes through a git remote.
- CLI: `keygen`, `record`, `check`, `merge` (GitHub REST merge with the `sha` parameter) and
  `sync`.
- `check` and `merge` refuse a trust or identities file inside the work tree unless it is read
  from a protected ref with `--trust-ref`.
- `merge` treats every author and committer of the pull request's commits as a builder.
