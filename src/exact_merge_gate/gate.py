"""The merge decision: one pure function that allows only on positive proof.

`decide()` does no IO. Everything it may look at arrives in `Facts`, and a lookup that failed
is itself a fact (`lookup_errors`), so "I could not read the store" can never pass. The rules:

* Allow only when a report proves a full-tier pass on exactly the head being merged, its
  signature verifies against a trusted key for the identity it names, the verifier is
  independent of the builder, and nothing has expired.
* Any failed or errored report for that head blocks, signed or not. A forged red can only delay
  a merge; it can never cause one.
* Everything else defers, with a plain reason.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from . import report as rpt
from .keys import TrustStore, norm_name

ALLOW = 0
DEFER = 4


@dataclass(frozen=True)
class Policy:
    """Knobs a team may turn. The defaults are the strict ones."""

    require_builder: bool = True
    """Defer when nobody can say who built the head."""
    require_groups: bool = False
    """Defer unless both builder and verifier appear in the identities file."""
    max_age: timedelta | None = None
    """Ignore passes older than this (on top of any expiry the report carries)."""
    clock_skew: timedelta = timedelta(minutes=5)
    """How far in the future a finish time may be before the report is not evidence."""


@dataclass(frozen=True)
class Identities:
    """Groups of identities that share a machine or install.

    A verifier in the same group as the builder is not independent of it: the same machine
    can run, and quietly edit, both. An identity listed in two groups is ambiguous."""

    groups: dict[str, frozenset[str]] = field(default_factory=dict)

    def groups_of(self, name: str) -> list[str]:
        name = norm_name(name)
        return sorted(g for g, members in self.groups.items() if name in members)


def parse_identities(text: str) -> Identities:
    """Read the identities TOML: a `[groups]` table of `group = ["name", ...]`."""
    data = tomllib.loads(text or "")
    raw = data.get("groups", {})
    if not isinstance(raw, dict):
        raise ValueError("[groups] must be a table")
    groups = {}
    for group, members in raw.items():
        if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
            raise ValueError(f"group {group!r} must be a list of names")
        groups[str(group)] = frozenset(norm_name(m) for m in members)
    return Identities(groups)


@dataclass(frozen=True)
class Facts:
    """What the caller already looked up. Nothing here is trusted on its own."""

    head: str | None
    builder: str | None
    """Who built the head (for a pull request, usually its author)."""
    repo: str | None = None
    reports: tuple = ()
    """Reports the store holds for this head (anything, including garbage)."""
    other_shas: tuple = ()
    """Shas the store holds reports for besides the head, so "head moved" can be said."""
    lookup_errors: tuple = ()
    co_builders: tuple = ()
    """Anyone else who wrote or committed part of the change, such as every commit author on
    a pull request. The verifier must be independent of each of them as well."""


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    proof: dict | None = None

    @property
    def exit_code(self) -> int:
        return ALLOW if self.allow else DEFER


def _defer(reason: str) -> Decision:
    return Decision(False, reason)


def _who(report: dict) -> str:
    return norm_name(report.get("verifier")) or "an unnamed verifier"


def _identity_problem(name: str, role: str, ids: Identities, policy: Policy) -> str | None:
    groups = ids.groups_of(name)
    if len(groups) > 1:
        return (
            f"{role} {name} is listed in several identity groups ({', '.join(groups)}), "
            "so whose machine it runs on is unclear"
        )
    if policy.require_groups and not groups:
        return f"{role} {name} is not in the identities file and the policy requires it"
    return None


def same_party(a: str, b: str, ids: Identities) -> bool:
    a, b = norm_name(a), norm_name(b)
    return a == b or bool(set(ids.groups_of(a)) & set(ids.groups_of(b)))


def _proof_problem(
    report: dict,
    builders: list[str],
    trust: TrustStore,
    ids: Identities,
    policy: Policy,
    now: datetime,
) -> str | None:
    """Why this report (already known to be for the head) is not merge proof, or None."""
    who = _who(report)
    tier, outcome = report.get("tier"), report.get("outcome")
    if outcome == "expired":
        return f"the run by {who} expired before it finished"
    if outcome != "pass":
        return f"the report from {who} is not a pass"
    if tier != "full":
        return f"a {tier or 'unknown'}-tier pass from {who} is not merge proof (only full counts)"
    if report.get("rerun_only") is not False:
        return f"the pass from {who} came only from rerunning failed tests"
    shape = rpt.problems(report)
    if shape:
        return f"malformed report from {who}: {'; '.join(shape)}"
    sig = rpt.signature_problem(report, trust)
    if sig:
        return sig
    counts = report["counts"]
    if (counts["failed"] or 0) > 0 or (counts["errors"] or 0) > 0:
        return f"the pass from {who} also reports failures or errors"
    if counts["passed"] == 0:
        return f"the pass from {who} ran zero passing tests"
    finished = rpt.parse_time(report["finished_at"])
    if finished > now + policy.clock_skew:
        return f"the report from {who} finished in the future"
    expires = rpt.parse_time(report.get("expires_at"))
    if expires is not None and expires <= now:
        return f"the report from {who} expired at {report['expires_at']}"
    if policy.max_age is not None and now - finished > policy.max_age:
        return f"the report from {who} is older than the allowed age"
    problem = _identity_problem(who, "verifier", ids, policy)
    if problem:
        return problem
    claimed = norm_name(report.get("builder"))
    named = [(name, "") for name in builders] + [(claimed, " named in the report")]
    for name, source in named:
        if name and same_party(who, name, ids):
            if who == name:
                return f"self-verification: verifier {who} is the builder{source}"
            return f"verifier {who} shares a machine or install with builder {name}{source}"
    if builders and claimed and not any(same_party(claimed, b, ids) for b in builders):
        return (f"the report names builder {claimed}, but the head was built by "
                f"{', '.join(builders)}")
    return None


def decide(
    facts: Facts,
    trust: TrustStore,
    identities: Identities | None = None,
    policy: Policy | None = None,
    now: datetime | None = None,
) -> Decision:
    """Allow or defer the merge of `facts.head`. Any doubt defers."""
    ids = identities or Identities()
    policy = policy or Policy()
    now = now or datetime.now(UTC)
    head = rpt.norm_sha(facts.head)
    if head is None:
        return _defer(f"head {facts.head!r} is not a full commit sha")
    short = head[:12]
    if facts.lookup_errors:
        return _defer("lookup failed: " + "; ".join(str(e) for e in facts.lookup_errors))
    builders: list[str] = []
    for name in (facts.builder, *facts.co_builders):
        name = norm_name(name)
        if name and name not in builders:
            builders.append(name)
    if not builders and policy.require_builder:
        return _defer("builder unknown, and the policy requires one")
    for name in builders:
        problem = _identity_problem(name, "builder", ids, policy)
        if problem:
            return _defer(problem)

    mine = [r for r in facts.reports if isinstance(r, dict) and rpt.norm_sha(r.get("sha")) == head]
    # Red always blocks: any verifier, signed or not, any repo label.
    for r in mine:
        outcome = r.get("outcome")
        if outcome in rpt.RED:
            return _defer(f"a {outcome} report for {short} from {_who(r)} blocks the merge")
        if outcome not in rpt.OUTCOMES:
            return _defer(f"a report for {short} from {_who(r)} has unknown outcome {outcome!r}")

    if facts.repo:
        repo = facts.repo.casefold()
        mine = [r for r in mine if str(r.get("repo") or "").casefold() == repo]
    if not mine:
        others = sorted({s[:12] for s in map(rpt.norm_sha, facts.other_shas) if s and s != head})
        if others:
            listed = ", ".join(others[:3])
            return _defer(f"no report for head {short}; reports exist only for other commits "
                          f"({listed}), so the head may have moved since the last run")
        return _defer(f"no report for head {short}")

    rejected: list[str] = []
    for r in mine:
        problem = _proof_problem(r, builders, trust, ids, policy, now)
        if problem is None:
            return Decision(
                True, f"full pass on {short} by {_who(r)} (key {r['key_id']})", proof=r
            )
        if problem not in rejected:
            rejected.append(problem)
    return _defer(f"no merge proof for {short}: " + "; ".join(rejected))
