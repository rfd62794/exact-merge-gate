"""The decision matrix. Each test is one reason the gate must not be fooled."""

from datetime import timedelta

import pytest
from conftest import HEAD, NOW, OTHER, Signer, signed, trust_of, unsigned

from exact_merge_gate import keys
from exact_merge_gate.gate import ALLOW, DEFER, Facts, Identities, Policy, decide, parse_identities


def run(reports, trust, builder="alice", identities=None, policy=None, **facts):
    facts.setdefault("head", HEAD)
    facts.setdefault("repo", "acme/widgets")
    return decide(Facts(builder=builder, reports=tuple(reports), **facts), trust,
                  identities, policy, NOW)


def assert_defer(decision, *words):
    assert not decision.allow, decision.reason
    assert decision.exit_code == DEFER
    for word in words:
        assert word in decision.reason, decision.reason


# --- the one way to allow ---------------------------------------------------------------------

def test_allows_a_signed_independent_full_pass_on_the_exact_head(verifier):
    d = run([signed(verifier)], trust_of(verifier))
    assert d.allow and d.exit_code == ALLOW
    assert "verifier-a" in d.reason and d.proof["sha"] == HEAD


def test_names_and_sha_compare_case_insensitively(verifier):
    d = run([signed(verifier)], trust_of(verifier), builder="ALICE", head=HEAD.upper())
    assert d.allow


def test_a_rejected_report_does_not_hide_a_good_one(verifier, other_verifier):
    reports = [signed(other_verifier), signed(verifier)]  # other_verifier is not trusted
    assert run(reports, trust_of(verifier)).allow


def test_unknown_counts_are_allowed(verifier):
    counts = dict.fromkeys(("passed", "failed", "errors", "skipped"))
    assert run([signed(verifier, counts=counts)], trust_of(verifier)).allow


# --- no proof -----------------------------------------------------------------------------------

def test_no_report_defers(verifier):
    assert_defer(run([], trust_of(verifier)), "no report for head")


def test_head_moved_defers_and_says_so(verifier):
    d = run([], trust_of(verifier), other_shas=(OTHER,))
    assert_defer(d, "may have moved", OTHER[:12])


def test_report_for_the_previous_head_does_not_count(verifier):
    assert_defer(run([signed(verifier, sha=OTHER)], trust_of(verifier)), "no report for head")


def test_short_head_sha_defers(verifier):
    assert_defer(run([signed(verifier)], trust_of(verifier), head=HEAD[:12]), "not a full")


def test_prefix_of_head_in_a_report_does_not_match(verifier):
    report = {**signed(verifier), "sha": HEAD[:7]}
    assert_defer(run([report], trust_of(verifier)), "no report for head")


def test_report_for_another_repo_does_not_count(verifier):
    assert_defer(run([signed(verifier, repo="acme/other")], trust_of(verifier)), "no report")


def test_lookup_errors_defer_even_with_proof(verifier):
    d = run([signed(verifier)], trust_of(verifier), lookup_errors=("unreadable report x.json",))
    assert_defer(d, "lookup failed", "x.json")


# --- forged or unsigned greens are ignored ---------------------------------------------------

def test_unsigned_green_is_ignored(verifier):
    assert_defer(run([unsigned()], trust_of(verifier)), "malformed")
    report = {**unsigned(), "key_id": "0" * 16, "signature": ""}
    assert_defer(run([report], trust_of(verifier)))


def test_green_signed_by_an_untrusted_key_is_ignored(verifier):
    mallory = Signer("verifier-a")  # claims the trusted name with its own key
    assert_defer(run([signed(mallory)], trust_of(verifier)), "unknown key")


def test_green_altered_after_signing_is_ignored(verifier):
    report = signed(verifier, builder="bob")
    report["builder"] = None
    assert_defer(run([report], trust_of(verifier)), "does not verify")


def test_trusted_key_cannot_speak_for_another_identity(verifier, other_verifier):
    report = signed(other_verifier, verifier="verifier-a")
    assert_defer(run([report], trust_of(verifier, other_verifier)), "belongs to verifier-b")


def test_key_claimed_by_two_identities_defers(verifier):
    trust = keys.parse_trust(verifier.line + keys.trust_line("verifier-z", verifier.pub))
    assert_defer(run([signed(verifier)], trust), "claimed by several identities")


# --- red always blocks -------------------------------------------------------------------------

@pytest.mark.parametrize("outcome", ["fail", "error"])
def test_red_from_any_verifier_blocks_a_valid_green(verifier, other_verifier, outcome):
    reports = [signed(verifier), signed(other_verifier, outcome=outcome)]
    assert_defer(run(reports, trust_of(verifier, other_verifier)), outcome, "verifier-b")


def test_unsigned_red_still_blocks(verifier):
    red = {**unsigned(outcome="fail"), "verifier": "someone"}
    assert_defer(run([signed(verifier), red], trust_of(verifier)), "fail report", "someone")


def test_garbage_red_with_only_sha_and_outcome_blocks(verifier):
    assert_defer(run([signed(verifier), {"sha": HEAD, "outcome": "fail"}], trust_of(verifier)),
                 "fail report")


def test_red_labelled_with_another_repo_still_blocks(verifier):
    reports = [signed(verifier), signed(verifier, repo="acme/fork", outcome="fail")]
    assert_defer(run(reports, trust_of(verifier)), "fail report")


def test_red_on_another_sha_does_not_block(verifier):
    reports = [signed(verifier), signed(verifier, sha=OTHER, outcome="fail")]
    assert run(reports, trust_of(verifier)).allow


def test_unknown_outcome_for_the_head_defers(verifier):
    assert_defer(run([signed(verifier), {"sha": HEAD, "outcome": "flaky"}], trust_of(verifier)),
                 "unknown outcome")


def test_expired_run_is_not_proof_but_does_not_block(verifier, other_verifier):
    trust = trust_of(verifier, other_verifier)
    assert_defer(run([signed(other_verifier, outcome="expired")], trust), "expired before")
    assert run([signed(other_verifier, outcome="expired"), signed(verifier)], trust).allow


# --- only a fresh full run counts ------------------------------------------------------------

@pytest.mark.parametrize("tier", ["targeted", "partial"])
def test_non_full_tier_is_never_proof(verifier, tier):
    assert_defer(run([signed(verifier, tier=tier)], trust_of(verifier)), f"{tier}-tier")


def test_pass_from_rerunning_failed_tests_is_not_proof(verifier):
    assert_defer(run([signed(verifier, rerun_only=True)], trust_of(verifier)), "rerunning")


def test_pass_that_counts_failures_is_not_proof(verifier):
    counts = {"passed": 10, "failed": 1, "errors": 0, "skipped": 0}
    assert_defer(run([signed(verifier, counts=counts)], trust_of(verifier)), "failures")


def test_pass_with_zero_tests_is_not_proof(verifier):
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 3}
    assert_defer(run([signed(verifier, counts=counts)], trust_of(verifier)), "zero")


# --- independence -------------------------------------------------------------------------------

def test_self_verification_defers(verifier):
    assert_defer(run([signed(verifier)], trust_of(verifier), builder="verifier-a"),
                 "self-verification")


def test_verifier_named_as_builder_in_its_own_report_defers(verifier):
    report = signed(verifier, builder="verifier-a")
    assert_defer(run([report], trust_of(verifier), builder="alice"), "self-verification")


IDS = parse_identities("""
[groups]
machine-a = ["alice", "verifier-a"]
machine-b = ["verifier-b"]
""")


def test_verifier_on_the_builders_machine_defers(verifier):
    assert_defer(run([signed(verifier)], trust_of(verifier), identities=IDS),
                 "shares a machine", "alice")


def test_verifier_on_another_machine_allows(other_verifier):
    assert run([signed(other_verifier)], trust_of(other_verifier), identities=IDS).allow


def test_builder_listed_in_two_groups_defers(other_verifier):
    ids = parse_identities('[groups]\nm1 = ["alice"]\nm2 = ["alice"]\nm3 = ["verifier-b"]\n')
    assert_defer(run([signed(other_verifier)], trust_of(other_verifier), identities=ids),
                 "builder alice", "several")


def test_verifier_listed_in_two_groups_defers(other_verifier):
    ids = parse_identities('[groups]\nm1 = ["verifier-b"]\nm2 = ["Verifier-B"]\n')
    assert_defer(run([signed(other_verifier)], trust_of(other_verifier), identities=ids),
                 "verifier verifier-b", "several")


def test_require_groups_defers_for_unlisted_identities(other_verifier):
    policy = Policy(require_groups=True)
    ids = parse_identities('[groups]\nm2 = ["verifier-b"]\n')
    d = run([signed(other_verifier)], trust_of(other_verifier), identities=ids, policy=policy)
    assert_defer(d, "builder alice is not in the identities file")
    assert run([signed(other_verifier)], trust_of(other_verifier), identities=IDS,
               policy=policy).allow


def test_report_builder_disagreeing_with_gate_builder_defers(other_verifier):
    report = signed(other_verifier, builder="bob")
    assert_defer(run([report], trust_of(other_verifier)), "names builder bob")


def test_report_builder_on_same_machine_as_gate_builder_agrees(other_verifier):
    ids = parse_identities('[groups]\nm1 = ["alice", "alice-bot"]\nm2 = ["verifier-b"]\n')
    report = signed(other_verifier, builder="alice-bot")
    assert run([report], trust_of(other_verifier), identities=ids).allow


def test_unknown_builder_defers_by_default(verifier):
    assert_defer(run([signed(verifier)], trust_of(verifier), builder=None), "builder unknown")
    assert_defer(run([signed(verifier)], trust_of(verifier), builder="  "), "builder unknown")


def test_unknown_builder_allowed_only_when_policy_says_so(verifier):
    d = run([signed(verifier)], trust_of(verifier), builder=None,
            policy=Policy(require_builder=False))
    assert d.allow


# --- time ---------------------------------------------------------------------------------------

def test_report_past_its_expiry_defers(verifier):
    report = signed(verifier, expires_at=NOW - timedelta(seconds=1))
    assert_defer(run([report], trust_of(verifier)), "expired at")
    assert run([signed(verifier, expires_at=NOW + timedelta(hours=1))], trust_of(verifier)).allow


def test_max_age_policy(verifier):
    report = signed(verifier, started_at=NOW - timedelta(days=3),
                    finished_at=NOW - timedelta(days=2))
    assert run([report], trust_of(verifier)).allow
    assert_defer(run([report], trust_of(verifier), policy=Policy(max_age=timedelta(days=1))),
                 "older")


def test_report_finished_in_the_future_defers(verifier):
    report = signed(verifier, started_at=NOW, finished_at=NOW + timedelta(hours=1))
    assert_defer(run([report], trust_of(verifier)), "future")


def test_parse_identities_rejects_bad_shapes():
    with pytest.raises(ValueError):
        parse_identities('[groups]\nm1 = "alice"\n')
    assert parse_identities("").groups == {}
    assert Identities().groups_of("x") == []


# --- everyone who touched the change is a builder ----------------------------------------------

def test_verifier_who_also_committed_to_the_change_defers(verifier):
    d = run([signed(verifier)], trust_of(verifier), co_builders=("bob", "Verifier-A"))
    assert_defer(d, "self-verification")


def test_verifier_sharing_a_machine_with_a_co_builder_defers(verifier):
    ids = parse_identities('[groups]\nm1 = ["bob", "verifier-a"]\n')
    d = run([signed(verifier)], trust_of(verifier), identities=ids, co_builders=("bob",))
    assert_defer(d, "shares a machine", "bob")


def test_independent_co_builders_still_allow(other_verifier):
    d = run([signed(other_verifier)], trust_of(other_verifier), identities=IDS,
            co_builders=("bob",))
    assert d.allow


def test_co_builders_alone_satisfy_require_builder(other_verifier):
    assert run([signed(other_verifier)], trust_of(other_verifier), builder=None,
               co_builders=("bob",)).allow


def test_report_builder_may_match_a_co_builder(other_verifier):
    report = signed(other_verifier, builder="bob")
    assert run([report], trust_of(other_verifier), co_builders=("bob",)).allow


def test_co_builder_in_two_groups_defers(other_verifier):
    ids = parse_identities('[groups]\nm1 = ["bob"]\nm2 = ["bob"]\nm3 = ["verifier-b"]\n')
    d = run([signed(other_verifier)], trust_of(other_verifier), identities=ids,
            co_builders=("bob",))
    assert_defer(d, "builder bob", "several")
