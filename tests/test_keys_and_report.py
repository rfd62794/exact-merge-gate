import os
import stat

import pytest
from conftest import HEAD, Signer, signed, trust_of, unsigned

from exact_merge_gate import keys
from exact_merge_gate import report as rpt


def test_sign_and_verify_roundtrip():
    priv, pub = keys.generate()
    sig = keys.sign(b"data", priv)
    assert keys.verify(b"data", sig, pub)
    assert not keys.verify(b"other", sig, pub)


@pytest.mark.parametrize("sig", ["", "not base64!!", "AAAA", None, 12])
def test_verify_never_raises_on_garbage(sig):
    _, pub = keys.generate()
    assert keys.verify(b"data", sig, pub) is False


def test_verify_with_wrong_length_key_is_false():
    priv, _ = keys.generate()
    assert keys.verify(b"x", keys.sign(b"x", priv), b"short") is False


def test_parse_trust_reads_lines_and_comments():
    a, b = Signer("verifier-a"), Signer("Verifier-B")
    text = f"# trusted verifiers\n\n{a.line}{b.line.strip()}  # rotated 2026\n"
    trust = keys.parse_trust(text)
    assert trust.owner_of(keys.key_id(a.pub)) == ("verifier-a",)
    assert trust.owner_of(keys.key_id(b.pub)) == ("verifier-b",)  # names are case-folded


def test_same_key_under_two_identities_is_recorded_as_ambiguous():
    a = Signer("verifier-a")
    text = a.line + keys.trust_line("verifier-z", a.pub)
    assert keys.parse_trust(text).owner_of(keys.key_id(a.pub)) == ("verifier-a", "verifier-z")


@pytest.mark.parametrize(
    "line",
    ["verifier-a", "verifier-a rsa:AAAA", "verifier-a ed25519:AAAA", "bad name ed25519:AAAA",
     "verifier-a ed25519:!!!"],
)
def test_malformed_trust_line_raises(line):
    with pytest.raises(keys.KeyFileError):
        keys.parse_trust(line)


def test_write_keypair_is_private_and_refuses_overwrite(tmp_path):
    key_path, pub_path, raw_pub = keys.write_keypair(tmp_path, "verifier-a")
    if os.name != "nt":
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert keys.public_of(keys.load_private(key_path)) == raw_pub
    assert keys.parse_trust(pub_path.read_text()).owner_of(keys.key_id(raw_pub))
    with pytest.raises(keys.KeyFileError):
        keys.write_keypair(tmp_path, "verifier-a")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_load_private_refuses_a_readable_key(tmp_path):
    key_path, _, _ = keys.write_keypair(tmp_path, "verifier-a")
    key_path.chmod(0o644)
    with pytest.raises(keys.KeyFileError, match="readable"):
        keys.load_private(key_path)


def test_canonical_ignores_signature_and_key_order():
    r = unsigned()
    assert rpt.canonical(r) == rpt.canonical(dict(reversed(list(r.items()))))
    assert rpt.canonical({**r, "signature": "x"}) == rpt.canonical(r)


def test_well_formed_signed_report_has_no_problems(verifier):
    assert rpt.problems(signed(verifier)) == []
    assert rpt.signature_problem(signed(verifier), trust_of(verifier)) is None


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"sha": HEAD[:12]}, "sha"),
        ({"sha": HEAD.upper()}, "sha"),
        ({"tier": "quick"}, "tier"),
        ({"outcome": "green"}, "outcome"),
        ({"started_at": "2026-06-01T12:00:00"}, "zone"),
        ({"started_at": "2026-06-01T13:00:00Z"}, "after"),
        ({"counts": {"passed": True, "failed": 0, "errors": 0, "skipped": 0}}, "counts.passed"),
        ({"counts": {"passed": 1}}, "counts"),
        ({"rerun_only": "no"}, "rerun_only"),
        ({"extra": 1}, "unknown fields"),
        ({"format": "v0"}, "format"),
        ({"repo": "../etc"}, "repo"),
    ],
)
def test_problems_catches_bad_shapes(verifier, change, expected):
    assert any(expected in p for p in rpt.problems({**signed(verifier), **change}))


def test_missing_field_is_a_problem(verifier):
    report = signed(verifier)
    del report["builder"]
    assert any("missing builder" in p for p in rpt.problems(report))


@pytest.mark.parametrize("field", ["counts", "tier", "sha", "builder", "finished_at", "command"])
def test_any_change_after_signing_breaks_the_signature(verifier, field):
    report = signed(verifier)
    report[field] = {"counts": {"passed": 99, "failed": 0, "errors": 0, "skipped": 0},
                     "tier": "partial", "sha": "c" * 40, "builder": "mallory",
                     "finished_at": "2026-06-01T11:59:00Z", "command": "true"}[field]
    assert "does not verify" in rpt.signature_problem(report, trust_of(verifier))


def test_signature_covers_values_not_their_spelling(verifier):
    """Escaped and literal non-ASCII text parse to the same value and share a signature."""
    import json

    report = signed(verifier, command="pytest -k 'café or \U0001f600'")
    text = json.dumps(report, ensure_ascii=False)
    assert "café" in text and rpt.canonical(report).isascii()
    again = json.loads(json.dumps(report, ensure_ascii=True))
    assert rpt.signature_problem(again, trust_of(verifier)) is None


@pytest.mark.parametrize(
    "change",
    [{"command": "pytest -k 'café'"},   # same look, different code points
     {"rerun_only": 0},                       # false and 0 are different JSON
     {"builder": ""},                         # null and "" are different JSON
     {"counts": {"passed": 12.0, "failed": 0, "errors": 0, "skipped": 1}}],
)
def test_signature_cannot_be_reused_for_a_lookalike_report(verifier, change):
    report = signed(verifier, command="pytest -k 'café'")
    assert rpt.canonical({**report, **change}) != rpt.canonical(report)
    assert "does not verify" in rpt.signature_problem({**report, **change}, trust_of(verifier))


def test_loads_refuses_duplicate_keys():
    with pytest.raises(ValueError, match="duplicate"):
        rpt.loads('{"outcome": "fail", "outcome": "pass"}')
    assert rpt.loads('{"a": {"b": 1}}') == {"a": {"b": 1}}
