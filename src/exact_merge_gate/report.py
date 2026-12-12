"""The test report: its fields, its canonical bytes, and its signature.

A report is a plain JSON object. The verifier signs the canonical JSON of every field except
`signature` (sorted keys, no spaces, ASCII only), so changing any field the gate reads breaks
the signature.
"""

from __future__ import annotations

import json
import re
from datetime import datetime

from . import keys

FORMAT = "exact-merge-gate/report/v1"

TIERS = ("full", "targeted", "partial")
OUTCOMES = ("pass", "fail", "error", "expired")
RED = ("fail", "error")
COUNT_KEYS = ("passed", "failed", "errors", "skipped")
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$")

FIELDS = (
    "format",
    "repo",
    "sha",
    "tier",
    "outcome",
    "verifier",
    "builder",
    "started_at",
    "finished_at",
    "counts",
    "command",
    "rerun_only",
    "expires_at",
    "key_id",
    "signature",
)


def valid_repo(value: object) -> bool:
    """`name` or `owner/name`, no `.` or `..` parts (the name becomes a directory)."""
    if not isinstance(value, str) or not REPO_RE.match(value):
        return False
    return all(part not in (".", "..") for part in value.split("/"))


def norm_sha(value: object) -> str | None:
    """A lowercase full commit sha (40 or 64 hex), or None. Short shas never count."""
    text = str(value or "").strip().lower()
    return text if SHA_RE.match(text) else None


def parse_time(value: object) -> datetime | None:
    """An aware datetime from ISO 8601 text, or None. Times without a zone are refused."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def format_time(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def make(
    *,
    repo: str,
    sha: str,
    tier: str,
    outcome: str,
    verifier: str,
    builder: str | None,
    started_at: datetime,
    finished_at: datetime,
    counts: dict,
    command: str,
    rerun_only: bool = False,
    expires_at: datetime | None = None,
) -> dict:
    """An unsigned report. `sign()` adds `key_id` and `signature`."""
    return {
        "format": FORMAT,
        "repo": repo,
        "sha": str(sha).lower(),
        "tier": tier,
        "outcome": outcome,
        "verifier": verifier,
        "builder": builder,
        "started_at": format_time(started_at),
        "finished_at": format_time(finished_at),
        "counts": {k: counts.get(k) for k in COUNT_KEYS},
        "command": command,
        "rerun_only": bool(rerun_only),
        "expires_at": format_time(expires_at) if expires_at else None,
        "key_id": None,
        "signature": None,
    }


def _no_duplicates(pairs: list) -> dict:
    keys_seen = [k for k, _ in pairs]
    if len(set(keys_seen)) != len(keys_seen):
        raise ValueError("duplicate key in JSON object")
    return dict(pairs)


def loads(text: str) -> object:
    """Parse stored JSON, refusing duplicate keys.

    Python keeps the last of two equal keys and other readers may keep the first, so a file
    with `"outcome": "fail"` and `"outcome": "pass"` would mean different things to different
    tools. Such a file is treated as unreadable."""
    return json.loads(text, object_pairs_hook=_no_duplicates)


def canonical(report: dict) -> bytes:
    """The signed bytes: every field but `signature`, as canonical JSON.

    Exactly `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`:
    keys sorted by code point, no whitespace, every non-ASCII character escaped as \\uXXXX
    (surrogate pairs above U+FFFF). The signature covers the parsed values, so two files that
    spell the same string differently (`"\\u00e9"` and `"é"`) carry the same signature, and
    any change to a value, a key or a type (`1` against `1.0` against `true`) breaks it."""
    body = {k: v for k, v in report.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def sign(report: dict, raw_priv: bytes) -> dict:
    """A copy of `report` with `key_id` and `signature` set by this private key."""
    signed = {**report, "key_id": keys.key_id(keys.public_of(raw_priv)), "signature": None}
    signed["signature"] = keys.sign(canonical(signed), raw_priv)
    return signed


def problems(report: object) -> list[str]:
    """Everything wrong with the shape of a report. Empty means well formed (not trusted)."""
    if not isinstance(report, dict):
        return ["not a JSON object"]
    out = []
    missing = [f for f in FIELDS if f not in report]
    if missing:
        out.append("missing " + ", ".join(missing))
    extra = sorted(set(report) - set(FIELDS))
    if extra:
        out.append("unknown fields " + ", ".join(extra))
    if report.get("format") != FORMAT:
        out.append(f"format is not {FORMAT}")
    if not valid_repo(report.get("repo")):
        out.append("bad repo")
    if not isinstance(report.get("sha"), str) or not SHA_RE.match(report["sha"]):
        out.append("sha is not a full lowercase commit sha")
    if report.get("tier") not in TIERS:
        out.append("bad tier")
    if report.get("outcome") not in OUTCOMES:
        out.append("bad outcome")
    for name in ("verifier", "command", "key_id", "signature"):
        if not isinstance(report.get(name), str) or not report.get(name):
            out.append(f"{name} must be a non-empty string")
    if report.get("builder") is not None and not isinstance(report.get("builder"), str):
        out.append("builder must be a string or null")
    if not isinstance(report.get("rerun_only"), bool):
        out.append("rerun_only must be true or false")
    started, finished = parse_time(report.get("started_at")), parse_time(report.get("finished_at"))
    if started is None or finished is None:
        out.append("started_at and finished_at must be ISO 8601 times with a zone")
    elif started > finished:
        out.append("started_at is after finished_at")
    if report.get("expires_at") is not None and parse_time(report.get("expires_at")) is None:
        out.append("expires_at must be null or an ISO 8601 time with a zone")
    counts = report.get("counts")
    if not isinstance(counts, dict) or set(counts) != set(COUNT_KEYS):
        out.append("counts must have exactly " + ", ".join(COUNT_KEYS))
    else:
        for name, value in counts.items():
            ok = value is None or (type(value) is int and value >= 0)
            if not ok:
                out.append(f"counts.{name} must be a non-negative integer or null")
    return out


def signature_problem(report: dict, trust: keys.TrustStore) -> str | None:
    """Why this report's signature does not prove its verifier wrote it, or None."""
    verifier = keys.norm_name(report.get("verifier"))
    kid, sig = report.get("key_id"), report.get("signature")
    if not sig or not kid:
        return f"unsigned report from {verifier or '?'}"
    owners = trust.owner_of(str(kid))
    if not owners:
        return f"report from {verifier} is signed by unknown key {kid}"
    if len(owners) > 1:
        return f"key {kid} is claimed by several identities ({', '.join(owners)})"
    if owners[0] != verifier:
        return f"key {kid} belongs to {owners[0]}, but the report names verifier {verifier}"
    if not keys.verify(canonical(report), str(sig), trust.public[str(kid)]):
        return f"signature on the report from {verifier} does not verify (forged or altered)"
    return None
