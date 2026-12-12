"""Ed25519 keys and the trust file.

A verifier holds one private key. Its public half goes into a trust file, one line per key:

    verifier-a ed25519:<base64 of the 32 raw public key bytes>

The trust file says which identity a key speaks for. It is the root of the whole trust model,
so keep it on your protected default branch and read it from there (see `--trust-ref`).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_PREFIX = "ed25519:"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$")


class KeyFileError(ValueError):
    """A key or trust file is malformed or unsafe to use."""


def norm_name(name: object) -> str:
    """Identity names compare case-insensitively (logins usually do)."""
    return str(name or "").strip().casefold()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise KeyFileError(f"not valid base64: {exc}") from exc


def key_id(raw_pub: bytes) -> str:
    """A short, stable name for a public key: the first 16 hex digits of its sha256."""
    return hashlib.sha256(raw_pub).hexdigest()[:16]


def generate() -> tuple[bytes, bytes]:
    """A fresh (raw private, raw public) Ed25519 pair, 32 bytes each."""
    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    raw_pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return raw_priv, raw_pub


def public_of(raw_priv: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def trust_line(identity: str, raw_pub: bytes) -> str:
    return f"{identity} {KEY_PREFIX}{_b64(raw_pub)}\n"


def write_keypair(out_dir: Path, identity: str) -> tuple[Path, Path, bytes]:
    """Write <identity>.key (user-only from the first byte) and <identity>.pub.

    Refuses to overwrite: replacing a key is a deliberate act, never a side effect."""
    if not NAME_RE.match(identity or ""):
        raise KeyFileError(f"identity {identity!r} must be letters, digits, '.', '_', '@' or '-'")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    key_path, pub_path = out_dir / f"{identity}.key", out_dir / f"{identity}.pub"
    if key_path.exists() or pub_path.exists():
        raise KeyFileError(f"{key_path} already exists; refusing to overwrite a key")
    raw_priv, raw_pub = generate()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(_b64(raw_priv) + "\n")
    pub_path.write_text(trust_line(identity, raw_pub), encoding="ascii")
    return key_path, pub_path, raw_pub


def load_private(path: Path) -> bytes:
    """The raw private key in `path`. Refuses a key file other users can read."""
    path = Path(path)
    try:
        if os.name != "nt" and path.stat().st_mode & 0o077:
            raise KeyFileError(f"{path} is readable by other users; run chmod 600 on it first")
        raw = _unb64(path.read_text(encoding="ascii").strip())
    except OSError as exc:
        raise KeyFileError(f"cannot read {path}: {exc}") from exc
    if len(raw) != 32:
        raise KeyFileError(f"{path} does not hold an Ed25519 private key")
    return raw


def sign(data: bytes, raw_priv: bytes) -> str:
    return _b64(Ed25519PrivateKey.from_private_bytes(raw_priv).sign(data))


def verify(data: bytes, signature: str, raw_pub: bytes) -> bool:
    """Does `signature` (base64) sign `data` under this public key? Never raises."""
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(_unb64(str(signature)), data)
        return True
    except (KeyFileError, InvalidSignature, ValueError, TypeError):
        return False


@dataclass(frozen=True)
class TrustStore:
    """Who each trusted key speaks for.

    `owners` maps a key id to every identity the trust file lists it under. One owner is the
    normal case; two or more means two identities claim the same key, and the gate treats any
    report signed by that key as doubtful."""

    owners: dict[str, tuple[str, ...]] = field(default_factory=dict)
    public: dict[str, bytes] = field(default_factory=dict)

    def owner_of(self, kid: str) -> tuple[str, ...]:
        return self.owners.get(kid, ())


def parse_trust(text: str) -> TrustStore:
    """Parse a trust file. Blank lines and `#` comments are ignored; anything else malformed
    raises, because a half-read trust file is not something to decide a merge on."""
    owners: dict[str, list[str]] = {}
    public: dict[str, bytes] = {}
    for number, line in enumerate((text or "").splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith(KEY_PREFIX):
            raise KeyFileError(f"trust file line {number}: expected '<identity> ed25519:<base64>'")
        identity, encoded = parts[0], parts[1][len(KEY_PREFIX) :]
        if not NAME_RE.match(identity):
            raise KeyFileError(f"trust file line {number}: bad identity {identity!r}")
        raw = _unb64(encoded)
        if len(raw) != 32:
            raise KeyFileError(f"trust file line {number}: an Ed25519 public key is 32 bytes")
        kid = key_id(raw)
        public[kid] = raw
        names = owners.setdefault(kid, [])
        if norm_name(identity) not in names:
            names.append(norm_name(identity))
    return TrustStore({k: tuple(v) for k, v in owners.items()}, public)
