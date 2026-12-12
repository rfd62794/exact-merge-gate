"""exact-merge-gate: merge only on a signed, independent full test pass for the exact head."""

from .gate import ALLOW, DEFER, Decision, Facts, Identities, Policy, decide, parse_identities

__version__ = "0.1.0"

__all__ = [
    "ALLOW",
    "DEFER",
    "Decision",
    "Facts",
    "Identities",
    "Policy",
    "__version__",
    "decide",
    "parse_identities",
]
