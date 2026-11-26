"""policyshard: symbolic diff and repair for versioned security shards."""

from .model import (
    DEFAULT_DECISION_MARKER,
    Policy,
    Rule,
    load_case,
    load_policy,
)
from .diffing import diff_case, diff_policies
from .repair import repair_case, choose_repair, apply_repair_selection

__all__ = [
    "DEFAULT_DECISION_MARKER",
    "Policy",
    "Rule",
    "load_case",
    "load_policy",
    "diff_case",
    "diff_policies",
    "repair_case",
    "choose_repair",
    "apply_repair_selection",
]

__version__ = "1.0.0"

# Convenience aliases for ``from policyshard import diff, repair``.
diff = diff_case
repair = repair_case

__all__ += ["diff", "repair"]
