from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

DEFAULT_DECISION_MARKER = "DEFAULT_DENY"
"""Stable rule_id marker used when no rule matches and default deny applies."""

MORE_ALLOW = "more_allow"
LESS_ALLOW = "less_allow"

_PRIORITY_ORDERS = {"lower_number_first", "asc", "higher_number_first", "desc"}


@dataclass(frozen=True)
class ResourcePattern:
    """A slash-separated resource pattern.

    ``segments`` contains ``None`` for a one-segment ``*`` wildcard.  When
    ``trailing_glob`` is true, the pattern ends in ``**`` and ``segments`` is
    the fixed/``*`` prefix before that terminal glob.
    """

    raw: str
    segments: tuple[Optional[str], ...]
    trailing_glob: bool = False

    @property
    def prefix_length(self) -> int:
        return len(self.segments)

    @property
    def max_pattern_depth(self) -> int:
        """Number of consumed segments represented by the pattern."""
        return len(self.segments) + (1 if self.trailing_glob else 0)

    def matches(self, resource_segments: Iterable[str]) -> bool:
        parts = tuple(resource_segments)
        if self.trailing_glob:
            if len(parts) < len(self.segments):
                return False
            fixed = self.segments
            end = len(fixed)
        else:
            if len(parts) != len(self.segments):
                return False
            fixed = self.segments
            end = len(fixed)

        for i in range(end):
            expected = fixed[i]
            if expected is not None and expected != parts[i]:
                return False
        return True


def parse_resource_pattern(value: Any) -> ResourcePattern:
    if isinstance(value, ResourcePattern):
        return value
    if isinstance(value, (list, tuple)):
        parts = [str(v) for v in value]
        raw = "/".join(parts)
    elif value is None:
        value = ""
        raw = ""
        parts = []
    elif isinstance(value, str):
        raw = value
        text = value.strip()
        if text in ("", "/"):
            return ResourcePattern(raw=value, segments=(), trailing_glob=False)
        # Accept absolute-looking paths while treating resources as segment lists.
        text = text.strip("/")
        parts = text.split("/")
    else:
        raise ValueError(f"resource must be a string or segment list, got {type(value)!r}")

    if any(part == "" for part in parts):
        raise ValueError(f"empty resource segment is not legal: {raw!r}")

    trailing = False
    if parts and parts[-1] == "**":
        trailing = True
        parts = parts[:-1]

    segments: list[Optional[str]] = []
    for i, part in enumerate(parts):
        if part == "**":
            raise ValueError(f"terminal '**' is only allowed as the final segment: {raw!r}")
        if part == "*":
            segments.append(None)
        else:
            segments.append(part)

    return ResourcePattern(raw=raw, segments=tuple(segments), trailing_glob=trailing)


def _as_tuple(value: Any, singular: Optional[str] = None) -> tuple[str, ...]:
    if value is None and singular is not None:
        value = singular
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(str(v) for v in value)
    return (str(value),)


@dataclass(frozen=True)
class Rule:
    id: str
    priority: int
    resource: ResourcePattern
    versions: tuple[int, int]
    allow: bool
    actions: frozenset[str] = frozenset()
    all_actions: bool = False
    process_categories: frozenset[str] = frozenset()
    all_process_categories: bool = False
    effect_raw: str = "allow"
    input_index: int = 0

    def matches_dimensions(self, action: str, process_category: str) -> bool:
        action_ok = self.all_actions or action in self.actions
        category_ok = (
            self.all_process_categories or process_category in self.process_categories
        )
        return action_ok and category_ok

    def version_active(self, version: int) -> bool:
        return self.versions[0] <= version <= self.versions[1]

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "id": self.id,
            "priority": self.priority,
            "resource": self.resource.raw,
            "versions": list(self.versions),
            "effect": "allow" if self.allow else "deny",
        }
        if self.all_actions:
            result["actions"] = "*"
        elif self.actions:
            result["actions"] = sorted(self.actions)
        if self.all_process_categories:
            result["process_categories"] = "*"
        elif self.process_categories:
            result["process_categories"] = sorted(self.process_categories)
        return result


def _parse_effect(data: dict[str, Any]) -> tuple[bool, str]:
    if "allow" in data and isinstance(data["allow"], bool):
        return data["allow"], "allow" if data["allow"] else "deny"
    effect = str(data.get("effect", data.get("decision", "deny"))).strip().lower()
    if effect in ("allow", "allowed", "permit", "yes", "true"):
        return True, "allow"
    if effect in ("deny", "denied", "reject", "refuse", "false"):
        return False, "deny"
    raise ValueError(f"unsupported rule effect/decision: {effect!r}")


def parse_rule(data: dict[str, Any], input_index: int = 0) -> Rule:
    if not isinstance(data, dict):
        raise ValueError(f"rule must be an object, got {type(data)!r}")
    if "id" not in data:
        raise ValueError("every rule requires a stable string id")
    rule_id = str(data["id"])

    priority = int(data.get("priority", data.get("order", 100)))
    resource = parse_resource_pattern(
        data.get("resource", data.get("resource_pattern", data.get("path", "")))
    )

    version_value = data.get("versions", data.get("version_range", data.get("version")))
    if version_value is None:
        versions = (0, 10**12)
    elif isinstance(version_value, (list, tuple)) and len(version_value) == 2:
        lo, hi = version_value
        versions = (int(lo), int(hi))
    elif isinstance(version_value, dict):
        versions = (int(version_value["start"]), int(version_value["end"]))
    else:
        raise ValueError(f"rule {rule_id!r} has invalid versions {version_value!r}")
    if versions[0] > versions[1]:
        raise ValueError(f"rule {rule_id!r} version interval is reversed: {versions!r}")

    allow, effect_raw = _parse_effect(data)

    action_value = data.get("actions", data.get("action", None))
    if action_value is None:
        action_value = "*"
    if isinstance(action_value, str) and action_value.strip() == "*":
        all_actions = True
        actions = frozenset()
    else:
        all_actions = False
        actions = frozenset(_as_tuple(action_value))

    category_value = data.get(
        "process_categories",
        data.get("process_category", data.get("categories", data.get("category", None))),
    )
    if category_value is None:
        category_value = "*"
    if isinstance(category_value, str) and category_value.strip() == "*":
        all_process_categories = True
        categories = frozenset()
    else:
        all_process_categories = False
        categories = frozenset(_as_tuple(category_value))

    return Rule(
        id=rule_id,
        priority=priority,
        resource=resource,
        versions=versions,
        allow=allow,
        actions=actions,
        all_actions=all_actions,
        process_categories=frozenset(categories),
        all_process_categories=all_process_categories,
        effect_raw=effect_raw,
        input_index=input_index,
    )


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    priority_order: str = "lower_number_first"

    def __post_init__(self) -> None:
        if self.priority_order not in _PRIORITY_ORDERS:
            raise ValueError(
                f"priority_order must be one of {sorted(_PRIORITY_ORDERS)}, "
                f"got {self.priority_order!r}"
            )

    @property
    def ordered_rules(self) -> tuple[Rule, ...]:
        # Rules are stored in their unique evaluation order by load_policy.
        return self.rules

    def dimension_rules(self, action: str, process_category: str) -> list[Rule]:
        return [r for r in self.rules if r.matches_dimensions(action, process_category)]


def priority_key(rule: Rule, higher_number_first: bool) -> tuple[Any, ...]:
    return (
        -rule.priority if higher_number_first else rule.priority,
        rule.id,
        rule.input_index,
    )


def order_rules(rules: Iterable[Rule], priority_order: str) -> tuple[Rule, ...]:
    if priority_order not in _PRIORITY_ORDERS:
        raise ValueError(f"invalid priority_order {priority_order!r}")
    higher_first = priority_order in ("higher_number_first", "desc")
    return tuple(sorted(rules, key=lambda rule: priority_key(rule, higher_first)))


def load_policy(value: Any, priority_order: str = "lower_number_first") -> Policy:
    if isinstance(value, Policy):
        return value
    if isinstance(value, dict) and "rules" in value:
        raw_rules = value["rules"]
        priority_order = value.get("priority_order", priority_order)
    elif isinstance(value, list):
        raw_rules = value
    else:
        raise ValueError("policy must be a list of rules or an object with a rules list")

    if not isinstance(raw_rules, list):
        raise ValueError("policy.rules must be a list")

    rules = [parse_rule(item, i) for i, item in enumerate(raw_rules)]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        duplicates = sorted({x for x in ids if ids.count(x) > 1})
        raise ValueError(f"rule ids must be unique; duplicates: {duplicates}")

    rules = order_rules(rules, priority_order)
    return Policy(rules=rules, priority_order=priority_order)


@dataclass
class Case:
    raw: dict[str, Any]
    case_id: str
    alphabet: tuple[str, ...]
    actions: tuple[str, ...]
    process_categories: tuple[str, ...]
    version_domain: Optional[tuple[int, int]]
    baseline: Policy
    candidate: Policy
    replacements: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    priority_order: str = "lower_number_first"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_case(source: str | Path | dict[str, Any]) -> Case:
    if isinstance(source, dict):
        data = source
        source_name = "<dict>"
    else:
        path = Path(source)
        source_name = str(path)
        data = _read_json(path)

    if not isinstance(data, dict):
        raise ValueError("CASE must contain a JSON object")

    priority_order = data.get(
        "priority_order",
        data.get("priority_direction", "lower_number_first"),
    )

    baseline = load_policy(data.get("baseline", data.get("baseline_policy", [])), priority_order)
    candidate = load_policy(
        data.get("candidate", data.get("candidate_policy", [])), priority_order
    )

    alphabet_value = data.get("alphabet", data.get("segment_alphabet", data.get("labels")))
    literal_labels: set[str] = set()
    for policy in (baseline, candidate):
        for rule in policy.rules:
            literal_labels.update(s for s in rule.resource.segments if s is not None)

    if alphabet_value is None:
        alphabet = tuple(sorted(literal_labels)) or ("a",)
    else:
        alphabet = tuple(sorted({str(x) for x in alphabet_value}))
        missing = sorted(label for label in literal_labels if label not in alphabet)
        if missing:
            raise ValueError(
                f"literal resource labels {missing} are absent from case alphabet {list(alphabet)}"
            )

    actions = set(_as_tuple(data.get("actions")))
    categories = set(
        _as_tuple(
            data.get(
                "process_categories",
                data.get("process_category", data.get("categories", data.get("category"))),
            )
        )
    )
    for policy in (baseline, candidate):
        for rule in policy.rules:
            if not rule.all_actions:
                actions.update(rule.actions)
            if not rule.all_process_categories:
                categories.update(rule.process_categories)

    domain_value = data.get("version_domain", data.get("version_range", data.get("versions")))
    version_domain: Optional[tuple[int, int]]
    if domain_value is None:
        version_domain = None
    elif isinstance(domain_value, (list, tuple)) and len(domain_value) == 2:
        version_domain = (int(domain_value[0]), int(domain_value[1]))
    elif isinstance(domain_value, dict):
        version_domain = (int(domain_value["start"]), int(domain_value["end"]))
    else:
        raise ValueError(f"invalid version_domain: {domain_value!r}")
    if version_domain and version_domain[0] > version_domain[1]:
        raise ValueError(f"version_domain is reversed: {version_domain!r}")

    replacements = data.get("replacements", data.get("repair_options", []))
    if replacements is None:
        replacements = []
    if not isinstance(replacements, list):
        raise ValueError("replacements must be a list")
    if len(replacements) > 15:
        raise ValueError("repair supports at most 15 optional replacements")
    rep_ids = [str(r.get("id")) for r in replacements if isinstance(r, dict) and "id" in r]
    if len(rep_ids) != len(set(rep_ids)):
        raise ValueError("replacement ids must be unique")

    # Repair options may introduce a concrete action/category absent from the
    # original policies; equivalence must cover those dimensions too.
    rule_keys = ("rule", "new_rule", "replacement_rule", "replacement", "rule_definition")
    replacement_literals: set[str] = set()
    for rep in replacements:
        if not isinstance(rep, dict):
            continue
        rule_objects = [rep]
        rule_objects.extend(rep[key] for key in rule_keys if isinstance(rep.get(key), dict))
        for rule_data in rule_objects:
            try:
                replacement_pattern = parse_resource_pattern(
                    rule_data.get(
                        "resource",
                        rule_data.get("resource_pattern", rule_data.get("path", "")),
                    )
                )
            except ValueError:
                # Repair parsing reports malformed replacement rules later with
                # the replacement id; CASE loading still accepts metadata-only
                # remove operations.
                pass
            else:
                replacement_literals.update(
                    segment for segment in replacement_pattern.segments if segment is not None
                )

            action_value = rule_data.get("actions", rule_data.get("action"))
            if action_value not in (None, "*"):
                actions.update(_as_tuple(action_value))
            category_value = rule_data.get(
                "process_categories",
                rule_data.get(
                    "process_category",
                    rule_data.get("categories", rule_data.get("category")),
                ),
            )
            if category_value not in (None, "*"):
                categories.update(_as_tuple(category_value))

    if alphabet_value is not None:
        missing_repair_labels = sorted(
            label for label in replacement_literals if label not in alphabet
        )
        if missing_repair_labels:
            raise ValueError(
                "replacement literal resource labels "
                f"{missing_repair_labels} are absent from case alphabet {list(alphabet)}"
            )
    else:
        alphabet = tuple(sorted(set(alphabet) | replacement_literals))

    if not actions:
        actions.add("*")
    if not categories:
        categories.add("*")

    return Case(
        raw=data,
        case_id=str(data.get("case_id", data.get("id", Path(source_name).stem))),
        alphabet=alphabet,
        actions=tuple(sorted(actions)),
        process_categories=tuple(sorted(categories)),
        version_domain=version_domain,
        baseline=baseline,
        candidate=candidate,
        replacements=tuple(replacements),
        priority_order=priority_order,
    )
