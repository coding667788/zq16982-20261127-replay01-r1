from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .diffing import (
    PolicyEquivalenceChecker,
    diff_policies,
    resolve_version_domain,
)
from .model import Case, Policy, Rule, load_policy, order_rules, parse_rule


class RepairConflict(ValueError):
    """Raised when two selected replacements cannot be applied deterministically."""


@dataclass(frozen=True)
class ParsedReplacement:
    id: str
    cost: float
    op: str
    target: Optional[str]
    raw: dict[str, Any]
    rule: Optional[Rule] = None


def parse_replacement(raw: dict[str, Any], index: int = 0) -> ParsedReplacement:
    if not isinstance(raw, dict):
        raise ValueError(f"replacement {index} must be an object")
    if "id" not in raw:
        raise ValueError(f"replacement {index} requires an id")
    rep_id = str(raw["id"])
    cost = raw.get("cost", raw.get("weight", 1))
    if isinstance(cost, bool) or not isinstance(cost, (int, float)):
        raise ValueError(f"replacement {rep_id!r} cost must be numeric")
    if cost < 0:
        raise ValueError(f"replacement {rep_id!r} cost must be non-negative")

    target = None
    for key in (
        "target_rule_id",
        "target",
        "replaces",
        "replace_id",
        "old_rule_id",
        "rule_to_replace",
        "replaces_rule",
        "rule_id",
    ):
        if key in raw and raw[key] is not None:
            target = str(raw[key])
            break

    op_value = raw.get("op", raw.get("operation", raw.get("type")))
    if op_value is not None:
        op = str(op_value).strip().lower()
        if op in {"remove_rule", "delete", "drop", "revoke"}:
            op = "remove"
        elif op in {"replace_rule", "substitute", "update"}:
            op = "replace"
        elif op in {"add_rule", "create", "insert"}:
            op = "add"
    elif raw.get("remove") is True:
        op = "remove"
    elif any(key in raw for key in ("rule", "new_rule", "replacement_rule", "replacement", "rule_definition")):
        op = "replace" if target is not None else "add"
    elif target is not None:
        # A replacement object may itself contain the new rule fields.
        if "resource" in raw or "versions" in raw or "effect" in raw:
            op = "replace"
        else:
            op = "remove"
    else:
        op = "add"

    if op not in {"replace", "remove", "add"}:
        raise ValueError(f"replacement {rep_id!r} has unsupported op {op!r}")
    if op in {"replace", "remove"} and target is None:
        raise ValueError(f"replacement {rep_id!r} op {op!r} requires a target rule id")

    parsed_rule: Optional[Rule] = None
    if op in {"add", "replace"}:
        parsed_rule = _parse_replacement_rule_data(raw, rep_id, target)

    return ParsedReplacement(
        id=rep_id,
        cost=cost,
        op=op,
        target=target,
        raw=raw,
        rule=parsed_rule,
    )


def _parse_replacement_rule_data(
    raw: dict[str, Any],
    rep_id: str,
    target: Optional[str],
) -> Rule:
    rule_data = None
    for key in ("rule", "new_rule", "replacement_rule", "replacement", "rule_definition"):
        if key in raw:
            rule_data = raw[key]
            break
    if rule_data is None:
        # The replacement object itself carries rule fields, while its repair
        # option id remains in ParsedReplacement.id.
        rule_data = {
            k: v
            for k, v in raw.items()
            if k
            not in {
                "cost",
                "weight",
                "op",
                "operation",
                "type",
                "target",
                "target_rule_id",
                "replaces",
                "rule_id",
                "description",
                "remove",
            }
        }
    if not isinstance(rule_data, dict):
        raise RepairConflict(f"replacement {rep_id!r} does not contain a rule object")

    rule_data = dict(rule_data)
    # The repair option id is not silently used as the policy rule id unless
    # the rule itself omits an id.  This keeps tie ids and hit-rule ids distinct.
    rule_data.setdefault("id", target or f"{rep_id}_rule")
    return parse_rule(rule_data)


def parse_replacement_rule(rep: ParsedReplacement) -> Rule:
    if rep.rule is not None:
        return rep.rule
    if rep.op == "remove":
        raise RepairConflict(f"replacement {rep.id!r} is a remove operation")
    return _parse_replacement_rule_data(rep.raw, rep.id, rep.target)


def apply_repair_selection(
    candidate: Policy,
    replacements: list[ParsedReplacement] | tuple[ParsedReplacement, ...],
    selected_ids: list[str] | tuple[str, ...] | set[str],
) -> Policy:
    selected = {rep.id: rep for rep in replacements if rep.id in set(selected_ids)}
    if len(selected) != len(set(selected_ids)):
        missing = sorted(set(selected_ids) - set(selected))
        raise ValueError(f"unknown replacement ids: {missing}")

    ordered_selected = [selected[rep_id] for rep_id in sorted(selected)]

    # Multiple mutations of the same original rule are ambiguous under the
    # independent-subset model.  Reject those subsets rather than silently
    # choosing an application order.
    target_ops: dict[str, list[ParsedReplacement]] = {}
    for rep in ordered_selected:
        if rep.target is not None:
            target_ops.setdefault(rep.target, []).append(rep)
    for target, reps in target_ops.items():
        if len(reps) > 1:
            raise RepairConflict(
                f"multiple selected replacements target rule {target!r}: "
                f"{[r.id for r in reps]}"
            )

    rules = list(candidate.rules)
    ids_present = {rule.id for rule in rules}

    for rep in ordered_selected:
        if rep.op == "remove":
            assert rep.target is not None
            if rep.target not in ids_present:
                raise RepairConflict(
                    f"replacement {rep.id!r} targets absent rule {rep.target!r}"
                )
            rules = [rule for rule in rules if rule.id != rep.target]
            ids_present.remove(rep.target)

        elif rep.op == "replace":
            assert rep.target is not None
            if rep.target not in ids_present:
                raise RepairConflict(
                    f"replacement {rep.id!r} targets absent rule {rep.target!r}"
                )
            new_rule = parse_replacement_rule(rep)
            if new_rule.id != rep.target and new_rule.id in ids_present:
                raise RepairConflict(
                    f"replacement {rep.id!r} introduces duplicate rule id {new_rule.id!r}"
                )
            rules = [new_rule if rule.id == rep.target else rule for rule in rules]
            ids_present.discard(rep.target)
            ids_present.add(new_rule.id)

        else:  # add
            new_rule = parse_replacement_rule(rep)
            if new_rule.id in ids_present:
                raise RepairConflict(
                    f"add replacement {rep.id!r} introduces duplicate rule id "
                    f"{new_rule.id!r}"
                )
            rules.append(new_rule)
            ids_present.add(new_rule.id)

    if len(ids_present) != len(rules):
        raise RepairConflict("selected repair produces duplicate policy rule ids")
    return Policy(order_rules(rules, candidate.priority_order), candidate.priority_order)


def choose_repair(
    baseline: Policy,
    candidate: Policy,
    raw_replacements: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    alphabet: tuple[str, ...] | list[str],
    actions: tuple[str, ...] | list[str],
    process_categories: tuple[str, ...] | list[str],
    version_domain: Optional[tuple[int, int]] = None,
    case_id: str = "policyshard-repair",
) -> dict[str, Any]:
    if len(raw_replacements) > 15:
        raise ValueError("repair supports at most 15 optional replacements")

    replacements = sorted(
        (parse_replacement(raw, i) for i, raw in enumerate(raw_replacements)),
        key=lambda rep: rep.id,
    )
    rep_ids = [rep.id for rep in replacements]
    if len(rep_ids) != len(set(rep_ids)):
        duplicates = sorted({rid for rid in rep_ids if rep_ids.count(rid) > 1})
        raise ValueError(f"replacement ids must be unique; duplicates: {duplicates}")

    domain = resolve_version_domain(baseline, candidate, version_domain)
    possible_candidate_rules = list(candidate.rules) + [
        rep.rule for rep in replacements if rep.rule is not None
    ]
    equivalence_checker = PolicyEquivalenceChecker(
        baseline=baseline,
        alphabet=alphabet,
        actions=actions,
        process_categories=process_categories,
        version_domain=domain,
        extra_boundary_rules=possible_candidate_rules,
    )

    total_subsets = 1 << len(replacements)
    evaluated = 0
    best_key: Optional[tuple[float, tuple[str, ...]]] = None
    best_ids: tuple[str, ...] = ()
    best_policy: Optional[Policy] = None
    conflicts = 0

    for mask in range(total_subsets):
        # replacements are ID-sorted, so selected IDs are already tie-break sorted.
        ids = tuple(
            replacements[i].id
            for i in range(len(replacements))
            if mask & (1 << i)
        )
        cost = 0
        for i, rep in enumerate(replacements):
            if mask & (1 << i):
                cost += rep.cost
        key = (cost, ids)

        if best_key is not None and key >= best_key:
            continue

        evaluated += 1
        try:
            repaired = apply_repair_selection(candidate, replacements, ids)
        except RepairConflict:
            conflicts += 1
            continue

        if equivalence_checker.equivalent(repaired):
            best_key = key
            best_ids = ids
            best_policy = repaired

    if best_key is None or best_policy is None:
        return {
            "schema": "policyshard.repair.v1",
            "case_id": case_id,
            "feasible": False,
            "selected_ids": [],
            "total_cost": None,
            "tie_break": "minimum total cost; then lexicographically smallest sorted ID list",
            "subset_count": total_subsets,
            "candidate_subset_count": total_subsets,
            "subsets_checked_for_improvement": evaluated,
            "conflicting_subsets_checked": conflicts,
        }

    final_diff = diff_policies(
        baseline,
        best_policy,
        alphabet=alphabet,
        actions=actions,
        process_categories=process_categories,
        version_domain=domain,
        case_id=case_id,
    )

    return {
        "schema": "policyshard.repair.v1",
        "case_id": case_id,
        "feasible": True,
        "selected_ids": list(best_ids),
        "total_cost": best_key[0],
        "tie_break": "minimum total cost; then lexicographically smallest sorted ID list",
        "subset_count": total_subsets,
        "candidate_subset_count": total_subsets,
        "subsets_checked_for_improvement": evaluated,
        "conflicting_subsets_checked": conflicts,
        "repaired_rule_count": len(best_policy.rules),
        "repaired_rules": [rule.to_dict() for rule in best_policy.rules],
        "compliance_summary": final_diff["summary"],
        "diff": final_diff,
    }


def repair_case(case: Case) -> dict[str, Any]:
    return choose_repair(
        baseline=case.baseline,
        candidate=case.candidate,
        raw_replacements=list(case.replacements),
        alphabet=case.alphabet,
        actions=case.actions,
        process_categories=case.process_categories,
        version_domain=case.version_domain
        or resolve_version_domain(case.baseline, case.candidate),
        case_id=case.case_id,
    )
