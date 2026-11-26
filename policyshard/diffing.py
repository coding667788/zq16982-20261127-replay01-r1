from __future__ import annotations

from typing import Any, Optional

from .engine import Witness, find_difference_witnesses, has_any_resource_difference
from .model import (
    DEFAULT_DECISION_MARKER,
    LESS_ALLOW,
    MORE_ALLOW,
    Case,
    Policy,
    Rule,
)

DIFF_TYPE_LABELS = {
    MORE_ALLOW: "多允许",
    LESS_ALLOW: "少允许",
}


def resolve_version_domain(
    baseline: Policy,
    candidate: Policy,
    explicit: Optional[tuple[int, int]] = None,
) -> tuple[int, int]:
    if explicit is not None:
        return explicit
    bounds = [r.versions for r in baseline.rules] + [r.versions for r in candidate.rules]
    if not bounds:
        return (0, 0)
    return min(lo for lo, _ in bounds), max(hi for _, hi in bounds)


def version_atoms(
    baseline_rules: list[Rule],
    candidate_rules: list[Rule],
    domain: tuple[int, int],
) -> list[tuple[int, int]]:
    """Closed-interval atoms on which version activity is constant.

    A rule ``[lo, hi]`` contributes boundaries ``lo`` and ``hi + 1``.  This
    handles the :math:`10^{12}` endpoints without iterating versions.
    """
    lo, hi = domain
    if lo > hi:
        return []

    points = {lo, hi + 1}
    for rule in (*baseline_rules, *candidate_rules):
        rlo, rhi = rule.versions
        if rhi < lo or rlo > hi:
            continue
        start = max(rlo, lo)
        end_exclusive = min(rhi, hi) + 1
        points.add(start)
        points.add(end_exclusive)

    ordered = sorted(points)
    atoms: list[tuple[int, int]] = []
    for left, right_exclusive in zip(ordered, ordered[1:]):
        end = right_exclusive - 1
        if left <= end and lo <= left and end <= hi:
            atoms.append((left, end))
    return atoms


def active_rules(rules: list[Rule], version: int) -> list[Rule]:
    return [rule for rule in rules if rule.version_active(version)]


def canonical_resource(segments: tuple[str, ...]) -> str:
    return "/" + "/".join(segments) if segments else "/"


def verdict_fields(verdict: Any, prefix: str) -> dict[str, Any]:
    is_default = verdict.is_default
    rule_id = DEFAULT_DECISION_MARKER if is_default else verdict.rule_id
    return {
        f"{prefix}_rule_id": rule_id,
        f"{prefix}_matched_rule_id": rule_id,
        f"{prefix}_is_default": is_default,
        f"{prefix}_decision": "allow" if verdict.allow else "deny",
    }


def make_evidence(witness: Witness, version: int) -> dict[str, Any]:
    baseline = witness.baseline_verdict
    candidate = witness.candidate_verdict
    evidence: dict[str, Any] = {
        "version": version,
        "minimum_version": version,
        "depth": witness.depth,
        "segment_count": witness.depth,
        "segments": list(witness.segments),
        "resource": witness.resource,
        "relative_resource": witness.resource,
        "canonical_resource": canonical_resource(witness.segments),
        "resource_key": "/".join(witness.segments),
        "is_root": witness.depth == 0,
        "lexicographic_order": "Python Unicode order of the slash-joined resource; canonical leading '/' is common to same-depth candidates",
        "default_marker": DEFAULT_DECISION_MARKER,
        "baseline": {
            "rule_id": DEFAULT_DECISION_MARKER if baseline.is_default else baseline.rule_id,
            "is_default": baseline.is_default,
            "decision": "allow" if baseline.allow else "deny",
        },
        "candidate": {
            "rule_id": DEFAULT_DECISION_MARKER if candidate.is_default else candidate.rule_id,
            "is_default": candidate.is_default,
            "decision": "allow" if candidate.allow else "deny",
        },
    }
    evidence.update(verdict_fields(baseline, "baseline"))
    evidence.update(verdict_fields(candidate, "candidate"))
    return evidence


def _hit_pair(witness: Witness) -> tuple[str, str]:
    b = witness.baseline_verdict
    c = witness.candidate_verdict
    return (
        DEFAULT_DECISION_MARKER if b.is_default else str(b.rule_id),
        DEFAULT_DECISION_MARKER if c.is_default else str(c.rule_id),
    )


def _causal_intervals(chunks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Adjacent version chunks with the same two hit rule IDs form one cause."""
    if not chunks:
        return []

    result: list[dict[str, Any]] = []
    current_start = chunks[0]["start"]
    current_end = chunks[0]["end"]
    current_pair = chunks[0]["hit_pair"]
    current_witness = chunks[0]["witness"]

    def flush() -> None:
        evidence = make_evidence(current_witness, current_start)
        result.append(
            {
                "version_range": [current_start, current_end],
                "start_version": current_start,
                "end_version": current_end,
                "baseline_rule_id": current_pair[0],
                "candidate_rule_id": current_pair[1],
                "evidence": evidence,
            }
        )

    for chunk in chunks[1:]:
        if chunk["hit_pair"] == current_pair and chunk["start"] == current_end + 1:
            current_end = chunk["end"]
            continue
        flush()
        current_start = chunk["start"]
        current_end = chunk["end"]
        current_pair = chunk["hit_pair"]
        current_witness = chunk["witness"]
    flush()
    return result


def _merge_type_intervals(kind: str, chunks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not chunks:
        return []

    intervals: list[dict[str, Any]] = []
    group: list[dict[str, Any]] = [chunks[0]]

    def flush() -> None:
        first = group[0]
        last = group[-1]
        evidence = make_evidence(first["witness"], first["start"])
        causal = _causal_intervals(group)
        flat_ids = {
            key: evidence[key]
            for key in (
                "baseline_rule_id",
                "candidate_rule_id",
                "baseline_is_default",
                "candidate_is_default",
                "baseline_decision",
                "candidate_decision",
            )
        }
        intervals.append(
            {
                "diff_type": kind,
                "type": kind,
                "label_zh": DIFF_TYPE_LABELS[kind],
                "version_range": [first["start"], last["end"]],
                "start_version": first["start"],
                "end_version": last["end"],
                "min_version": first["start"],
                "max_version": last["end"],
                "evidence": evidence,
                "causal_intervals": causal,
                **flat_ids,
                "resource": evidence["resource"],
                "relative_resource": evidence["relative_resource"],
                "canonical_resource": evidence["canonical_resource"],
                "segments": evidence["segments"],
                "depth": evidence["depth"],
            }
        )

    for chunk in chunks[1:]:
        if chunk["start"] == group[-1]["end"] + 1:
            group.append(chunk)
        else:
            flush()
            group = [chunk]
    flush()
    return intervals


def iter_dimensions(case: Case) -> list[tuple[str, str]]:
    return [(action, category) for action in case.actions for category in case.process_categories]


def diff_policies(
    baseline: Policy,
    candidate: Policy,
    alphabet: tuple[str, ...] | list[str],
    actions: Optional[tuple[str, ...] | list[str]] = None,
    process_categories: Optional[tuple[str, ...] | list[str]] = None,
    version_domain: Optional[tuple[int, int]] = None,
    case_id: str = "policyshard",
) -> dict[str, Any]:
    domain = resolve_version_domain(baseline, candidate, version_domain)

    if actions is None:
        actions = tuple(
            sorted(
                {
                    action
                    for policy in (baseline, candidate)
                    for rule in policy.rules
                    for action in (rule.actions if not rule.all_actions else ())
                }
            )
        ) or ("*",)
    if process_categories is None:
        process_categories = tuple(
            sorted(
                {
                    category
                    for policy in (baseline, candidate)
                    for rule in policy.rules
                    for category in (
                        rule.process_categories if not rule.all_process_categories else ()
                    )
                }
            )
        ) or ("*",)

    groups: list[dict[str, Any]] = []
    total_intervals = 0
    counts = {MORE_ALLOW: 0, LESS_ALLOW: 0}

    for action in actions:
        for category in process_categories:
            baseline_dim = baseline.dimension_rules(action, category)
            candidate_dim = candidate.dimension_rules(action, category)
            atoms = version_atoms(baseline_dim, candidate_dim, domain)
            chunks = {MORE_ALLOW: [], LESS_ALLOW: []}

            for start, end in atoms:
                b_active = active_rules(baseline_dim, start)
                c_active = active_rules(candidate_dim, start)
                witnesses = find_difference_witnesses(b_active, c_active, alphabet)
                for kind, witness in witnesses.items():
                    chunks[kind].append(
                        {
                            "start": start,
                            "end": end,
                            "witness": witness,
                            "hit_pair": _hit_pair(witness),
                        }
                    )

            intervals = _merge_type_intervals(MORE_ALLOW, chunks[MORE_ALLOW])
            intervals.extend(_merge_type_intervals(LESS_ALLOW, chunks[LESS_ALLOW]))
            intervals.sort(key=lambda item: (item["start_version"], item["diff_type"]))

            total_intervals += len(intervals)
            for interval in intervals:
                counts[interval["diff_type"]] += 1

            groups.append(
                {
                    "action": action,
                    "process_category": category,
                    "interval_count": len(intervals),
                    "intervals": intervals,
                }
            )

    flat_intervals: list[dict[str, Any]] = []
    rule_pair_intervals: list[dict[str, Any]] = []
    for group in groups:
        for interval in group["intervals"]:
            flat = {
                "action": group["action"],
                "process_category": group["process_category"],
            }
            flat.update(interval)
            flat_intervals.append(flat)

            for causal in interval["causal_intervals"]:
                pair_interval = {
                    "action": group["action"],
                    "process_category": group["process_category"],
                    "diff_type": interval["diff_type"],
                    "type": interval["diff_type"],
                    "label_zh": interval["label_zh"],
                    "maximal_type_interval": interval["version_range"],
                }
                pair_interval.update(causal)
                rule_pair_intervals.append(pair_interval)

    flat_intervals.sort(
        key=lambda item: (
            item["action"],
            item["process_category"],
            item["start_version"],
            item["diff_type"],
        )
    )

    return {
        "schema": "policyshard.diff.v1",
        "case_id": case_id,
        "version_domain": list(domain),
        "alphabet": list(alphabet),
        "default_marker": DEFAULT_DECISION_MARKER,
        "default_decision": "deny",
        "fixed_default_flag": DEFAULT_DECISION_MARKER,
        "priority_order": baseline.priority_order,
        "summary": {
            "group_count": len(groups),
            "nonempty_group_count": sum(1 for g in groups if g["interval_count"]),
            "interval_count": total_intervals,
            MORE_ALLOW: counts[MORE_ALLOW],
            LESS_ALLOW: counts[LESS_ALLOW],
        },
        "intervals": flat_intervals,
        "findings": flat_intervals,
        "rule_pair_intervals": rule_pair_intervals,
        "groups": groups,
    }


def diff_case(case: Case) -> dict[str, Any]:
    return diff_policies(
        baseline=case.baseline,
        candidate=case.candidate,
        alphabet=case.alphabet,
        actions=case.actions,
        process_categories=case.process_categories,
        version_domain=case.version_domain,
        case_id=case.case_id,
    )


def policies_equivalent(
    baseline: Policy,
    candidate: Policy,
    alphabet: tuple[str, ...] | list[str],
    actions: tuple[str, ...] | list[str],
    process_categories: tuple[str, ...] | list[str],
    version_domain: tuple[int, int],
) -> bool:
    """Symbolic equivalence over every legal resource and every version."""
    checker = PolicyEquivalenceChecker(
        baseline, alphabet, actions, process_categories, version_domain
    )
    return checker.equivalent(candidate)


class PolicyEquivalenceChecker:
    """Reusable sweep for the many subset checks performed by repair."""

    def __init__(
        self,
        baseline: Policy,
        alphabet: tuple[str, ...] | list[str],
        actions: tuple[str, ...] | list[str],
        process_categories: tuple[str, ...] | list[str],
        version_domain: tuple[int, int],
        extra_boundary_rules: tuple[Rule, ...] | list[Rule] = (),
    ):
        self.alphabet = tuple(alphabet)
        self.actions = tuple(actions)
        self.process_categories = tuple(process_categories)
        self.version_domain = version_domain
        self.dimensions: list[tuple[str, str, list[tuple[int, int, list[Rule]]]]] = []

        for action in self.actions:
            for category in self.process_categories:
                baseline_dim = baseline.dimension_rules(action, category)
                boundary_rules = baseline_dim + [
                    rule
                    for rule in extra_boundary_rules
                    if rule.matches_dimensions(action, category)
                ]
                atoms = version_atoms(baseline_dim, boundary_rules, version_domain)
                entries = [
                    (start, end, active_rules(baseline_dim, start))
                    for start, end in atoms
                ]
                self.dimensions.append((action, category, entries))

    def equivalent(self, candidate: Policy) -> bool:
        for action, category, entries in self.dimensions:
            candidate_dim = candidate.dimension_rules(action, category)
            for start, _end, baseline_active in entries:
                candidate_active = active_rules(candidate_dim, start)
                if has_any_resource_difference(
                    baseline_active,
                    candidate_active,
                    self.alphabet,
                ):
                    return False
        return True
