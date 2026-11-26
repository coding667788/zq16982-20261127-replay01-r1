from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

from .model import LESS_ALLOW, MORE_ALLOW, Rule


@dataclass(frozen=True)
class Verdict:
    allow: bool
    rule_id: Optional[str]
    is_default: bool


DEFAULT_DENY_VERDICT = Verdict(False, None, True)


def evaluate_rules(
    rules: tuple[Rule, ...] | list[Rule],
    resource_segments: tuple[str, ...] | list[str],
    action: str,
    process_category: str,
    version: int,
) -> Verdict:
    """Direct point evaluation.  This handles arbitrary finite path depth."""
    parts = tuple(resource_segments)
    for rule in rules:
        if not rule.matches_dimensions(action, process_category):
            continue
        if not rule.version_active(version):
            continue
        if rule.resource.matches(parts):
            return Verdict(rule.allow, rule.id, False)
    return DEFAULT_DENY_VERDICT


class ResourceAutomaton:
    """Deterministic segment-boundary matcher for the restricted patterns.

    State ``i`` is the number of compatible prefix segments consumed for rule
    ``i``.  ``-1`` means the rule can never match this resource prefix.  For a
    terminal ``**`` rule, consuming its whole prefix leaves the state at that
    prefix length, which remains stable through zero or more suffix segments.
    """

    def __init__(self, rules: tuple[Rule, ...] | list[Rule]):
        self.rules = tuple(rules)
        self.initial = tuple(0 for _ in self.rules)
        self.fixed_depth_bound = max(
            (len(rule.resource.segments) for rule in self.rules),
            default=0,
        )

    def step(self, state: tuple[int, ...], label: str) -> tuple[int, ...]:
        next_state: list[int] = []
        for rule, j in zip(self.rules, state):
            if j < 0:
                next_state.append(-1)
                continue

            pattern = rule.resource
            prefix = pattern.segments
            k = len(prefix)

            if pattern.trailing_glob:
                if j == k:
                    # Already inside the ** suffix; any label leaves it matched.
                    next_state.append(k)
                    continue
            elif j == k:
                # Exact-length pattern was complete at the previous endpoint.
                # One more segment makes it too long.
                next_state.append(-1)
                continue

            expected = prefix[j]
            if expected is None or expected == label:
                next_state.append(j + 1)
            else:
                next_state.append(-1)

        return tuple(next_state)

    def match_index(self, state: tuple[int, ...]) -> Optional[int]:
        for i, (rule, j) in enumerate(zip(self.rules, state)):
            if j < 0:
                continue
            pattern = rule.resource
            if pattern.trailing_glob:
                if j == len(pattern.segments):
                    return i
            elif j == len(pattern.segments):
                return i
        return None

    def verdict(self, state: tuple[int, ...]) -> Verdict:
        index = self.match_index(state)
        if index is None:
            return DEFAULT_DENY_VERDICT
        rule = self.rules[index]
        return Verdict(rule.allow, rule.id, False)

    def expected_literals(self, state: tuple[int, ...]) -> set[str]:
        literals: set[str] = set()
        for rule, j in zip(self.rules, state):
            if j < 0:
                continue
            pattern = rule.resource
            prefix = pattern.segments
            if pattern.trailing_glob:
                if j >= len(prefix):
                    continue
            elif j >= len(prefix):
                continue
            expected = prefix[j]
            if expected is not None:
                literals.add(expected)
        return literals


def transition_labels(
    left: ResourceAutomaton,
    left_state: tuple[int, ...],
    right: ResourceAutomaton,
    right_state: tuple[int, ...],
    alphabet: tuple[str, ...] | list[str],
) -> list[str]:
    """Labels needed to preserve lex-first BFS without trying every label.

    Labels not equal to any currently expected literal produce one shared
    transition result.  Only the lexicographically smallest such label is
    needed; every expected literal gets its own transition.
    """
    ordered = sorted(alphabet)
    alphabet_values = set(ordered)
    expected = left.expected_literals(left_state)
    expected.update(right.expected_literals(right_state))

    # Literals absent from the supplied legal alphabet can never be reached by
    # a legal query.  Only expected literals that are legal get a transition.
    candidates = {label for label in expected if label in alphabet_values}

    # Labels not equal to any currently expected literal produce one shared
    # transition result.  Only the lexicographically smallest such label is
    # needed for reachability/minimum-depth search.
    generic = next((label for label in ordered if label not in expected), None)
    if generic is not None:
        candidates.add(generic)

    return sorted(candidates)


@dataclass(frozen=True)
class Witness:
    diff_type: str
    segments: tuple[str, ...]
    depth: int
    baseline_verdict: Verdict
    candidate_verdict: Verdict

    @property
    def resource(self) -> str:
        return "/".join(self.segments)

    @property
    def root(self) -> bool:
        return self.depth == 0


def _diff_type(left: Verdict, right: Verdict) -> Optional[str]:
    if right.allow and not left.allow:
        return MORE_ALLOW
    if left.allow and not right.allow:
        return LESS_ALLOW
    return None


def _minimum_depths(
    left: ResourceAutomaton,
    right: ResourceAutomaton,
    alphabet: tuple[str, ...] | list[str],
    depth_bound: int,
) -> dict[str, int]:
    start = (left.initial, right.initial)
    depths = {start: 0}
    seen = {start}
    queue = deque([start])
    found: dict[str, int] = {}

    while queue:
        key = queue.popleft()
        depth = depths[key]
        left_state, right_state = key
        kind = _diff_type(left.verdict(left_state), right.verdict(right_state))
        if kind is not None and kind not in found:
            found[kind] = depth
            if len(found) == 2:
                break

        if depth == depth_bound:
            continue

        for label in transition_labels(left, left_state, right, right_state, alphabet):
            next_key = (left.step(left_state, label), right.step(right_state, label))
            if next_key in seen:
                continue
            seen.add(next_key)
            depths[next_key] = depth + 1
            queue.append(next_key)

    return found


def _lexicographically_smallest_segments(
    left: ResourceAutomaton,
    right: ResourceAutomaton,
    alphabet: tuple[str, ...] | list[str],
    sign: str,
    total_depth: int,
) -> tuple[str, ...]:
    labels = tuple(sorted(set(alphabet)))

    @lru_cache(maxsize=None)
    def best_suffix(
        left_state: tuple[int, ...],
        right_state: tuple[int, ...],
        remaining: int,
    ) -> Optional[tuple[str, ...]]:
        if remaining == 0:
            kind = _diff_type(left.verdict(left_state), right.verdict(right_state))
            return () if kind == sign else None

        best: Optional[tuple[str, ...]] = None
        best_text: Optional[str] = None
        for label in labels:
            next_left = left.step(left_state, label)
            next_right = right.step(right_state, label)
            suffix = best_suffix(next_left, next_right, remaining - 1)
            if suffix is None:
                continue
            candidate = (label,) + suffix
            text = "/".join(candidate)
            if best_text is None or text < best_text:
                best = candidate
                best_text = text
        return best

    result = best_suffix(left.initial, right.initial, total_depth)
    if result is None:  # pragma: no cover - depth came from the reachability BFS
        raise RuntimeError("internal error: advertised witness depth has no lex witness")
    return result


def find_difference_witnesses(
    baseline_rules: tuple[Rule, ...] | list[Rule],
    candidate_rules: tuple[Rule, ...] | list[Rule],
    alphabet: tuple[str, ...] | list[str],
) -> dict[str, Witness]:
    """Find minimum-version-independent resource witnesses for one atom.

    The search first finds the minimum segment depth with a product-DFA BFS.
    It then uses backward lexicographic dynamic programming to choose the
    smallest full slash-joined resource at that depth.

    A difference at any arbitrary depth implies one at depth ``L + 1``, where
    ``L`` is the longest literal/``*`` prefix length in the active rules:
    beyond that only terminal ``**`` rules survive and their state is stable.
    Thus no fixed deployment path depth is used.
    """
    left = ResourceAutomaton(baseline_rules)
    right = ResourceAutomaton(candidate_rules)
    depth_bound = max(left.fixed_depth_bound, right.fixed_depth_bound) + 1
    minimum_depths = _minimum_depths(left, right, alphabet, depth_bound)

    witnesses: dict[str, Witness] = {}
    for sign, depth in minimum_depths.items():
        segments = _lexicographically_smallest_segments(
            left, right, alphabet, sign, depth
        )

        left_state = left.initial
        right_state = right.initial
        for label in segments:
            left_state = left.step(left_state, label)
            right_state = right.step(right_state, label)

        witnesses[sign] = Witness(
            diff_type=sign,
            segments=segments,
            depth=len(segments),
            baseline_verdict=left.verdict(left_state),
            candidate_verdict=right.verdict(right_state),
        )

    return witnesses


def has_any_resource_difference(
    baseline_rules: tuple[Rule, ...] | list[Rule],
    candidate_rules: tuple[Rule, ...] | list[Rule],
    alphabet: tuple[str, ...] | list[str],
) -> bool:
    """Allocation-light emptiness check used by exhaustive repair search."""
    left = ResourceAutomaton(baseline_rules)
    right = ResourceAutomaton(candidate_rules)
    start = (left.initial, right.initial)
    depth_bound = max(left.fixed_depth_bound, right.fixed_depth_bound) + 1
    seen = {start}
    queue = deque([(start, 0)])

    while queue:
        (left_state, right_state), depth = queue.popleft()
        if _diff_type(left.verdict(left_state), right.verdict(right_state)) is not None:
            return True
        if depth == depth_bound:
            continue

        for label in transition_labels(left, left_state, right, right_state, alphabet):
            next_key = (left.step(left_state, label), right.step(right_state, label))
            if next_key in seen:
                continue
            seen.add(next_key)
            queue.append((next_key, depth + 1))

    return False
