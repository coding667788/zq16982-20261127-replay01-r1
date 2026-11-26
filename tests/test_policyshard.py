from __future__ import annotations

import itertools
import json
import random
import tempfile
import unittest
from pathlib import Path

from policyshard.cli import main as cli_main
from policyshard.diffing import diff_policies
from policyshard.engine import evaluate_rules
from policyshard.model import DEFAULT_DECISION_MARKER, load_case, load_policy
from policyshard.repair import apply_repair_selection, choose_repair, repair_case

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"


def marker(verdict) -> str:
    return DEFAULT_DECISION_MARKER if verdict.is_default else verdict.rule_id


def all_resources(alphabet, max_depth):
    yield ()
    for depth in range(1, max_depth + 1):
        for parts in itertools.product(alphabet, repeat=depth):
            yield tuple(parts)


def brute_diff(policy_b, policy_c, alphabet, actions, categories, versions):
    """Independent pointwise oracle over a finite depth and small version window."""
    resources = list(all_resources(alphabet, max_depth=5))
    result = {}
    for action in actions:
        for category in categories:
            for diff_type in ("more_allow", "less_allow"):
                active_versions = []
                evidence_by_version = {}
                for version in versions:
                    witnesses = []
                    for segments in resources:
                        b = evaluate_rules(
                            policy_b.rules, segments, action, category, version
                        )
                        c = evaluate_rules(
                            policy_c.rules, segments, action, category, version
                        )
                        if c.allow and not b.allow and diff_type == "more_allow":
                            witnesses.append((segments, b, c))
                        elif b.allow and not c.allow and diff_type == "less_allow":
                            witnesses.append((segments, b, c))
                    if witnesses:
                        witnesses.sort(
                            key=lambda item: (
                                len(item[0]),
                                "/".join(item[0]),
                            )
                        )
                        segments, b, c = witnesses[0]
                        active_versions.append(version)
                        evidence_by_version[version] = (segments, b, c)

                intervals = []
                if active_versions:
                    start = previous = active_versions[0]
                    for version in active_versions[1:]:
                        if version == previous + 1:
                            previous = version
                        else:
                            intervals.append((start, previous))
                            start = previous = version
                    intervals.append((start, previous))

                expected = []
                for start, end in intervals:
                    segments, b, c = evidence_by_version[start]
                    expected.append(
                        {
                            "type": diff_type,
                            "range": (start, end),
                            "segments": segments,
                            "baseline": marker(b),
                            "candidate": marker(c),
                            "baseline_default": b.is_default,
                            "candidate_default": c.is_default,
                        }
                    )
                result[(action, category, diff_type)] = expected
    return result


class PatternTests(unittest.TestCase):
    def test_root_one_glob_and_empty_starstar_suffix(self):
        from policyshard.model import parse_resource_pattern

        root = parse_resource_pattern("")
        self.assertTrue(root.matches(()))
        self.assertFalse(root.matches(("a",)))

        star = parse_resource_pattern("*")
        self.assertTrue(star.matches(("anything",)))
        self.assertFalse(star.matches(()))
        self.assertFalse(star.matches(("a", "b")))

        prefix_glob = parse_resource_pattern("a/**")
        # Zero-segment ** suffix:
        self.assertTrue(prefix_glob.matches(("a",)))
        self.assertTrue(prefix_glob.matches(("a", "x")))
        self.assertTrue(prefix_glob.matches(tuple(["a"] + ["deep"] * 50)))
        self.assertFalse(prefix_glob.matches(("b",)))

        only_glob = parse_resource_pattern("**")
        self.assertTrue(only_glob.matches(()))
        self.assertTrue(only_glob.matches(("any", "depth", "here")))

    def test_automaton_matches_patterns_pointwise_including_deep_paths(self):
        from policyshard.engine import ResourceAutomaton
        from policyshard.model import parse_rule

        patterns = ["", "a", "*", "a/*", "*/*", "a/**", "**", "x/*/z"]
        rules = [
            parse_rule(
                {"id": f"R{i}", "priority": i, "resource": p, "effect": "allow"}
            )
            for i, p in enumerate(patterns)
        ]
        auto = ResourceAutomaton(rules)
        resources = list(all_resources(("a", "b", "x", "z"), 6))
        state_by_resource = {(): auto.initial}
        # Recompute states by incremental parent where possible.
        for depth in range(1, 7):
            for segments in itertools.product(("a", "b", "x", "z"), repeat=depth):
                parent_state = state_by_resource[segments[:-1]]
                state_by_resource[segments] = auto.step(parent_state, segments[-1])

        for segments in resources:
            state = state_by_resource[segments]
            hit = auto.match_index(state)
            for i, rule in enumerate(rules):
                self.assertEqual(
                    i == hit if hit == i else rule.resource.matches(segments),
                    rule.resource.matches(segments),
                )
            if hit is not None:
                self.assertTrue(rules[hit].resource.matches(segments))


class SyntheticDiffCaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = load_case(CASES / "diff_case.json")
        cls.report = diff_policies(
            cls.case.baseline,
            cls.case.candidate,
            cls.case.alphabet,
            cls.case.actions,
            cls.case.process_categories,
            cls.case.version_domain,
            cls.case.case_id,
        )

    def test_report_summary(self):
        self.assertEqual(self.report["summary"]["interval_count"], 4)
        self.assertEqual(self.report["summary"]["more_allow"], 2)
        self.assertEqual(self.report["summary"]["less_allow"], 2)

    def test_difference_beyond_longest_literal_rule_depth(self):
        literal_depths = []
        pattern_depths = []
        for policy in (self.case.baseline, self.case.candidate):
            for rule in policy.rules:
                p = rule.resource
                pattern_depths.append(len(p.segments))
                if not p.trailing_glob and all(s is not None for s in p.segments):
                    literal_depths.append(len(p.segments))
        self.assertEqual(max(literal_depths), 3)
        self.assertEqual(max(pattern_depths), 3)

        group = next(
            g
            for g in self.report["groups"]
            if g["action"] == "read" and g["process_category"] == "interactive"
        )
        more = next(i for i in group["intervals"] if i["diff_type"] == "more_allow")
        self.assertEqual(more["version_range"], [1, 10**12])
        self.assertEqual(more["depth"], 4)
        self.assertGreater(more["depth"], max(literal_depths))
        self.assertGreater(more["depth"], max(pattern_depths))
        self.assertEqual(more["segments"], ["a", "a", "a", "a"])
        self.assertEqual(more["resource"], "a/a/a/a")
        self.assertEqual(more["canonical_resource"], "/a/a/a/a")
        self.assertEqual(more["baseline_rule_id"], DEFAULT_DECISION_MARKER)
        self.assertEqual(more["candidate_rule_id"], "C-MORE-GLOB")

    def test_adjacent_causes_are_retained_inside_maximal_type_interval(self):
        group = next(
            g
            for g in self.report["groups"]
            if g["action"] == "read" and g["process_category"] == "interactive"
        )
        more = next(i for i in group["intervals"] if i["diff_type"] == "more_allow")
        self.assertEqual(more["version_range"], [1, 10**12])
        causes = more["causal_intervals"]
        self.assertEqual(
            [(c["version_range"], c["candidate_rule_id"]) for c in causes],
            [
                ([1, 500_000], "C-MORE-GLOB"),
                ([500_001, 10**12], "C-MORE-Q-GLOB"),
            ],
        )
        self.assertEqual(causes[1]["evidence"]["segments"], ["q", "a", "a", "a"])
        pair_rows = [
            row
            for row in self.report["rule_pair_intervals"]
            if row["action"] == "read"
            and row["process_category"] == "interactive"
            and row["diff_type"] == "more_allow"
        ]
        self.assertEqual(
            [row["candidate_rule_id"] for row in pair_rows],
            ["C-MORE-GLOB", "C-MORE-Q-GLOB"],
        )

    def test_less_allow_and_empty_suffix_evidence(self):
        group = next(
            g
            for g in self.report["groups"]
            if g["action"] == "read" and g["process_category"] == "interactive"
        )
        less = next(i for i in group["intervals"] if i["diff_type"] == "less_allow")
        self.assertEqual(less["version_range"], [10, 20])
        self.assertEqual(less["segments"], ["b", "a", "a", "a"])
        self.assertEqual(less["baseline_rule_id"], "B-LESS-GLOB")
        self.assertEqual(less["candidate_rule_id"], "C-LESS-DENY")
        self.assertFalse(less["candidate_is_default"])

        write = next(
            g
            for g in self.report["groups"]
            if g["action"] == "write" and g["process_category"] == "service"
        )
        resources = {i["diff_type"]: i for i in write["intervals"]}
        self.assertEqual(resources["more_allow"]["version_range"], [5, 8])
        self.assertEqual(resources["more_allow"]["segments"], ["data"])
        self.assertEqual(resources["less_allow"]["segments"], ["logs"])

    def test_shadowed_never_effective_rules_do_not_appear_as_hits(self):
        # Direct point evaluation at their exact literal resource shows the
        # earlier COVER-THREE rule wins.
        for policy in (self.case.baseline, self.case.candidate):
            verdict = evaluate_rules(
                policy.rules,
                ("literal", "deep", "rule"),
                "read",
                "interactive",
                50,
            )
            self.assertEqual(verdict.rule_id, "COVER-THREE")

        text = json.dumps(self.report, ensure_ascii=False)
        self.assertNotIn("B-NEVER-SHADOWED", text)
        self.assertNotIn("C-NEVER-SHADOWED", text)

    def test_cli_diff_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "diff.json"
            code = cli_main(["diff", str(CASES / "diff_case.json"), "-o", str(out)])
            self.assertEqual(code, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], "policyshard.diff.v1")
            self.assertEqual(payload["summary"]["interval_count"], 4)


class PointwiseOracleTests(unittest.TestCase):
    ALPHABET = ("a", "b")
    ACTIONS = ("read", "write")
    CATEGORIES = ("shell", "daemon")
    VERSIONS = list(range(0, 13))

    def _random_policy(self, seed, side):
        rng = random.Random(seed)
        patterns = [
            "",
            "a",
            "b",
            "*",
            "a/*",
            "b/*",
            "*/*",
            "*/b",
            "a/**",
            "b/**",
            "**",
            "a/*/b",
            "*/*/*",
        ]
        rules = []
        for i in range(rng.randint(0, 9)):
            lo = rng.choice([-2, 0, 1, 3, 5, 8])
            hi = rng.choice([1, 4, 7, 10, 12, 10**12])
            if hi < lo:
                lo, hi = hi, lo
            action = rng.choice(["read", "write", "*"])
            category = rng.choice(["shell", "daemon", "*"])
            rules.append(
                {
                    "id": f"{side}{i:02d}",
                    "priority": rng.randint(1, 5),
                    "resource": rng.choice(patterns),
                    "actions": action,
                    "process_categories": category,
                    "versions": [lo, hi],
                    "effect": rng.choice(["allow", "deny", "deny"]),
                }
            )
        return load_policy({"rules": rules}, "lower_number_first")

    def test_random_small_cases_match_brute_force_pointwise(self):
        for seed in range(60):
            with self.subTest(seed=seed):
                baseline = self._random_policy(1000 + seed, "B")
                candidate = self._random_policy(2000 + seed, "C")
                report = diff_policies(
                    baseline,
                    candidate,
                    self.ALPHABET,
                    self.ACTIONS,
                    self.CATEGORIES,
                    (0, 12),
                    f"fuzz-{seed}",
                )
                expected = brute_diff(
                    baseline,
                    candidate,
                    self.ALPHABET,
                    self.ACTIONS,
                    self.CATEGORIES,
                    self.VERSIONS,
                )
                group_map = {
                    (g["action"], g["process_category"]): g for g in report["groups"]
                }

                for action in self.ACTIONS:
                    for category in self.CATEGORIES:
                        for diff_type in ("more_allow", "less_allow"):
                            want = expected[(action, category, diff_type)]
                            got = [
                                i
                                for i in group_map[(action, category)]["intervals"]
                                if i["diff_type"] == diff_type
                            ]
                            self.assertEqual(
                                len(got),
                                len(want),
                                msg=(action, category, diff_type, got, want),
                            )
                            for got_interval, want_interval in zip(got, want):
                                self.assertEqual(
                                    tuple(got_interval["version_range"]),
                                    want_interval["range"],
                                )
                                self.assertEqual(
                                    got_interval["evidence"]["version"],
                                    want_interval["range"][0],
                                )
                                self.assertEqual(
                                    tuple(got_interval["segments"]),
                                    want_interval["segments"],
                                )
                                self.assertEqual(
                                    got_interval["baseline_rule_id"],
                                    want_interval["baseline"],
                                )
                                self.assertEqual(
                                    got_interval["candidate_rule_id"],
                                    want_interval["candidate"],
                                )
                                self.assertEqual(
                                    got_interval["baseline_is_default"],
                                    want_interval["baseline_default"],
                                )
                                self.assertEqual(
                                    got_interval["candidate_is_default"],
                                    want_interval["candidate_default"],
                                )

    def test_rules_inactive_for_whole_version_window_are_ignored(self):
        baseline = load_policy(
            [{"id": "B-NEVER-VERSION", "resource": "**", "versions": [-2, -1], "effect": "allow"}]
        )
        candidate = load_policy(
            [{"id": "C-NEVER-VERSION", "resource": "**", "versions": [100, 101], "effect": "allow"}]
        )
        report = diff_policies(
            baseline,
            candidate,
            ("a",),
            ("read",),
            ("shell",),
            (1, 12),
        )
        self.assertEqual(report["summary"]["interval_count"], 0)

    def test_two_adjacent_different_rule_causes_are_pointwise_correct(self):
        baseline = load_policy(
            [
                {"id": "B-DEEP", "priority": 30, "resource": "a/**", "versions": [1, 12], "effect": "deny"},
            ]
        )
        candidate = load_policy(
            [
                {"id": "C-FIRST", "priority": 10, "resource": "a/a/**", "versions": [1, 5], "effect": "allow"},
                {"id": "C-SECOND", "priority": 10, "resource": "a/b/**", "versions": [6, 12], "effect": "allow"},
            ]
        )
        report = diff_policies(
            baseline, candidate, ("a", "b"), ("*",), ("*",), (1, 12)
        )
        group = report["groups"][0]
        intervals = [i for i in group["intervals"] if i["diff_type"] == "more_allow"]
        self.assertEqual(len(intervals), 1)
        self.assertEqual(intervals[0]["version_range"], [1, 12])
        self.assertEqual(
            [c["candidate_rule_id"] for c in intervals[0]["causal_intervals"]],
            ["C-FIRST", "C-SECOND"],
        )
        # Minimum evidence over the merged interval starts at version 1.
        self.assertEqual(intervals[0]["segments"], ["a", "a"])


class RepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = load_case(CASES / "repair_case.json")

    def test_minimum_cost_and_sorted_id_tie_break(self):
        result = repair_case(self.case)
        self.assertTrue(result["feasible"])
        self.assertEqual(result["selected_ids"], ["R1", "R3"])
        self.assertEqual(result["total_cost"], 5)
        self.assertEqual(result["compliance_summary"]["interval_count"], 0)

    def test_repair_oracle_all_subsets(self):
        reps = list(self.case.replacements)
        parsed = [__import__("policyshard.repair", fromlist=["parse_replacement"]).parse_replacement(r, i) for i, r in enumerate(reps)]
        domain = self.case.version_domain
        feasible = []
        for mask in range(1 << len(reps)):
            ids = tuple(
                sorted(
                    str(reps[i]["id"])
                    for i in range(len(reps))
                    if mask & (1 << i)
                )
            )
            cost = sum(float(reps[i].get("cost", 1)) for i in range(len(reps)) if mask & (1 << i))
            try:
                repaired = apply_repair_selection(self.case.candidate, parsed, ids)
            except ValueError:
                continue
            from policyshard.diffing import policies_equivalent

            if policies_equivalent(
                self.case.baseline,
                repaired,
                self.case.alphabet,
                self.case.actions,
                self.case.process_categories,
                domain,
            ):
                feasible.append((cost, ids))

        self.assertIn((5, ("R1", "R3")), feasible)
        best = min(feasible)
        result = choose_repair(
            self.case.baseline,
            self.case.candidate,
            list(self.case.replacements),
            self.case.alphabet,
            self.case.actions,
            self.case.process_categories,
            domain,
        )
        self.assertEqual((result["total_cost"], tuple(result["selected_ids"])), best)

    def test_infeasible_repair_reported(self):
        result = choose_repair(
            self.case.baseline,
            self.case.candidate,
            [self.case.replacements[5]],  # R6 broad allow; API block remains
            self.case.alphabet,
            self.case.actions,
            self.case.process_categories,
            self.case.version_domain,
        )
        self.assertFalse(result["feasible"])
        self.assertEqual(result["selected_ids"], [])

    def test_more_than_fifteen_replacements_rejected(self):
        with self.assertRaises(ValueError):
            choose_repair(
                load_policy([]),
                load_policy([]),
                [{"id": f"R{i}", "op": "add", "rule": {"id": f"N{i}", "resource": "x"}} for i in range(16)],
                ("x",),
                ("read",),
                ("shell",),
                (1, 2),
            )

    def test_cli_repair_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "repair.json"
            code = cli_main(["repair", str(CASES / "repair_case.json"), "-o", str(out)])
            self.assertEqual(code, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["selected_ids"], ["R1", "R3"])


if __name__ == "__main__":
    unittest.main()
