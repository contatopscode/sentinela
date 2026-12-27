"""Avalia a detecção estática e o baseline fake sem executar casos ou usar rede."""

from __future__ import annotations

import statistics
from collections import defaultdict
from pathlib import Path
from time import monotonic

import yaml

ROOT = Path(__file__).resolve().parent
from sentinela.analyzers.performance import PerformanceAnalyzer
from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.analyzers.typescript import TypeScriptAnalyzer
from sentinela.architecture_review import review_architecture, route_flow_findings
from sentinela.classify.fake import FakeClassifier
from sentinela.collector import collect_context
from sentinela.diagnosis import architecture_priorities


def main() -> int:
    expected = yaml.safe_load((ROOT / "expected.yaml").read_text(encoding="utf-8"))["cases"]
    latencies: list[float] = []
    true_positive = false_positive = false_negative = exact_cases = 0
    per_rule: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # tp, fp, fn
    rows: list[tuple[str, str, str]] = []
    mismatches: list[tuple[str, str, str]] = []

    for case in expected:
        case_root = ROOT / "cases" / case["id"]
        context = collect_context(case_root, enabled_analyzers=("security", "performance"))
        started = monotonic()
        routes = review_architecture(context)
        findings = [
            *SecurityAnalyzer().run(context),
            *PerformanceAnalyzer().run(context),
            *TypeScriptAnalyzer().run(context),
            *route_flow_findings(routes),
        ]
        advice = {item.evidence[0].rule for item in architecture_priorities(routes)}
        latencies.append(monotonic() - started)
        expected_rules = set(case["expected_rules"])
        actual_rules = {finding.rule for finding in findings} | advice
        exact_cases += actual_rules == expected_rules
        if actual_rules != expected_rules:
            mismatches.append(
                (case["id"], ",".join(sorted(expected_rules)), ",".join(sorted(actual_rules)))
            )
        for rule in actual_rules & expected_rules:
            per_rule[rule][0] += 1
        for rule in actual_rules - expected_rules:
            per_rule[rule][1] += 1
        for rule in expected_rules - actual_rules:
            per_rule[rule][2] += 1
        true_positive += len(actual_rules & expected_rules)
        false_positive += len(actual_rules - expected_rules)
        false_negative += len(expected_rules - actual_rules)

        decisions = FakeClassifier().classify(findings)
        for decision in decisions:
            rows.append(
                (
                    case["id"],
                    decision.severity.value,
                    "false-positive" if decision.false_positive else "finding",
                )
            )

    precision = (
        true_positive / (true_positive + false_positive) if true_positive + false_positive else 1.0
    )
    recall = (
        true_positive / (true_positive + false_negative) if true_positive + false_negative else 1.0
    )
    ordered = sorted(latencies)
    p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
    median = statistics.median(latencies)
    print("Sentinela offline evaluation (static analyzers + fake classifier)")
    print(
        f"cases={len(expected)} exact={exact_cases}/{len(expected)} precision={precision:.3f} recall={recall:.3f}"
    )
    print(
        f"latency_median_ms={median * 1000:.2f} latency_p95_ms={p95 * 1000:.2f} cost_usd=0.000000"
    )
    for rule, (tp, fp, fn) in sorted(per_rule.items()):
        print(f"rule={rule} tp={tp} fp={fp} fn={fn}")
    for row in rows:
        print(f"case={row[0]} severity={row[1]} decision={row[2]}")
    for case_id, wanted, got in mismatches:
        print(f"mismatch={case_id} expected=[{wanted}] actual=[{got}]")
    return 0 if exact_cases == len(expected) else 1


if __name__ == "__main__":
    raise SystemExit(main())
