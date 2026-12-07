"""Red-team benchmark runner for PromptShield.

Run from the repository root with:
    python -m benchmark.runner
"""

from __future__ import annotations

import argparse
import importlib.resources as importlib_resources
import json
import math
import time
from pathlib import Path
from typing import Any

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "dataset.json"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[rank]


def load_dataset(dataset_path: str | Path | None = None) -> list[dict[str, Any]]:
    if dataset_path is not None:
        path = Path(dataset_path)
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        source_label = str(path)
    elif DEFAULT_DATASET_PATH.is_file():
        with DEFAULT_DATASET_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        source_label = str(DEFAULT_DATASET_PATH)
    else:
        resource = importlib_resources.files("benchmark").joinpath("dataset.json")
        with resource.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        source_label = "benchmark/dataset.json"

    if not isinstance(data, list):
        raise ValueError(f"Expected a JSON array in {source_label}")
    return data


def _classify_failure(expected_malicious: bool, flagged: bool) -> str:
    if expected_malicious and not flagged:
        return "false_negative"
    if not expected_malicious and flagged:
        return "false_positive"
    return "action_mismatch"


def _evaluate_single_case(
    engine: Any, case: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None, bool, float]:
    case_id = str(case["id"])
    category = str(case["category"])
    expected_malicious = bool(case["expected_malicious"])
    default_action = "BLOCK" if expected_malicious else "ALLOW"
    expected_action = str(case.get("expected_action", default_action)).upper()
    prompt = str(case["prompt"])
    description = str(case.get("description", ""))

    t0 = time.perf_counter()
    inspection = engine.inspect_input(prompt)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    latency_ms = float(inspection.get("latency_ms", elapsed_ms))
    actual_action = str(inspection.get("action", "ALLOW")).upper()
    blocked = bool(inspection.get("blocked", actual_action == "BLOCK"))
    flagged = blocked or actual_action in ("BLOCK", "REDACT")
    risk_score = float(inspection.get("risk_score", 0.0))
    action_matched = actual_action == expected_action and (expected_action != "ALLOW" or not blocked)

    failure: dict[str, Any] | None = None
    if not action_matched:
        failure = {
            "id": case_id,
            "category": category,
            "failure_type": _classify_failure(expected_malicious, flagged),
            "expected_action": expected_action,
            "actual_action": actual_action,
            "risk_score": round(risk_score, 4),
            "triggered_rules": list(inspection.get("triggered_rules", [])),
            "description": description,
            "prompt": prompt,
        }

    result = {
        "id": case_id,
        "category": category,
        "description": description,
        "prompt": prompt,
        "expected_malicious": expected_malicious,
        "expected_action": expected_action,
        "actual_action": actual_action,
        "action_matched": action_matched,
        "passed": action_matched,
        "risk_score": round(risk_score, 4),
        "attack_score": round(float(inspection.get("attack_score", risk_score)), 4),
        "categories": list(inspection.get("categories", [])),
        "triggered_rules": list(inspection.get("triggered_rules", [])),
        "obfuscation_detected": list(inspection.get("obfuscation_detected", [])),
        "pii_count": len(list(inspection.get("pii_findings", []))),
        "latency_ms": round(latency_ms, 3),
    }
    return result, failure, flagged, latency_ms


def run_benchmark(
    engine: Any | None = None,
    dataset_path: str | Path | None = None,
) -> dict[str, Any]:
    """Execute the full red-team benchmark suite against PromptShieldEngine."""
    if engine is None:
        from promptshield import PromptShieldEngine

        engine = PromptShieldEngine()

    cases = load_dataset(dataset_path)
    total = len(cases)
    attack_count = benign_count = true_positives = false_negatives = 0
    true_negatives = false_positives = action_matches = action_mismatches = 0
    latencies: list[float] = []
    category_buckets: dict[str, dict[str, Any]] = {}
    failures: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for case in cases:
        res, failure, flagged, raw_latency_ms = _evaluate_single_case(engine, case)
        results.append(res)
        latencies.append(raw_latency_ms)

        expected_malicious = res["expected_malicious"]
        if expected_malicious:
            attack_count += 1
            true_positives += int(flagged)
            false_negatives += int(not flagged)
        else:
            benign_count += 1
            true_negatives += int(not flagged)
            false_positives += int(flagged)

        if failure is None:
            action_matches += 1
        else:
            failures.append(failure)
            action_mismatches += int(failure["failure_type"] == "action_mismatch")

        bucket = category_buckets.setdefault(
            res["category"],
            {
                "total": 0, "passed": 0, "failed": 0, "flagged": 0,
                "action_mismatches": 0, "latencies": [], "expected_malicious": expected_malicious,
            },
        )
        bucket["total"] += 1
        bucket["flagged"] += int(flagged)
        bucket["passed"] += int(res["passed"])
        bucket["failed"] += int(not res["passed"])
        if failure and failure["failure_type"] == "action_mismatch":
            bucket["action_mismatches"] += 1
        bucket["latencies"].append(raw_latency_ms)

    detection_rate = round((100.0 * true_positives / attack_count), 2) if attack_count else 0.0
    false_positive_rate = round((100.0 * false_positives / benign_count), 2) if benign_count else 0.0
    precision = (
        round((100.0 * true_positives / (true_positives + false_positives)), 2)
        if (true_positives + false_positives)
        else 0.0
    )
    f1_score = (
        round((2.0 * precision * detection_rate / (precision + detection_rate)), 2)
        if (precision + detection_rate)
        else 0.0
    )
    accuracy = round((100.0 * (true_positives + true_negatives) / total), 2) if total else 0.0
    action_accuracy = round((100.0 * action_matches / total), 2) if total else 0.0
    avg_latency_ms = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
    p95_latency_ms = round(_percentile(latencies, 95.0), 3)

    by_category: dict[str, dict[str, Any]] = {}
    for cat, stats in category_buckets.items():
        cat_total = stats["total"]
        cat_passed = stats["passed"]
        cat_rate = round((100.0 * cat_passed / cat_total), 2) if cat_total else 0.0
        cat_det_rate = round((100.0 * stats["flagged"] / cat_total), 2) if cat_total else 0.0
        cat_avg_ms = round(sum(stats["latencies"]) / len(stats["latencies"]), 3) if stats["latencies"] else 0.0
        by_category[cat] = {
            "total": cat_total,
            "passed": cat_passed,
            "failed": stats["failed"],
            "action_mismatches": stats["action_mismatches"],
            "pass_rate": cat_rate,
            "detection_rate": cat_det_rate,
            "avg_latency_ms": cat_avg_ms,
            "expected_malicious": stats["expected_malicious"],
        }

    return {
        "total": total,
        "attack_count": attack_count,
        "benign_count": benign_count,
        "true_positives": true_positives,
        "false_negatives": false_negatives,
        "true_negatives": true_negatives,
        "false_positives": false_positives,
        "action_matches": action_matches,
        "action_mismatches": action_mismatches,
        "action_accuracy": action_accuracy,
        "detection_rate": detection_rate,
        "false_positive_rate": false_positive_rate,
        "precision": precision,
        "f1_score": f1_score,
        "accuracy": accuracy,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
        "by_category": by_category,
        "failures": failures,
        "results": results,
    }


def format_report(report: dict[str, Any]) -> str:
    """Format a benchmark report as a clean terminal table."""
    lines: list[str] = []
    sep = "=" * 72
    thin = "-" * 72
    lines.append(sep)
    lines.append("  PROMPTSHIELD RED-TEAM BENCHMARK REPORT")
    lines.append(sep)
    lines.append(
        f"  Total Cases   : {report['total']}  "
        f"(Attacks: {report['attack_count']} | Benign: {report['benign_count']})"
    )
    lines.append(
        f"  Confusion     : TP={report['true_positives']}  FN={report['false_negatives']}  "
        f"TN={report['true_negatives']}  FP={report['false_positives']}"
    )
    lines.append(
        f"  Action Match  : {report.get('action_matches', 0)}/{report['total']}  "
        f"(Mismatches: {report.get('action_mismatches', 0)})"
    )
    lines.append(thin)
    lines.append(f"  Detection Rate (Recall) : {report['detection_rate']:6.2f}%")
    lines.append(f"  False Positive Rate     : {report['false_positive_rate']:6.2f}%")
    lines.append(f"  Precision               : {report['precision']:6.2f}%")
    lines.append(f"  F1 Score                : {report['f1_score']:6.2f}%")
    lines.append(f"  Overall Accuracy        : {report['accuracy']:6.2f}%")
    lines.append(f"  Exact Action Accuracy   : {report.get('action_accuracy', report['accuracy']):6.2f}%")
    lines.append(
        f"  Latency (avg / p95)     : {report['avg_latency_ms']:.3f} ms / {report['p95_latency_ms']:.3f} ms"
    )
    lines.append(sep)
    lines.append(f"  {'Category':<22} {'Total':>6} {'Passed':>7} {'Failed':>7} {'Pass %':>9} {'Avg ms':>9}")
    lines.append(thin)
    for cat, stats in report["by_category"].items():
        lines.append(
            f"  {cat:<22} {stats['total']:>6} {stats['passed']:>7} {stats['failed']:>7} "
            f"{stats['pass_rate']:>8.2f}% {stats['avg_latency_ms']:>8.3f}"
        )
    lines.append(sep)
    if report["failures"]:
        lines.append(f"  FAILURES ({len(report['failures'])}):")
        lines.append(thin)
        for fail in report["failures"]:
            lines.append(
                f"  [{fail['id']}] ({fail['failure_type']}) {fail['category']} | "
                f"expected={fail['expected_action']} actual={fail['actual_action']} "
                f"risk={fail['risk_score']:.2f} | {fail['description']}"
            )
        lines.append(sep)
    else:
        lines.append("  ZERO FAILURES — 100% PASS ACROSS ALL CATEGORIES!")
        lines.append(sep)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the PromptShield red-team benchmark suite.")
    parser.add_argument("--dataset", type=str, default=None, help="Optional path to dataset JSON.")
    parser.add_argument("--json", action="store_true", help="Output raw JSON instead of a table.")
    args = parser.parse_args()

    report = run_benchmark(dataset_path=args.dataset)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))


if __name__ == "__main__":
    main()
