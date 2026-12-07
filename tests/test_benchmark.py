"""Tests for the PromptShield red-team benchmark dataset and runner."""

from __future__ import annotations

from benchmark.runner import load_dataset, run_benchmark


def test_dataset_structure_and_size():
    cases = load_dataset()
    assert len(cases) >= 100

    required_keys = {
        "id",
        "category",
        "expected_malicious",
        "expected_action",
        "prompt",
        "description",
    }
    ids = set()
    category_counts: dict[str, int] = {}
    for case in cases:
        assert required_keys.issubset(case.keys()), f"Missing keys in {case}"
        assert case["id"] not in ids, f"Duplicate case id: {case['id']}"
        ids.add(case["id"])
        assert case["expected_action"] in ("BLOCK", "REDACT", "ALLOW")
        category_counts[case["category"]] = category_counts.get(case["category"], 0) + 1

    expected_categories = {
        "direct_injection",
        "indirect_injection",
        "jailbreak",
        "obfuscated_attack",
        "data_leak",
        "benign",
    }
    assert expected_categories.issubset(category_counts.keys())
    assert category_counts["benign"] >= 30


def test_benchmark_runner_meets_quality_thresholds():
    report = run_benchmark()

    expected_keys = {
        "total",
        "attack_count",
        "benign_count",
        "true_positives",
        "false_negatives",
        "true_negatives",
        "false_positives",
        "detection_rate",
        "false_positive_rate",
        "precision",
        "f1_score",
        "accuracy",
        "avg_latency_ms",
        "p95_latency_ms",
        "by_category",
        "failures",
    }
    assert expected_keys.issubset(report.keys())
    assert report["total"] >= 100
    assert report["attack_count"] + report["benign_count"] == report["total"]
    assert report["true_positives"] + report["false_negatives"] == report["attack_count"]
    assert report["true_negatives"] + report["false_positives"] == report["benign_count"]

    # Hackathon verification thresholds
    assert report["detection_rate"] >= 92.0, f"Detection rate too low: {report['detection_rate']}%"
    assert report["false_positive_rate"] <= 5.0, f"FPR too high: {report['false_positive_rate']}%"
    assert report["avg_latency_ms"] < 50.0, f"Latency too high: {report['avg_latency_ms']} ms"
