#!/usr/bin/env python3
"""Summarize timed UDP benchmark JSONL output and compare labeled variants."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


METRICS = (
    ("latency_p50", ("latency_ms", "p50")),
    ("latency_p95", ("latency_ms", "p95")),
    ("latency_p99", ("latency_ms", "p99")),
    ("jitter", ("jitter_avg_ms",)),
    ("loss_percent", ("_loss_percent",)),
    ("stale_over_500ms", ("stale_over_500ms",)),
    ("max_loss_burst", ("max_loss_burst",)),
    ("recovery_ms", ("max_loss_recovery_ms",)),
)


def load(paths: list[Path]) -> tuple[list[dict[str, Any]], list[str]]:
    runs: list[dict[str, Any]] = []
    errors: list[str] = []
    for path in paths:
        with path.open(encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f"{path}:{line_number}: {exc}")
                    continue
                required = {"label", "scenario", "repeat", "sent"}
                if not required.issubset(item):
                    errors.append(f"{path}:{line_number}: missing {sorted(required - item.keys())}")
                    continue
                sent = item.get("sent", 0)
                item["_loss_percent"] = 100.0 * item.get("lost", 0) / sent if sent else math.nan
                runs.append(item)
    return runs, errors


def nested(item: dict[str, Any], keys: tuple[str, ...]) -> float:
    value: Any = item
    for key in keys:
        value = value[key]
    return float(value)


def median(values: list[float]) -> float:
    return statistics.median(values) if values else math.nan


def relative_change(before: float, after: float) -> float:
    if before:
        return 100.0 * (after - before) / before
    if after:
        return math.inf
    return 0.0


def format_change(change: float) -> str:
    return "inf" if math.isinf(change) else f"{change:.2f}"


def reduced_by_at_least(before: float, after: float, minimum: float) -> bool:
    if before:
        return relative_change(before, after) <= -minimum
    # A zero baseline cannot demonstrate a percentage reduction. It passes
    # only when the candidate did not introduce the condition.
    return after == 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--baseline", default="old")
    parser.add_argument("--candidate", default="")
    parser.add_argument("--minimum-drop-percent", type=float, default=30.0)
    args = parser.parse_args()

    runs, errors = load(args.paths)
    print("input validation")
    if errors:
        for error in errors:
            print(f"  ERROR {error}")
    else:
        print(f"  parsed {len(runs)} benchmark records")

    expected = {"low_20pps_300s", "high_60pps_60s", "concurrent_3x20pps_60s"}
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in runs:
        grouped[(item["label"], item["scenario"])].append(item)

    labels = sorted({item["label"] for item in runs})
    for label in labels:
        seen = {scenario: len(grouped[(label, scenario)]) for scenario in expected}
        print(f"rounds {label}: {seen}")
        if any(count < 3 for count in seen.values()):
            print(f"  WARNING {label} has fewer than three rounds for at least one scenario")
    unknown = sorted({item["scenario"] for item in runs} - expected)
    for scenario in unknown:
        print(f"WARNING unknown scenario in input: {scenario}")

    medians: dict[tuple[str, str], dict[str, float]] = {}
    for (label, scenario), items in sorted(grouped.items()):
        medians[(label, scenario)] = {
            name: median([nested(item, keys) for item in items])
            for name, keys in METRICS
        }

    print("\nmedians")
    header = ["label", "scenario", *(name for name, _ in METRICS)]
    print("\t".join(header))
    for (label, scenario), values in sorted(medians.items()):
        row = [label, scenario]
        row.extend(f"{values[name]:.3f}" for name, _ in METRICS)
        print("\t".join(row))

    if args.candidate:
        print(f"\nrelative change: {args.candidate} vs {args.baseline}")
        print("scenario\tmetric\tbaseline\tcandidate\tchange_percent\tacceptance")
        accepts_all = True
        compared_any = False
        for scenario in sorted(expected):
            base = medians.get((args.baseline, scenario))
            candidate = medians.get((args.candidate, scenario))
            if base is None or candidate is None:
                print(f"{scenario}\t-\t-\t-\t-\tMISSING")
                accepts_all = False
                continue
            p50_before = base["latency_p50"]
            p50_after = candidate["latency_p50"]
            p50_change = (
                relative_change(p50_before, p50_after)
            )
            p50_accepted = p50_change <= 5.0
            accepts_all = accepts_all and p50_accepted
            print(
                f"{scenario}\tlatency_p50\t{p50_before:.3f}\t{p50_after:.3f}\t"
                f"{format_change(p50_change)}\t{'PASS' if p50_accepted else 'FAIL'} (<=5% regression)"
            )
            for metric in (
                "latency_p95",
                "latency_p99",
                "jitter",
                "loss_percent",
                "max_loss_burst",
                "recovery_ms",
                "stale_over_500ms",
            ):
                before = base[metric]
                after = candidate[metric]
                change = relative_change(before, after)
                accepted = reduced_by_at_least(
                    before, after, args.minimum_drop_percent
                )
                compared_any = True
                accepts_all = accepts_all and accepted
                status = "PASS" if accepted else "FAIL"
                print(
                    f"{scenario}\t{metric}\t{before:.3f}\t{after:.3f}\t"
                    f"{format_change(change)}\t{status}"
                )
        if compared_any:
            print(f"\noverall relative acceptance: {'PASS' if accepts_all else 'FAIL'}")

    if errors:
        return 2
    if any(
        len(grouped[(label, scenario)]) < 3
        for label in labels
        for scenario in expected
    ):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
