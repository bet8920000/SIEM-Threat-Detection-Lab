#!/usr/bin/env python3
"""Compute descriptive information-theoretic metrics from categorical JSONL.

Only aggregate counts and metrics are printed. Use synthetic or authorized,
minimized telemetry; this is not an intrusion classifier or causal test.
Input rows, line lengths, and selected category values are bounded by default.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable, Iterator

DEFAULT_MAX_RECORDS = 10_000
DEFAULT_MAX_LINE_CHARS = 4_096
MAX_CATEGORY_CHARS = 256


def shannon_entropy(counts: Iterable[int]) -> float:
    values = tuple(counts)
    total = sum(values)
    if total <= 0:
        return 0.0
    return -sum((count / total) * math.log2(count / total) for count in values if count)


def summarize(
    rows: Iterable[dict], x_field: str, y_field: str, max_records: int = DEFAULT_MAX_RECORDS
) -> dict:
    if max_records < 1:
        raise ValueError("max_records must be at least 1")
    joint = Counter()
    x_counts = Counter()
    y_counts = Counter()
    n = 0
    for index, row in enumerate(rows, start=1):
        if index > max_records:
            raise ValueError(f"input exceeds the configured record limit ({max_records})")
        if not isinstance(row, dict):
            raise ValueError(f"record {index} must be a JSON object")
        for field in (x_field, y_field):
            if field not in row:
                raise ValueError(f"record {index} is missing selected field {field!r}")
            value = row[field]
            if not isinstance(value, (str, int, float, bool)) or value is None:
                raise ValueError(f"record {index} field {field!r} must be a categorical scalar")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"record {index} field {field!r} must be finite")
        x_value, y_value = str(row[x_field]), str(row[y_field])
        if len(x_value) > MAX_CATEGORY_CHARS or len(y_value) > MAX_CATEGORY_CHARS:
            raise ValueError(f"record {index} selected category exceeds {MAX_CATEGORY_CHARS} characters")
        x_counts[x_value] += 1
        y_counts[y_value] += 1
        joint[(x_value, y_value)] += 1
        n += 1

    if n == 0:
        raise ValueError("input contains no records")
    h_x = shannon_entropy(x_counts.values())
    h_y = shannon_entropy(y_counts.values())
    h_joint = shannon_entropy(joint.values())
    conditional_y_given_x = h_joint - h_x
    mutual_information = h_x + h_y - h_joint
    # Remove tiny negative values caused only by floating-point roundoff.
    conditional_y_given_x = max(0.0, conditional_y_given_x)
    mutual_information = max(0.0, mutual_information)
    return {
        "records": n,
        "fields": {"x": x_field, "y": y_field},
        "distinct_values": {"x": len(x_counts), "y": len(y_counts)},
        "bits": {
            "entropy_x": round(h_x, 8),
            "entropy_y": round(h_y, 8),
            "joint_entropy_xy": round(h_joint, 8),
            "conditional_entropy_y_given_x": round(conditional_y_given_x, 8),
            "mutual_information_xy": round(mutual_information, 8),
        },
        "estimator": "empirical plug-in, base-2 logarithms, no smoothing",
        "interpretation": "descriptive association only; finite-sample bias, drift, and confounding are not corrected",
    }


def read_jsonl(
    path: Path,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_line_chars: int = DEFAULT_MAX_LINE_CHARS,
) -> Iterator[dict]:
    if max_records < 1:
        raise ValueError("max_records must be at least 1")
    if max_line_chars < 1:
        raise ValueError("max_line_chars must be at least 1")
    with path.open(encoding="utf-8") as stream:
        line_number = 0
        records = 0
        while True:
            # readline(size) bounds memory used for any one input record.
            line = stream.readline(max_line_chars + 1)
            if not line:
                break
            line_number += 1
            if len(line) > max_line_chars:
                raise ValueError(f"line {line_number} exceeds the configured character limit ({max_line_chars})")
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {line_number}: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"line {line_number} must contain a JSON object")
            records += 1
            if records > max_records:
                raise ValueError(f"input exceeds the configured record limit ({max_records})")
            yield row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSONL containing synthetic or authorized telemetry")
    parser.add_argument("--x", default="event_type", help="first categorical field")
    parser.add_argument("--y", default="outcome", help="second categorical field")
    parser.add_argument("--max-records", type=int, default=DEFAULT_MAX_RECORDS)
    parser.add_argument("--max-line-chars", type=int, default=DEFAULT_MAX_LINE_CHARS)
    args = parser.parse_args()
    try:
        rows = read_jsonl(args.input, args.max_records, args.max_line_chars)
        report = summarize(rows, args.x, args.y, args.max_records)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
