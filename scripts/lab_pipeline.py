#!/usr/bin/env python3
"""Bounded report-only reference pipeline for synthetic/authorized SIEM events.

Reads one time-window JSONL export incrementally. It never blocks traffic,
terminates processes, changes identity, or executes a response action.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

MAX_RECORDS = 10_000
MAX_LINE_BYTES = 4_096
MAX_STRING_CHARS = 256
RULE_PACK_VERSION = "lab-rules-1.0"
REQUIRED_FIELDS = {"event_id", "timestamp", "source", "host_id", "event_type", "outcome"}
ALLOWED_FIELDS = REQUIRED_FIELDS | {
    "principal_ref", "resource_ref", "policy_decision", "change_id",
    "change_approved", "source_ref", "severity",
}
EVENT_TYPES = {
    "auth_failure", "auth_success", "privilege_change", "agent_tool_allowed",
    "agent_tool_denied", "egress_observed", "integrity_change", "resource_limit",
}


def parse_utc(value: str, line_number: int) -> datetime:
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError as exc:
        raise ValueError(f"line {line_number}: timestamp must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"line {line_number}: timestamp must include UTC timezone")
    return parsed.astimezone(timezone.utc)


def read_events(path: Path, max_records: int = MAX_RECORDS, digest=None) -> Iterator[dict]:
    """Yield validated records; update optional hashlib digest with exact input bytes."""
    if max_records < 1 or max_records > MAX_RECORDS:
        raise ValueError(f"max_records must be between 1 and {MAX_RECORDS}")
    seen_ids: set[str] = set()
    last_timestamp: datetime | None = None
    count = 0
    with path.open("rb") as stream:
        line_number = 0
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            if digest is not None:
                digest.update(raw)
            line_number += 1
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError(f"line {line_number} exceeds {MAX_LINE_BYTES} bytes")
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"line {line_number}: invalid UTF-8 JSON") from exc
            if not isinstance(record, dict):
                raise ValueError(f"line {line_number}: expected a JSON object")
            missing = REQUIRED_FIELDS - record.keys()
            unknown = record.keys() - ALLOWED_FIELDS
            if missing:
                raise ValueError(f"line {line_number}: missing fields {sorted(missing)}")
            if unknown:
                raise ValueError(f"line {line_number}: unapproved fields {sorted(unknown)}")
            for field in REQUIRED_FIELDS:
                value = record[field]
                if not isinstance(value, str) or not value or len(value) > MAX_STRING_CHARS:
                    raise ValueError(f"line {line_number}: {field} must be a non-empty string up to {MAX_STRING_CHARS} chars")
            if record["event_type"] not in EVENT_TYPES:
                raise ValueError(f"line {line_number}: unsupported event_type {record['event_type']!r}")
            if "policy_decision" in record and (
                not isinstance(record["policy_decision"], str)
                or record["policy_decision"] not in {"allow", "deny"}
            ):
                raise ValueError(f"line {line_number}: policy_decision must be allow or deny")
            if "change_approved" in record and not isinstance(record["change_approved"], bool):
                raise ValueError(f"line {line_number}: change_approved must be boolean")
            for field in ("principal_ref", "resource_ref", "change_id", "source_ref", "severity"):
                if field in record and (
                    not isinstance(record[field], str) or len(record[field]) > MAX_STRING_CHARS
                ):
                    raise ValueError(f"line {line_number}: {field} must be a string up to {MAX_STRING_CHARS} chars")
            timestamp = parse_utc(record["timestamp"], line_number)
            if last_timestamp is not None and timestamp < last_timestamp:
                raise ValueError(f"line {line_number}: input must be sorted by timestamp")
            last_timestamp = timestamp
            if record["event_id"] in seen_ids:
                raise ValueError(f"line {line_number}: duplicate event_id")
            seen_ids.add(record["event_id"])
            count += 1
            if count > max_records:
                raise ValueError(f"input exceeds record limit ({max_records})")
            yield record


def analyze(events: Iterator[dict], auth_failure_threshold: int = 5) -> dict:
    if auth_failure_threshold < 2 or auth_failure_threshold > 100:
        raise ValueError("auth_failure_threshold must be between 2 and 100")
    total = 0
    types: Counter[str] = Counter()
    failures: dict[str, list[str]] = defaultdict(list)
    fired_principals: set[str] = set()
    findings: list[dict] = []
    first_time: str | None = None
    last_time: str | None = None

    def add_finding(rule_id: str, explanation: str, event_ids: list[str], **context: str) -> None:
        findings.append({
            "finding_id": f"F-{len(findings) + 1:04d}",
            "rule_id": rule_id,
            "disposition": "review_candidate",
            "explanation": explanation,
            "event_refs": event_ids,
            **context,
        })

    for event in events:
        total += 1
        types[event["event_type"]] += 1
        first_time = first_time or event["timestamp"]
        last_time = event["timestamp"]
        event_id = event["event_id"]
        event_type = event["event_type"]

        if event_type == "auth_failure" and event.get("principal_ref"):
            principal = event["principal_ref"]
            failures[principal].append(event_id)
            if len(failures[principal]) == auth_failure_threshold and principal not in fired_principals:
                fired_principals.add(principal)
                add_finding(
                    "AUTH-FAILURE-BURST-01",
                    f"At least {auth_failure_threshold} failed authentications for one pseudonymous principal in this input window.",
                    list(failures[principal]),
                    principal_ref=principal,
                )

        if event_type == "agent_tool_allowed" and event.get("policy_decision") != "allow":
            add_finding(
                "POLICY-DECISION-MISMATCH-01",
                "An allowed tool event lacks a matching allow decision in the normalized event.",
                [event_id],
                host_id=event["host_id"],
            )

        if event_type == "privilege_change" and not (
            event.get("change_id") and event.get("change_approved") is True
        ):
            add_finding(
                "PRIVILEGE-CHANGE-UNVERIFIED-01",
                "Privilege-change telemetry lacks both an approved change identifier and an approval flag.",
                [event_id],
                host_id=event["host_id"],
            )

        if event_type == "integrity_change":
            add_finding(
                "INTEGRITY-CHANGE-REVIEW-01",
                "A reported integrity change requires owner review and independent verification.",
                [event_id],
                host_id=event["host_id"],
            )

    if total == 0:
        raise ValueError("input contains no events")
    return {
        "report_schema_version": "1.0",
        "rule_pack_version": RULE_PACK_VERSION,
        "mode": "report_only",
        "actions_executed": False,
        "records_processed": total,
        "window": {"start_utc": first_time, "end_utc": last_time},
        "event_type_counts": dict(sorted(types.items())),
        "findings": findings,
        "limitations": [
            "This report contains review candidates, not confirmed incidents.",
            "The input must be a sorted, pre-partitioned finite time window.",
            "No response action or host/network enforcement is performed.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="one sorted JSONL time-window export")
    parser.add_argument("--max-records", type=int, default=MAX_RECORDS)
    parser.add_argument("--auth-failure-threshold", type=int, default=5)
    parser.add_argument("--output", type=Path, help="optional local report path; defaults to stdout")
    args = parser.parse_args()
    try:
        if not args.input.is_file():
            raise ValueError("input must be a regular file")
        input_digest = hashlib.sha256()
        report = analyze(read_events(args.input, args.max_records, input_digest), args.auth_failure_threshold)
        report["input"] = {
            "basename": args.input.name,
            "sha256": input_digest.hexdigest(),
        }
        output = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
