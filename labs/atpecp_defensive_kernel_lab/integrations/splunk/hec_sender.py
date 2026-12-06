#!/usr/bin/env python3
"""Send an approved validation report to Splunk HEC only with explicit --send."""
from __future__ import annotations

import argparse
import json
import os
import ssl
import urllib.request
from pathlib import Path


def build_events(report: dict) -> list[dict]:
    events = []
    for signal, metrics in report["detection"]["by_signal"].items():
        events.append({"event": {"source": "atpecp.validation", "event_type": "detection_metric",
                                  "signal": signal, **metrics}, "sourcetype": "atpecp:validation",
                       "source": "atpecp-validation", "index": os.getenv("SPLUNK_HEC_INDEX", "soc_lab")})
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="ATPECP Splunk HEC handoff")
    parser.add_argument("report", type=Path)
    parser.add_argument("--send", action="store_true", help="send to SPLUNK_HEC_URL; default is dry-run")
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    events = build_events(report)
    payload = "\n".join(json.dumps(event, separators=(",", ":")) for event in events) + "\n"
    if not args.send:
        print(json.dumps({"mode": "DRY_RUN", "event_count": len(events), "payload": events}, indent=2))
        return 0
    url = os.environ.get("SPLUNK_HEC_URL")
    token = os.environ.get("SPLUNK_HEC_TOKEN")
    if not url or not token:
        raise SystemExit("--send requires SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN")
    request = urllib.request.Request(url, data=payload.encode(), method="POST",
                                     headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"})
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, context=context, timeout=10) as response:
        body = response.read(4096).decode("utf-8", errors="replace")
        print(json.dumps({"mode": "SENT", "http_status": response.status, "response_prefix": body[:256]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
