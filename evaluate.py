#!/usr/bin/env python3
"""Parse FIDO-X serial logs and validate test-result CSV files."""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

CHECK_COLUMNS = ("test", "case", "expected", "observed", "result")
VALID_RESULTS = {"PASS", "FAIL", "SKIP", "NOT RUN"}


def parse_serial_log(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return metric samples and events from METRIC/EVT CSV-like log lines."""
    metrics: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line_number, raw in enumerate(stream, 1):
            line = raw.strip()
            if not line or not (line.startswith("METRIC,") or line.startswith("EVT,")):
                continue
            try:
                fields = next(csv.reader([line], skipinitialspace=True))
            except (csv.Error, StopIteration):
                continue
            if fields[0] == "METRIC" and len(fields) >= 3:
                name = fields[1].strip()
                try:
                    value = float(fields[2].strip())
                except ValueError:
                    continue
                if not name or not math.isfinite(value):
                    continue
                sample: dict[str, Any] = {
                    "metric": name,
                    "value": value,
                    "unit": fields[3].strip() if len(fields) > 3 else "",
                    "line": line_number,
                }
                metrics.append(sample)
            elif fields[0] == "EVT" and len(fields) >= 2:
                event: dict[str, Any] = {"event": fields[1].strip(), "line": line_number}
                for item in fields[2:]:
                    if "=" in item:
                        key, value = item.split("=", 1)
                        event[key.strip()] = value.strip()
                    elif item.strip():
                        event.setdefault("details", []).append(item.strip())
                events.append(event)
    return metrics, events


def summarize_metrics(metrics: list[dict[str, Any]], events: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[float]] = defaultdict(list)
    units: dict[str, set[str]] = defaultdict(set)
    for sample in metrics:
        grouped[sample["metric"]].append(float(sample["value"]))
        if sample.get("unit"):
            units[sample["metric"]].add(sample["unit"])

    summaries: dict[str, Any] = {}
    for name, values in sorted(grouped.items()):
        summaries[name] = {
            "count": len(values),
            "unit": ", ".join(sorted(units[name])),
            "mean": statistics.mean(values),
            "median": statistics.median(values),
            "min": min(values),
            "max": max(values),
            "sample_stdev": statistics.stdev(values) if len(values) > 1 else None,
        }
    event_names = [event.get("event", "") for event in events]
    return {
        "metric_sample_count": len(metrics),
        "metrics": summaries,
        "event_count": len(events),
        "boot_ok_count": sum(name == "BOOT_OK" for name in event_names),
        "halt_count": sum("HALT" in name.upper() for name in event_names),
        "note": None if metrics else "No METRIC samples found; this is not a zero-performance measurement.",
    }


def write_serial_outputs(log_path: Path, outdir: Path) -> dict[str, Any]:
    metrics, events = parse_serial_log(log_path)
    outdir.mkdir(parents=True, exist_ok=True)
    with (outdir / "metrics.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=("metric", "value", "unit", "line"))
        writer.writeheader()
        writer.writerows(metrics)
    (outdir / "events.json").write_text(json.dumps(events, indent=2), encoding="utf-8")
    summary = summarize_metrics(metrics, events)
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def validate_checks_csv(path: Path) -> dict[str, Any]:
    counts = {result: 0 for result in ("PASS", "FAIL", "SKIP", "NOT RUN")}
    rows = 0
    with path.open("r", newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None:
            raise ValueError("CSV is empty or has no header")
        missing = [column for column in CHECK_COLUMNS if column not in reader.fieldnames]
        if missing:
            raise ValueError("Missing required columns: " + ", ".join(missing))
        for line_number, row in enumerate(reader, 2):
            rows += 1
            result = (row.get("result") or "").strip().upper()
            if result not in VALID_RESULTS:
                raise ValueError(f"Invalid result on CSV line {line_number}: {result!r}")
            counts[result] += 1
            for column in CHECK_COLUMNS:
                if not (row.get(column) or "").strip():
                    raise ValueError(f"Empty {column!r} on CSV line {line_number}")
    return {"row_count": rows, "counts": counts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    serial = subparsers.add_parser("serial", help="parse METRIC and EVT serial records")
    serial.add_argument("--log", required=True, type=Path, help="input serial log")
    serial.add_argument("--outdir", default=Path("fido_x_results"), type=Path)
    checks = subparsers.add_parser("checks", help="validate a test-results CSV")
    checks.add_argument("--csv", required=True, type=Path, help="CSV with test/case/expected/observed/result columns")
    args = parser.parse_args(argv)
    try:
        if args.command == "serial":
            summary = write_serial_outputs(args.log, args.outdir)
            print(json.dumps(summary, indent=2))
            print(f"Wrote outputs to: {args.outdir.resolve()}")
        else:
            summary = validate_checks_csv(args.csv)
            print(json.dumps(summary, indent=2))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
