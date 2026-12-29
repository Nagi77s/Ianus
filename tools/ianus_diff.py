#!/usr/bin/env python3
"""Compare two complete Ianus JSON inventories without third-party dependencies."""

import argparse
from collections import Counter
import json
import sys

TIERS = {"BROKEN-CLASSIC": 0, "HNDL-CRITICAL": 1,
         "QUANTUM-SIGNATURE": 2, "PQC-READY": 3}
THRESHOLDS = {"broken": 0, "hndl": 1, "signature": 2, "never": -1}
FIELDS = ("file", "kind", "symbol", "algorithm", "risk_tier", "pq_form")


def load_inventory(path):
    with open(path, encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict) or data.get("tool") != "ianus":
        raise ValueError(f"{path}: not an Ianus JSON inventory")
    version = data.get("version")
    summary = data.get("summary")
    rows = data.get("findings")
    if (not isinstance(version, str) or not version or
            not isinstance(summary, dict) or summary.get("scan_complete") is not True):
        raise ValueError(f"{path}: missing version or scan is incomplete/unverified")
    if not isinstance(rows, list) or type(summary.get("total_findings")) is not int or summary["total_findings"] != len(rows):
        raise ValueError(f"{path}: inconsistent finding count")
    result = Counter()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{path}: invalid finding")
        key = tuple(row.get(field, "") if field == "pq_form" else row.get(field) for field in FIELDS)
        if not all(isinstance(value, str) for value in key) or not all(key[:-1]):
            raise ValueError(f"{path}: missing/invalid finding fields")
        if key[1] not in ("source", "binary-import", "binary-export") or key[4] not in TIERS:
            raise ValueError(f"{path}: unknown finding kind or risk tier")
        if key[5] not in ("", "standalone", "hybrid", "draft"):
            raise ValueError(f"{path}: unknown PQC form")
        result[key] += 1
    return version, result


def entries(counts):
    return [dict(zip(FIELDS, key), occurrences=count) for key, count in sorted(counts.items())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="previous Ianus --json report")
    parser.add_argument("current", help="current Ianus --json report")
    parser.add_argument("--fail-on", choices=THRESHOLDS, default="signature",
                        help="fail only on added findings at this tier (default: signature)")
    args = parser.parse_args()
    try:
        version, baseline = load_inventory(args.baseline)
        current_version, current = load_inventory(args.current)
        if version != current_version:
            raise ValueError("scanner versions differ; regenerate both with the same build and options")
        added, removed = current - baseline, baseline - current
        regressions = sum(count for key, count in added.items()
                          if TIERS[key[4]] <= THRESHOLDS[args.fail_on])
        report = {"scanner_version": version, "fail_on": args.fail_on,
                  "summary": {"added": sum(added.values()), "removed": sum(removed.values()),
                              "policy_regressions": regressions},
                  "added": entries(added), "removed": entries(removed)}
        print(json.dumps(report, indent=2))
        return 1 if regressions else 0
    except (OSError, ValueError) as error:
        print(f"ianus-diff: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
