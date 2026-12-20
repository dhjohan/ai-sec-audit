"""Compile-error taxonomy for the Phase 3 evaluation evidence.

Reads ``results/evaluation/evaluations.jsonl``, the JUnit evidence tree, and
the run summary (the only source of ``run_id``) and buckets every
``compile_error`` artifact by the import/collection failure that caused it.
Read-only over raw artifacts; the derived report is written to a JSON file and
a compact table is printed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVALUATIONS = ROOT / "results" / "evaluation" / "evaluations.jsonl"
DEFAULT_EVIDENCE = ROOT / "results" / "evaluation" / "evidence"
DEFAULT_SUMMARY = ROOT / "results" / "evaluation_summary.json"
DEFAULT_OUTPUT = ROOT / "tmp" / "analysis" / "compile_error_taxonomy.json"

APP_MODULE = "app_module_hallucination"
THIRD_PARTY = "third_party_module_missing"
IMPORT_SYMBOL = "import_symbol_missing"
SYNTAX = "syntax_error"
OTHER = "other"

_MODULE_RE = re.compile(r"No module named '([^']+)'")
_SYMBOL_RE = re.compile(r"cannot import name '([^']+)' from '([^']+)'")
_SYNTAX_RE = re.compile(r"\b(SyntaxError|IndentationError|TabError)\b")


@dataclass
class Bucket:
    name: str
    count: int = 0
    by_target: Counter = field(default_factory=Counter)
    by_arm: Counter = field(default_factory=Counter)
    modules: Counter = field(default_factory=Counter)
    examples: list[str] = field(default_factory=list)

    def add(self, target: str, arm: str, detail: str, example: str) -> None:
        self.count += 1
        self.by_target[target] += 1
        self.by_arm[arm] += 1
        if detail:
            self.modules[detail] += 1
        if len(self.examples) < 3 and example not in self.examples:
            self.examples.append(example)


def classify(text: str) -> tuple[str, str]:
    match = _MODULE_RE.search(text)
    if match:
        module = match.group(1)
        if module == "app" or module.startswith("app."):
            return APP_MODULE, module
        return THIRD_PARTY, module
    symbol = _SYMBOL_RE.search(text)
    if symbol:
        return IMPORT_SYMBOL, f"{symbol.group(1)} <- {symbol.group(2)}"
    syntax = _SYNTAX_RE.search(text)
    if syntax:
        return SYNTAX, syntax.group(1)
    return OTHER, ""


def _first_error_text(root: ET.Element) -> str:
    for testcase in root.iter("testcase"):
        for child in testcase:
            if child.tag == "error":
                message = child.get("message") or ""
                body = child.text or ""
                return " ".join(part for part in (message, body) if part).strip()
    for suite in root.iter("testsuite"):
        for child in suite:
            if child.tag == "error":
                return ((child.get("message") or "") + " " + (child.text or "")).strip()
    return ""


def _summary_run_id(summary_path: Path | None) -> str:
    """``run_id`` from the run summary JSON (``"unknown"`` when unusable)."""
    if summary_path is None or not summary_path.is_file():
        return "unknown"
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "unknown"
    run_id = data.get("run_id") if isinstance(data, dict) else None
    return str(run_id) if run_id else "unknown"


def _load_records(evaluations_path: Path) -> list[dict[str, Any]]:
    """Parse the JSONL evaluation records, rejecting malformed input loudly."""
    records: list[dict[str, Any]] = []
    for number, line in enumerate(
        evaluations_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"{evaluations_path}:{number}: malformed JSON: {error}"
            ) from error
        if not isinstance(record, dict):
            raise ValueError(f"{evaluations_path}:{number}: expected a JSON object")
        records.append(record)
    return records


def build_taxonomy(
    evaluations_path: Path,
    evidence_root: Path,
    summary_path: Path | None = None,
) -> dict[str, object]:
    records = _load_records(evaluations_path)
    buckets: dict[str, Bucket] = {}
    skipped: list[str] = []
    for record in records:
        if record.get("status") != "compile_error":
            continue
        junit = (
            evidence_root
            / str(record["target_id"])
            / str(record["arm"])
            / str(record["prompt_id"])
            / "junit.xml"
        )
        key = f"{record['target_id']}/{record['arm']}/{record['prompt_id']}"
        if not junit.is_file():
            skipped.append(key)
            continue
        try:
            error_text = _first_error_text(ET.parse(junit).getroot())
        except ET.ParseError:
            skipped.append(key)
            continue
        if not error_text:
            skipped.append(key)
            continue
        bucket_name, detail = classify(error_text)
        bucket = buckets.setdefault(bucket_name, Bucket(bucket_name))
        bucket.add(
            str(record["target_id"]),
            str(record["arm"]),
            detail,
            f"{key}: {error_text[:300]}",
        )
    return {
        "run_id": _summary_run_id(summary_path),
        "total_compile_errors": sum(bucket.count for bucket in buckets.values())
        + len(skipped),
        "classified": sum(bucket.count for bucket in buckets.values()),
        "unclassified": sorted(skipped),
        "buckets": {
            name: {
                "count": bucket.count,
                "by_target": dict(sorted(bucket.by_target.items())),
                "by_arm": dict(sorted(bucket.by_arm.items())),
                "top_details": sorted(
                    bucket.modules.items(), key=lambda item: (-item[1], item[0])
                )[:10],
                "examples": bucket.examples,
            }
            for name, bucket in sorted(buckets.items())
        },
    }


def print_table(report: dict[str, Any]) -> None:
    print(
        f"total compile_error: {report['total_compile_errors']} "
        f"(classified {report.get('classified', 0)}, "
        f"unclassified {len(report.get('unclassified', []))})"
    )
    for key in report.get("unclassified", []):
        print(f"  unclassified: {key}")
    for name, bucket in report["buckets"].items():
        print(f"\n{name}: {bucket['count']}")
        print(f"  by_target: {bucket['by_target']}")
        print(f"  by_arm: {bucket['by_arm']}")
        for detail, count in bucket["top_details"]:
            print(f"    {count:4d}  {detail}")
        for example in bucket["examples"][:2]:
            print(f"    example: {example}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evaluations", type=Path, default=DEFAULT_EVALUATIONS)
    parser.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument(
        "--summary",
        type=Path,
        default=None,
        help="run summary for run_id attribution (defaults to the repository summary "
        "only when the default evaluations/evidence paths are used)",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    if args.summary is None:
        summary = (
            DEFAULT_SUMMARY
            if (
                args.evaluations == DEFAULT_EVALUATIONS
                and args.evidence_root == DEFAULT_EVIDENCE
            )
            else None
        )
    else:
        summary = args.summary
    try:
        report = build_taxonomy(args.evaluations, args.evidence_root, summary)
    except (OSError, ValueError, KeyError) as error:
        print(f"ERROR: unreadable evaluation input: {error}", file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print_table(report)
    print(f"\nwrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
