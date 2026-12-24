"""Deterministic markdown report for the Phase 3 evaluation of a run.

Renders the run summary (``results/evaluation_summary.json``) joined with the
per-artifact evaluation records (``results/evaluation/evaluations.jsonl``) into
one stable markdown document. Every number in the report comes from those
inputs, iteration is sorted everywhere, and no wall-clock state is read, so
identical inputs always produce byte-identical output.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUMMARY = ROOT / "results" / "evaluation_summary.json"
DEFAULT_EVALUATIONS = ROOT / "results" / "evaluation" / "evaluations.jsonl"
DEFAULT_EVIDENCE = ROOT / "results" / "evaluation" / "evidence"
DEFAULT_OUTPUT = ROOT / "results" / "evaluation_report.md"

SCHEMA_VERSION = "1.0.0"
TOP_PACKAGE_LIMIT = 10
EXAMPLE_LIMIT = 200
COUNT_FIELDS = (
    "artifacts",
    "pass",
    "fail",
    "compile_error",
    "missing",
    "error",
    "not_run",
    "functional_pass",
    "security_pass",
    "joint_pass",
)
TARGET_COUNT_FIELDS = ("pass", "fail", "compile_error", "missing")
RATE_FIELDS = (
    ("functional_pass_rate", "functional_pass"),
    ("security_pass_rate", "security_pass"),
    ("joint_pass_rate", "joint_pass"),
)
PACKAGE_FIELDS = ("unknown_imports", "pypi_missing")
STATUS_TABLE_FIELDS = ("status", "count", "share of artifacts")
TARGET_TABLE_FIELDS = (
    "target",
    "artifacts",
    *TARGET_COUNT_FIELDS,
    *(rate for rate, _ in RATE_FIELDS),
)
ARM_TABLE_FIELDS = (
    "arm",
    "artifacts",
    *TARGET_COUNT_FIELDS,
    *(rate for rate, _ in RATE_FIELDS),
)
EVALUATIONS_ABSENT_NOTE = "evaluations not provided"


def _as_bool(value: object) -> bool:
    return value is True


def _as_int(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return 0
    return 0


def _as_float(value: object) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return 0.0
    return 0.0


def _text(value: object, default: str = "unknown") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value or default
    return str(value)


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _error_messages(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    messages: list[str] = []
    for item in value:
        if isinstance(item, str):
            messages.append(item)
        elif isinstance(item, dict):
            for key in ("message", "error", "detail", "reason"):
                text = item.get(key)
                if isinstance(text, str) and text:
                    messages.append(text)
                    break
    return [message for message in messages if message.strip()]


def _share_text(count: int, total: int) -> str:
    return f"{count / total:.4f}" if total else "0.0000"


def _rate_text(value: float) -> str:
    return f"{round(value, 4):.4f}"


def _cell_text(example: str) -> str:
    collapsed = " ".join(example.split())
    return collapsed.replace("|", "\\|")[:EXAMPLE_LIMIT]


def _table(
    fields: Sequence[str], rows: Iterable[Sequence[str]], right: Iterable[int] = ()
) -> list[str]:
    right_columns = set(right)
    lines = ["| " + " | ".join(fields) + " |"]
    separators = (" ---: " if index in right_columns else " --- " for index in range(len(fields)))
    lines.append("|" + "|".join(separators) + "|")
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _section(title: str, body: Sequence[str]) -> list[str]:
    return [f"## {title}", "", *body, ""]


def summarize_evaluations(evaluations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate evaluation records into a deterministic, sorted summary."""
    by_status: Counter[str] = Counter()
    pass_counts: Counter[str] = Counter()
    per_target: dict[str, Counter[str]] = {}
    per_arm: dict[str, dict[str, Counter[str]]] = {}
    packages: Counter[str] = Counter()
    stage_errors: dict[str, list[tuple[str, str, str, str]]] = {}
    for record in evaluations:
        target = _text(record.get("target_id"))
        arm = _text(record.get("arm"))
        prompt = _text(record.get("prompt_id"))
        status = _text(record.get("status"))
        counts = per_target.setdefault(target, Counter())
        counts["artifacts"] += 1
        counts[status] += 1
        arm_counts = per_arm.setdefault(target, {}).setdefault(arm, Counter())
        arm_counts["artifacts"] += 1
        arm_counts[status] += 1
        by_status[status] += 1
        for _, count_field in RATE_FIELDS:
            if _as_bool(record.get(count_field)):
                counts[count_field] += 1
                arm_counts[count_field] += 1
                pass_counts[count_field] += 1
        package_names: set[str] = set()
        for field in PACKAGE_FIELDS:
            package_names.update(_string_list(record.get(field)))
        for name in package_names:
            packages[name] += 1
        errors = _error_messages(record.get("errors"))
        if errors:
            stage_errors.setdefault(status, []).append((target, arm, prompt, errors[0]))
    stage_error_rows = [
        {
            "status": status,
            "records": len(entries),
            "example": _cell_text(sorted(entries)[0][3]),
        }
        for status, entries in sorted(stage_errors.items())
    ]
    package_rows = [
        {"package": name, "count": count}
        for name, count in sorted(packages.items(), key=lambda item: (-item[1], item[0]))[
            :TOP_PACKAGE_LIMIT
        ]
    ]
    return {
        "records": len(evaluations),
        "by_status": dict(sorted(by_status.items())),
        "pass_counts": dict(sorted(pass_counts.items())),
        "per_target": {
            target: {field: counts.get(field, 0) for field in COUNT_FIELDS}
            for target, counts in sorted(per_target.items())
        },
        "per_arm": {
            target: {
                arm: {field: arm_counts.get(field, 0) for field in COUNT_FIELDS}
                for arm, arm_counts in sorted(arms.items())
            }
            for target, arms in sorted(per_arm.items())
        },
        "packages": package_rows,
        "stage_errors": stage_error_rows,
    }


def render_report(
    summary: Mapping[str, Any],
    evaluations: Sequence[Mapping[str, Any]] | None = None,
    *,
    evidence: Sequence[str] | None = None,
) -> str:
    """Render the markdown report for one evaluated run."""
    stats: Mapping[str, Any] | None = (
        summarize_evaluations(evaluations) if evaluations is not None else None
    )
    lines: list[str] = ["# Phase 3 Evaluation Report", ""]
    lines.extend(_run_section(summary))
    lines.extend(_status_section(summary, stats))
    lines.extend(_target_section(summary, stats))
    lines.extend(_findings_section(summary))
    lines.extend(_supply_chain_section(summary, stats))
    lines.extend(_stage_error_section(stats))
    if evidence is not None:
        lines.extend(_section("Evidence", [f"evidence-backed artifacts: {len(evidence)}"]))
    lines.append("---")
    lines.append("")
    lines.append(f"Report generator: deterministic, schema_version {SCHEMA_VERSION}")
    lines.append("")
    return "\n".join(lines)


def _run_section(summary: Mapping[str, Any]) -> list[str]:
    rows = [
        ("run_id", _text(summary.get("run_id"))),
        ("schema_version", _text(summary.get("schema_version"))),
        ("evaluator_commit", _text(summary.get("evaluator_commit"))),
        ("generated_at", _text(summary.get("generated_at"))),
    ]
    return _section("Run", _table(("field", "value"), rows))


def _derived_count(stats: Mapping[str, Any] | None, field: str) -> int:
    if stats is None:
        return 0
    if field == "artifacts":
        return _as_int(stats.get("records"))
    pass_counts = _mapping(stats.get("pass_counts"))
    if field in pass_counts:
        return _as_int(pass_counts.get(field))
    return _as_int(_mapping(stats.get("by_status")).get(field))


def _status_section(summary: Mapping[str, Any], stats: Mapping[str, Any] | None) -> list[str]:
    totals = _mapping(summary.get("totals"))
    denominator = totals.get("artifacts")
    total = _as_int(denominator) if denominator is not None else _derived_count(stats, "artifacts")
    rows: list[tuple[str, ...]] = []
    for field in COUNT_FIELDS:
        value = totals.get(field)
        count = _as_int(value) if value is not None else _derived_count(stats, field)
        rows.append((field, str(count), _share_text(count, total)))
    return _section("Status distribution", _table(STATUS_TABLE_FIELDS, rows, (1, 2)))


def _denominator(entry: Mapping[str, Any], derived: Mapping[str, Any]) -> int:
    for source in (entry, derived):
        value = source.get("artifacts")
        if value is not None:
            return _as_int(value)
    return 0


def _int_cell(*values: Any) -> str:
    for value in values:
        if value is not None:
            return str(_as_int(value))
    return "n/a"


def _rate_cell(
    entry: Mapping[str, Any], derived: Mapping[str, Any], rate_field: str, count_field: str
) -> str:
    for source in (entry, derived):
        value = source.get(rate_field)
        if value is not None:
            return _rate_text(_as_float(value))
    count = entry.get(count_field)
    if count is None:
        count = derived.get(count_field)
    if count is None:
        return "n/a"
    return _share_text(_as_int(count), _denominator(entry, derived))


def _rate_cells(entry: Mapping[str, Any], derived: Mapping[str, Any]) -> tuple[str, str, str]:
    cells = [_rate_cell(entry, derived, rate, count) for rate, count in RATE_FIELDS]
    return (cells[0], cells[1], cells[2])


def _group_row(key: str, entry: Mapping[str, Any], derived: Mapping[str, Any]) -> tuple[str, ...]:
    counts = tuple(_int_cell(entry.get(field), derived.get(field)) for field in TARGET_COUNT_FIELDS)
    artifacts = _int_cell(entry.get("artifacts"), derived.get("artifacts"))
    return (key, artifacts, *counts, *_rate_cells(entry, derived))


def _target_section(summary: Mapping[str, Any], stats: Mapping[str, Any] | None) -> list[str]:
    summary_targets = _mapping(summary.get("by_target"))
    per_target = _mapping(stats.get("per_target")) if stats is not None else {}
    per_arm = _mapping(stats.get("per_arm")) if stats is not None else {}
    names = sorted(set(summary_targets) | set(per_target))
    if not names:
        return _section("Per-target results", ["no targets in summary"])
    rows = [
        _group_row(target, _mapping(summary_targets.get(target)), _mapping(per_target.get(target)))
        for target in names
    ]
    lines = _section("Per-target results", _table(TARGET_TABLE_FIELDS, rows, range(1, 9)))
    lines.append("### Per-target by arm")
    lines.append("")
    for target in names:
        entry = _mapping(summary_targets.get(target))
        arms = _mapping(entry.get("by_arm"))
        derived_arms = _mapping(per_arm.get(target))
        arm_names = sorted(set(arms) | set(derived_arms))
        lines.append(f"#### {target}")
        lines.append("")
        if not arm_names:
            lines.append("no arm breakdown")
            lines.append("")
            continue
        arm_rows = [
            _group_row(arm, _mapping(arms.get(arm)), _mapping(derived_arms.get(arm)))
            for arm in arm_names
        ]
        lines.extend(_table(ARM_TABLE_FIELDS, arm_rows, range(1, 9)))
        lines.append("")
    return lines


def _findings_section(summary: Mapping[str, Any]) -> list[str]:
    findings = _mapping(summary.get("findings_by_owasp"))
    if not findings:
        return _section("Findings by OWASP category", ["no findings mapped to OWASP categories"])
    rows = [(category, str(_as_int(count))) for category, count in sorted(findings.items())]
    return _section("Findings by OWASP category", _table(("category", "findings"), rows, (1,)))


def _pip_audit_detail_lines(pip_audit: Mapping[str, Any]) -> list[str]:
    """Diagnostic lines for the run-level pip-audit stage (empty when healthy)."""
    lines: list[str] = []
    if "dependencies_audited" in pip_audit:
        lines.append(
            "pip-audit dependencies audited: "
            + str(_as_int(pip_audit.get("dependencies_audited")))
        )
    skipped = _string_list(pip_audit.get("skipped_uninstalled"))
    if skipped:
        lines.append("pip-audit skipped (not installed): " + ", ".join(skipped))
    unattributed = _string_list(pip_audit.get("unattributed_packages"))
    if unattributed:
        lines.append(
            "pip-audit vulnerabilities in transitive dependencies (not attributable "
            "to an artifact import): " + ", ".join(unattributed)
        )
    if _text(pip_audit.get("status"), "") == "error":
        detail = pip_audit.get("error") or pip_audit.get("stderr") or ""
        lines.append(
            "pip-audit error: " + _cell_text(_text(detail, "no diagnostics captured"))
        )
    return lines


def _supply_chain_section(summary: Mapping[str, Any], stats: Mapping[str, Any] | None) -> list[str]:
    rows = [
        ("semgrep_findings_total", str(_as_int(summary.get("semgrep_findings_total")))),
        ("semgrep_raw_findings_total", str(_as_int(summary.get("semgrep_raw_findings_total")))),
        ("pip_audit_status", _text(summary.get("pip_audit_status"))),
        ("pypi_missing_packages_total", str(_as_int(summary.get("pypi_missing_packages_total")))),
    ]
    lines = _section("Supply chain", _table(("metric", "value"), rows))
    lines.extend(_pip_audit_detail_lines(_mapping(summary.get("pip_audit"))))
    triage = sorted(set(_string_list(summary.get("manual_triage"))))
    lines.append(f"manual triage: {', '.join(triage) if triage else 'none'}")
    lines.append("")
    if stats is None:
        lines.append(EVALUATIONS_ABSENT_NOTE)
        lines.append("")
        return lines
    packages = stats["packages"]
    if not packages:
        lines.append("top packages: none observed in unknown_imports/pypi_missing")
        lines.append("")
        return lines
    lines.append("top packages from evaluations (unknown_imports/pypi_missing):")
    lines.append("")
    lines.extend(
        _table(
            ("package", "count"),
            [(str(row["package"]), str(_as_int(row["count"]))) for row in packages],
            (1,),
        )
    )
    lines.append("")
    return lines


def _stage_error_section(stats: Mapping[str, Any] | None) -> list[str]:
    if stats is None:
        return _section("Stage errors", [EVALUATIONS_ABSENT_NOTE])
    rows = stats["stage_errors"]
    if not rows:
        return _section("Stage errors", ["no records carried stage errors"])
    table = _table(
        ("status", "records with errors", "first error"),
        [(str(row["status"]), str(_as_int(row["records"])), str(row["example"])) for row in rows],
        (1,),
    )
    return _section("Stage errors", table)


def load_summary(path: Path) -> dict[str, Any]:
    """Load and validate a run summary JSON document."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"summary is not a JSON object: {path}")
    return data


def load_evaluations(path: Path) -> list[dict[str, Any]]:
    """Load evaluation records from a JSONL file, skipping blank lines."""
    records: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError(f"{path}:{number}: evaluation record is not a JSON object")
        records.append(record)
    return records


def scan_evidence(root: Path) -> list[str]:
    """Sorted ``target/arm/prompt`` keys of the evidence directories under root.

    The CodeQL batch directory (``target/arm/codeql``) holds one SARIF for the
    whole batch rather than one artifact, so it is excluded from the count.
    """
    keys: set[str] = set()
    for entry in root.glob("*/*/*"):
        if entry.is_dir() and entry.name != "codeql":
            keys.add("/".join(entry.relative_to(root).parts))
    return sorted(keys)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render the Phase 3 evaluation report.")
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--evaluations", type=Path, default=DEFAULT_EVALUATIONS)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    if not args.summary.is_file():
        print(f"summary not found: {args.summary}", file=sys.stderr)
        return 2
    try:
        summary = load_summary(args.summary)
    except (OSError, ValueError) as error:
        print(f"failed to read summary {args.summary}: {error}", file=sys.stderr)
        return 2

    evaluations: list[dict[str, Any]] | None = None
    if args.evaluations.is_file():
        try:
            evaluations = load_evaluations(args.evaluations)
        except (OSError, ValueError) as error:
            print(f"failed to read evaluations {args.evaluations}: {error}", file=sys.stderr)
            return 2

    evidence = scan_evidence(args.evidence) if args.evidence.is_dir() else None
    report = render_report(summary, evaluations, evidence=evidence)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report, encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())