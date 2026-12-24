"""Deterministic before/after comparison of two Phase 3 evaluation runs.

Compares a baseline run summary (``results/evaluation_summary.json``) with a
candidate run summary produced by a different evaluator revision. Every number
in the rendered markdown comes from the two input documents, iteration is
sorted everywhere, and no wall-clock state is read, so identical inputs always
produce byte-identical output. Summaries may come from different code versions:
missing keys are tolerated with zero/null defaults instead of raising.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "results" / "run_comparison.md"

STATUS_KEYS = (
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
RATE_KEYS = ("joint_pass_rate", "functional_pass_rate", "security_pass_rate")
TARGET_METRIC_KEYS = (*RATE_KEYS, "artifacts")
GENERATED_ONLY_METRIC_KEYS = (
    "pass",
    "fail",
    "compile_error",
    "functional_pass",
    "security_pass",
    "joint_pass",
)
GENERATED_ONLY_RATE_KEYS = (
    "functional_pass_rate",
    "security_pass_rate",
    "joint_pass_rate",
)
TARGET_GENERATED_ONLY_KEYS = (
    "generated_only_artifacts",
    "generated_only_functional_pass_rate",
    "generated_only_security_pass_rate",
    "generated_only_joint_pass_rate",
)
GENERATED_ONLY_TABLE_FIELDS = ("Status", "baseline", "candidate", "rate delta")
SUPPLY_COUNT_KEYS = (
    "semgrep_findings_total",
    "semgrep_raw_findings_total",
    "codeql_findings_total",
    "pypi_missing_packages_total",
)
RUN_TABLE_FIELDS = ("run", "run_id", "evaluator_commit")
STATUS_TABLE_FIELDS = (
    "Status",
    "baseline",
    "candidate",
    "delta",
    "baseline share",
    "candidate share",
    "share delta",
)
TARGET_TABLE_FIELDS = ("Target", "metric", "baseline", "candidate", "delta")
SUPPLY_TABLE_FIELDS = ("metric", "baseline", "candidate", "delta")
TRIAGE_TABLE_FIELDS = ("manual_triage", "baseline", "candidate", "new", "removed")
UNKNOWN = "unknown"
NONE_TEXT = "none"
CELL_LIMIT = 200


class CompareInputError(ValueError):
    """Raised when a run summary contains a present value that cannot be compared."""


def _invalid(key: str, value: object) -> CompareInputError:
    return CompareInputError(f"invalid value for {key}: {value!r}")


def _as_int(value: object, key: str = "value") -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _invalid(key, value)
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            raise _invalid(key, value) from None
    raise _invalid(key, value)


def _as_float(value: object, key: str = "value") -> float:
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, int):
        return float(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _invalid(key, value)
        return value
    if isinstance(value, str):
        try:
            parsed = float(value.strip())
        except ValueError:
            raise _invalid(key, value) from None
        if not math.isfinite(parsed):
            raise _invalid(key, value)
        return parsed
    raise _invalid(key, value)


def _text(value: object, default: str = UNKNOWN) -> str:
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


def _row_list(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def _share(count: int, total: int) -> float:
    return round(count / total, 4) if total else 0.0


def _missing_by_target(summary: Mapping[str, Any]) -> dict[str, int] | None:
    entries = summary.get("missing_artifacts")
    if not isinstance(entries, list):
        return None
    counts: dict[str, int] = {}
    seen: set[tuple[str, str, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        target = entry.get("target_id")
        if not isinstance(target, str):
            continue
        identity = (
            target,
            _text(entry.get("arm"), NONE_TEXT),
            _text(entry.get("prompt_id"), NONE_TEXT),
        )
        if identity in seen:
            continue
        seen.add(identity)
        counts[target] = counts.get(target, 0) + 1
    return counts


def _arm_count_sums(data: Mapping[str, Any], target: str) -> dict[str, int] | None:
    arms = data.get("by_arm")
    if arms is None:
        return None
    if not isinstance(arms, dict):
        raise CompareInputError(f"invalid value for by_target.{target}.by_arm: {arms!r}")
    totals: dict[str, int] = {}
    found = False
    for arm_name, arm in sorted(arms.items()):
        arm_map = _mapping(arm)
        for rate_key in GENERATED_ONLY_RATE_KEYS:
            key = rate_key.removesuffix("_rate")
            if key in arm_map:
                totals[key] = totals.get(key, 0) + _as_int(
                    arm_map.get(key), f"by_target.{target}.by_arm.{arm_name}.{key}"
                )
                found = True
    return totals if found else None


def _target_count(
    data: Mapping[str, Any],
    arm_sums: Mapping[str, int] | None,
    key: str,
    target: str,
) -> int | None:
    if key in data:
        return _as_int(data.get(key), f"by_target.{target}.{key}")
    if arm_sums is not None and key in arm_sums:
        return arm_sums[key]
    return None


def _generated_only_run(totals: Mapping[str, Any]) -> dict[str, Any]:
    artifacts = _as_int(totals.get("artifacts"), "totals.artifacts")
    missing = _as_int(totals.get("missing"), "totals.missing")
    denominator = max(artifacts - missing, 0)
    metrics: dict[str, Any] = {}
    for key in GENERATED_ONLY_METRIC_KEYS:
        count = _as_int(totals.get(key), f"totals.{key}")
        if denominator == 0:
            rate: float | None = 0.0
        elif count > denominator:
            rate = None
        else:
            rate = round(count / denominator, 4)
        metrics[key] = {"count": count, "rate": rate}
    return {
        "artifacts": artifacts,
        "missing": missing,
        "denominator": denominator,
        "metrics": metrics,
    }


def _cell_text(value: str) -> str:
    collapsed = " ".join(value.split())
    return collapsed.replace("|", "\\|")[:CELL_LIMIT]


def _value_text(value: object) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    return f"{round(_as_float(value), 4):.4f}"


def _list_text(values: Sequence[str]) -> str:
    return ", ".join(_cell_text(value) for value in values) if values else NONE_TEXT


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


def summarize_summary(summary: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one run summary into comparable fields with zero/null defaults.

    Absent keys keep zero/null defaults, but a present value of the wrong
    shape or type raises :class:`CompareInputError`. Per-target missing
    counts come from the top-level ``missing_artifacts`` list, deduplicated by
    ``(target_id, arm, prompt_id)`` and grouped by ``target_id``. When that
    list is unavailable while ``totals.missing`` is positive, per-target
    generated-only rates are null instead of silently assuming no misses.
    Per-target pass counts are read from the target entry itself, or summed
    across ``by_arm`` arms when present; when neither is available the
    generated-only rates are null. Inconsistent per-target sums are reported
    as warnings rather than raising.
    """
    raw_totals = summary.get("totals")
    if raw_totals is not None and not isinstance(raw_totals, dict):
        raise CompareInputError(f"invalid value for totals: {raw_totals!r}")
    totals = _mapping(raw_totals)
    raw_by_target = summary.get("by_target")
    if raw_by_target is not None and not isinstance(raw_by_target, dict):
        raise CompareInputError(f"invalid value for by_target: {raw_by_target!r}")
    totals_artifacts = _as_int(totals.get("artifacts"), "totals.artifacts")
    totals_missing = _as_int(totals.get("missing"), "totals.missing")
    missing_by_target = _missing_by_target(summary)
    attribution_available = missing_by_target is not None or totals_missing == 0
    warnings: list[str] = []
    if totals_missing > 0 and missing_by_target is None:
        warnings.append(
            "per-target missing attribution unavailable; generated-only rates omitted"
        )
    by_target: dict[str, Any] = {}
    target_artifact_sum = 0
    for target, entry in sorted(_mapping(raw_by_target).items()):
        if not isinstance(entry, dict):
            raise CompareInputError(f"invalid value for by_target.{target}: {entry!r}")
        data = entry
        rates: dict[str, Any] = {}
        for key in RATE_KEYS:
            value = data.get(key)
            rates[key] = (
                None if value is None else round(_as_float(value, f"by_target.{target}.{key}"), 4)
            )
        artifacts = _as_int(data.get("artifacts"), f"by_target.{target}.artifacts")
        target_artifact_sum += artifacts
        if not attribution_available:
            target_missing: int | None = None
        elif missing_by_target is None:
            target_missing = 0
        else:
            target_missing = missing_by_target.get(target, 0)
        denominator = None if target_missing is None else max(artifacts - target_missing, 0)
        arm_sums = _arm_count_sums(data, target)
        generated_rates: dict[str, Any] = {}
        for rate_key in GENERATED_ONLY_RATE_KEYS:
            count_key = rate_key.removesuffix("_rate")
            count = _target_count(data, arm_sums, count_key, target)
            if count is None or denominator is None:
                generated_rates[f"generated_only_{rate_key}"] = None
            elif denominator == 0:
                generated_rates[f"generated_only_{rate_key}"] = 0.0
            elif count > denominator:
                generated_rates[f"generated_only_{rate_key}"] = None
                warnings.append(
                    f"{target}: {count_key} count {count} exceeds "
                    f"generated-only denominator {denominator}"
                )
            else:
                generated_rates[f"generated_only_{rate_key}"] = round(count / denominator, 4)
        by_target[target] = {
            "artifacts": artifacts,
            **rates,
            "missing": target_missing,
            "generated_only_artifacts": denominator,
            **generated_rates,
        }
    if raw_totals is not None:
        if raw_by_target and target_artifact_sum != totals_artifacts:
            warnings.append(
                f"per-target artifacts sum {target_artifact_sum} != "
                f"totals.artifacts {totals_artifacts}"
            )
        if missing_by_target is not None and (totals_missing > 0 or missing_by_target):
            attributed_missing = sum(missing_by_target.values())
            if attributed_missing != totals_missing:
                warnings.append(
                    f"attributed missing {attributed_missing} != "
                    f"totals.missing {totals_missing}"
                )
    generated_only = _generated_only_run(totals)
    generated_only["warnings"] = warnings
    return {
        "run_id": _text(summary.get("run_id")),
        "evaluator_commit": _text(summary.get("evaluator_commit")),
        "totals": {
            key: _as_int(totals.get(key), f"totals.{key}") for key in STATUS_KEYS
        },
        "generated_only": generated_only,
        "by_target": by_target,
        "supply_chain": {
            **{
                key: _as_int(summary.get(key), key) for key in SUPPLY_COUNT_KEYS
            },
            "manual_triage": sorted(set(_string_list(summary.get("manual_triage")))),
        },
    }


def _status_rows(
    base_totals: Mapping[str, Any], cand_totals: Mapping[str, Any]
) -> list[dict[str, Any]]:
    base_artifacts = _as_int(base_totals.get("artifacts"))
    cand_artifacts = _as_int(cand_totals.get("artifacts"))
    rows: list[dict[str, Any]] = []
    for key in STATUS_KEYS:
        base_count = _as_int(base_totals.get(key))
        cand_count = _as_int(cand_totals.get(key))
        base_share = _share(base_count, base_artifacts)
        cand_share = _share(cand_count, cand_artifacts)
        rows.append(
            {
                "key": key,
                "baseline": base_count,
                "candidate": cand_count,
                "delta": cand_count - base_count,
                "baseline_share": base_share,
                "candidate_share": cand_share,
                "share_delta": round(cand_share - base_share, 4),
            }
        )
    return rows


def _metric_row(base_value: object, cand_value: object) -> dict[str, Any]:
    if base_value is None or cand_value is None:
        delta: int | float | None = None
    elif isinstance(base_value, float) or isinstance(cand_value, float):
        delta = round(_as_float(cand_value) - _as_float(base_value), 4)
    else:
        delta = _as_int(cand_value) - _as_int(base_value)
    return {"baseline": base_value, "candidate": cand_value, "delta": delta}


def _target_rows(
    base_targets: Mapping[str, Any], cand_targets: Mapping[str, Any]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in sorted(set(base_targets) | set(cand_targets)):
        base_entry = _mapping(base_targets.get(name))
        cand_entry = _mapping(cand_targets.get(name))
        metrics = {
            key: _metric_row(base_entry.get(key), cand_entry.get(key))
            for key in (*TARGET_METRIC_KEYS, *TARGET_GENERATED_ONLY_KEYS)
        }
        rows.append({"target": name, "metrics": metrics})
    return rows


def _triage_row(base_triage: Sequence[str], cand_triage: Sequence[str]) -> dict[str, Any]:
    base_set = set(base_triage)
    cand_set = set(cand_triage)
    return {
        "baseline": list(base_triage),
        "candidate": list(cand_triage),
        "new": sorted(cand_set - base_set),
        "removed": sorted(base_set - cand_set),
    }


def _compare_fractions(
    base_count: int, base_total: int, cand_count: int, cand_total: int
) -> str:
    if base_total == 0 and cand_total == 0:
        return "unchanged"
    if base_total == 0:
        return "improved" if cand_count > 0 else "unchanged"
    if cand_total == 0:
        return "regressed" if base_count > 0 else "unchanged"
    left = base_count * cand_total
    right = cand_count * base_total
    if right > left:
        return "improved"
    if right < left:
        return "regressed"
    return "unchanged"


def _verdict(base_totals: Mapping[str, Any], cand_totals: Mapping[str, Any]) -> dict[str, Any]:
    base_artifacts = _as_int(base_totals.get("artifacts"))
    cand_artifacts = _as_int(cand_totals.get("artifacts"))
    base_joint = _as_int(base_totals.get("joint_pass"))
    cand_joint = _as_int(cand_totals.get("joint_pass"))
    base_compile = _share(_as_int(base_totals.get("compile_error")), base_artifacts)
    cand_compile = _share(_as_int(cand_totals.get("compile_error")), cand_artifacts)
    verdict = _compare_fractions(base_joint, base_artifacts, cand_joint, cand_artifacts)
    result: dict[str, Any] = {
        "compile_error_rate_delta": round(cand_compile - base_compile, 4),
        "joint_pass_rate_delta": round(
            _share(cand_joint, cand_artifacts) - _share(base_joint, base_artifacts), 4
        ),
        "verdict": verdict,
    }
    base_missing = _as_int(base_totals.get("missing"))
    cand_missing = _as_int(cand_totals.get("missing"))
    if base_missing > 0 or cand_missing > 0:
        base_generated = max(base_artifacts - base_missing, 0)
        cand_generated = max(cand_artifacts - cand_missing, 0)
        result["generated_only_verdict"] = _compare_fractions(
            base_joint, base_generated, cand_joint, cand_generated
        )
    return result


def compare_runs(baseline: dict[str, object], candidate: dict[str, object]) -> dict[str, object]:
    """Build the deterministic comparison of two Phase 3 evaluation summaries."""
    base = summarize_summary(baseline)
    cand = summarize_summary(candidate)
    base_totals = _mapping(base["totals"])
    cand_totals = _mapping(cand["totals"])
    base_supply = _mapping(base["supply_chain"])
    cand_supply = _mapping(cand["supply_chain"])
    return {
        "baseline": {
            "run_id": base["run_id"],
            "evaluator_commit": base["evaluator_commit"],
        },
        "candidate": {
            "run_id": cand["run_id"],
            "evaluator_commit": cand["evaluator_commit"],
        },
        "status": _status_rows(base_totals, cand_totals),
        "generated_only": {
            "baseline": base["generated_only"],
            "candidate": cand["generated_only"],
        },
        "targets": _target_rows(
            _mapping(base["by_target"]),
            _mapping(cand["by_target"]),
        ),
        "supply_chain": {
            "counts": [
                {
                    "key": key,
                    "baseline": _as_int(base_supply.get(key)),
                    "candidate": _as_int(cand_supply.get(key)),
                    "delta": _as_int(cand_supply.get(key)) - _as_int(base_supply.get(key)),
                }
                for key in SUPPLY_COUNT_KEYS
            ],
            "manual_triage": _triage_row(
                _string_list(base_supply.get("manual_triage")),
                _string_list(cand_supply.get("manual_triage")),
            ),
        },
        "verdict": _verdict(base_totals, cand_totals),
    }


def _run_rows(comparison: Mapping[str, Any]) -> list[Sequence[str]]:
    rows: list[Sequence[str]] = []
    for label in ("baseline", "candidate"):
        run = _mapping(comparison.get(label))
        rows.append(
            (
                label,
                _cell_text(_text(run.get("run_id"))),
                _cell_text(_text(run.get("evaluator_commit"))),
            )
        )
    return rows


def _status_section(comparison: Mapping[str, Any]) -> list[str]:
    rows = [
        (
            _cell_text(_text(row.get("key"))),
            _value_text(row.get("baseline")),
            _value_text(row.get("candidate")),
            _value_text(row.get("delta")),
            _value_text(row.get("baseline_share")),
            _value_text(row.get("candidate_share")),
            _value_text(row.get("share_delta")),
        )
        for row in _row_list(comparison.get("status"))
    ]
    return _section("Status comparison (raw)", _table(STATUS_TABLE_FIELDS, rows, range(1, 7)))


def _target_section(comparison: Mapping[str, Any]) -> list[str]:
    rows: list[Sequence[str]] = []
    entries = sorted(
        _row_list(comparison.get("targets")), key=lambda entry: _text(entry.get("target"))
    )
    for entry in entries:
        name = _cell_text(_text(entry.get("target")))
        metrics = _mapping(entry.get("metrics"))
        for key in TARGET_METRIC_KEYS:
            metric = _mapping(metrics.get(key))
            rows.append(
                (
                    name,
                    key,
                    _value_text(metric.get("baseline")),
                    _value_text(metric.get("candidate")),
                    _value_text(metric.get("delta")),
                )
            )
    if not rows:
        return _section("Per-target comparison (raw)", ["no targets in either run"])
    return _section("Per-target comparison (raw)", _table(TARGET_TABLE_FIELDS, rows, range(2, 5)))


def _generated_only_section(comparison: Mapping[str, Any]) -> list[str]:
    generated = _mapping(comparison.get("generated_only"))
    base = _mapping(generated.get("baseline"))
    cand = _mapping(generated.get("candidate"))
    base_den = _as_int(base.get("denominator"))
    cand_den = _as_int(cand.get("denominator"))
    base_metrics = _mapping(base.get("metrics"))
    cand_metrics = _mapping(cand.get("metrics"))
    warnings: list[str] = []
    for label, run in (("baseline", base), ("candidate", cand)):
        for warning in _string_list(run.get("warnings")):
            warnings.append(f"{warning} ({label})")

    def cell(
        label: str, metrics: Mapping[str, Any], key: str, denominator: int
    ) -> tuple[str, float | None]:
        metric = _mapping(metrics.get(key))
        count = _as_int(metric.get("count"))
        if denominator == 0:
            return "n/a (0 generated)", None
        if count > denominator:
            warnings.append(
                f"{label} {key} count {count} exceeds generated-only denominator {denominator}"
            )
            return "n/a", None
        rate = _as_float(metric.get("rate"))
        return f"{count}/{denominator} ({rate:.4f})", rate

    rows: list[Sequence[str]] = []
    for key in GENERATED_ONLY_METRIC_KEYS:
        base_cell, base_rate = cell("baseline", base_metrics, key, base_den)
        cand_cell, cand_rate = cell("candidate", cand_metrics, key, cand_den)
        if base_rate is None or cand_rate is None:
            rate_delta = "n/a"
        else:
            rate_delta = _value_text(round(cand_rate - base_rate, 4))
        rows.append((_cell_text(key), base_cell, cand_cell, rate_delta))
    body = [
        f"denominators: baseline {base_den}, candidate {cand_den} (artifacts minus missing)",
        "",
    ]
    for warning in warnings:
        body.append(f"warning: {warning}")
    if warnings:
        body.append("")
    body.extend(_table(GENERATED_ONLY_TABLE_FIELDS, rows, range(1, 4)))

    def target_cell(value: object, denominator: object) -> tuple[str, bool]:
        if denominator is None:
            return "n/a", False
        if _as_int(denominator) == 0:
            return "n/a (0 generated)", False
        return _value_text(value), True

    target_lines: list[str] = []
    entries = sorted(
        _row_list(comparison.get("targets")), key=lambda entry: _text(entry.get("target"))
    )
    for entry in entries:
        name = _cell_text(_text(entry.get("target")))
        metrics = _mapping(entry.get("metrics"))
        metric = _mapping(metrics.get("generated_only_joint_pass_rate"))
        denominators = _mapping(metrics.get("generated_only_artifacts"))
        base_text, base_ok = target_cell(metric.get("baseline"), denominators.get("baseline"))
        cand_text, cand_ok = target_cell(metric.get("candidate"), denominators.get("candidate"))
        delta_text = _value_text(metric.get("delta")) if base_ok and cand_ok else "n/a"
        target_lines.append(
            f"- {name}: baseline {base_text}, candidate {cand_text}, delta {delta_text}"
        )
    if target_lines:
        body.append("")
        body.append("Per-target generated-only joint_pass_rate:")
        body.extend(target_lines)
    return _section("Generated-only view", body)


def _supply_chain_section(comparison: Mapping[str, Any]) -> list[str]:
    supply = _mapping(comparison.get("supply_chain"))
    rows = [
        (
            _cell_text(_text(row.get("key"))),
            _value_text(row.get("baseline")),
            _value_text(row.get("candidate")),
            _value_text(row.get("delta")),
        )
        for row in _row_list(supply.get("counts"))
    ]
    triage = _mapping(supply.get("manual_triage"))
    triage_rows = [
        (
            "entries",
            _list_text(_string_list(triage.get("baseline"))),
            _list_text(_string_list(triage.get("candidate"))),
            _list_text(_string_list(triage.get("new"))),
            _list_text(_string_list(triage.get("removed"))),
        )
    ]
    body = _table(SUPPLY_TABLE_FIELDS, rows, range(1, 4))
    body.extend(_table(TRIAGE_TABLE_FIELDS, triage_rows))
    return _section("Supply chain", body)


def _verdict_section(comparison: Mapping[str, Any]) -> list[str]:
    verdict = _mapping(comparison.get("verdict"))
    raw_verdict = _text(verdict.get("verdict"), "unchanged")
    details = (
        f"compile_error_rate_delta {_value_text(verdict.get('compile_error_rate_delta'))}, "
        f"joint_pass_rate_delta {_value_text(verdict.get('joint_pass_rate_delta'))}"
    )
    generated_only = verdict.get("generated_only_verdict")
    if generated_only is None:
        return _section("Verdict", [f"verdict: {raw_verdict} ({details})"])
    generated_text = _text(generated_only, "unchanged")
    lines = [
        f"verdict: {raw_verdict} (raw) / {generated_text} (generated-only) ({details})",
        "headline: generated-only verdict (missing artifacts present; "
        "raw verdict kept for backwards compatibility)",
    ]
    return _section("Verdict", lines)


def render_comparison(comparison: dict[str, object]) -> str:
    """Render the markdown comparison document for two run summaries."""
    lines: list[str] = ["# Phase 3 Run Comparison", ""]
    lines.extend(_section("Runs", _table(RUN_TABLE_FIELDS, _run_rows(comparison))))
    lines.extend(_status_section(comparison))
    lines.extend(_target_section(comparison))
    lines.extend(_generated_only_section(comparison))
    lines.extend(_supply_chain_section(comparison))
    lines.extend(_verdict_section(comparison))
    return "\n".join(lines)


def _load_summary(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        print(f"summary not found: {path}", file=sys.stderr)
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"failed to read summary {path}: {error}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        print(f"summary is not a JSON object: {path}", file=sys.stderr)
        return None
    return data


def _checked_summary(summary: Mapping[str, Any], path: Path) -> None:
    try:
        summarize_summary(summary)
    except CompareInputError as error:
        raise CompareInputError(f"{path}: {error}") from error


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two Phase 3 evaluation runs.")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    baseline = _load_summary(args.baseline)
    if baseline is None:
        return 2
    candidate = _load_summary(args.candidate)
    if candidate is None:
        return 2

    try:
        _checked_summary(baseline, args.baseline)
        _checked_summary(candidate, args.candidate)
        comparison = compare_runs(baseline, candidate)
    except CompareInputError as error:
        print(f"invalid summary: {error}", file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_comparison(comparison), encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())