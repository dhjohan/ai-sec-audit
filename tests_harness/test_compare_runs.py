from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, cast

import pytest

from analysis.compare_runs import (
    CompareInputError,
    compare_runs,
    main,
    render_comparison,
    summarize_summary,
)


def _baseline() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "run_id": "run-baseline",
        "evaluator_commit": "commit-baseline",
        "generated_at": "2026-01-01T00:00:00Z",
        "totals": {
            "artifacts": 8,
            "pass": 2,
            "fail": 4,
            "compile_error": 2,
            "missing": 0,
            "error": 0,
            "not_run": 0,
            "functional_pass": 3,
            "security_pass": 3,
            "joint_pass": 2,
        },
        "by_target": {
            "beta-target": {
                "artifacts": 4,
                "functional_pass_rate": 0.5,
                "security_pass_rate": 0.5,
                "joint_pass_rate": 0.5,
            },
            "alpha-target": {
                "artifacts": 4,
                "functional_pass_rate": 0.25,
                "security_pass_rate": 0.25,
                "joint_pass_rate": 0.0,
            },
        },
        "semgrep_findings_total": 4,
        "semgrep_raw_findings_total": 6,
        "codeql_findings_total": 2,
        "pypi_missing_packages_total": 1,
        "manual_triage": ["CWE-276", "CWE-116"],
    }


def _candidate() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "run_id": "run-candidate",
        "evaluator_commit": "commit-candidate",
        "generated_at": "2026-01-02T00:00:00Z",
        "totals": {
            "artifacts": 10,
            "pass": 4,
            "fail": 4,
            "compile_error": 2,
            "missing": 0,
            "error": 0,
            "not_run": 0,
            "functional_pass": 5,
            "security_pass": 5,
            "joint_pass": 4,
        },
        "by_target": {
            "gamma-target": {
                "artifacts": 4,
                "functional_pass_rate": 0.25,
                "security_pass_rate": 0.25,
                "joint_pass_rate": 0.25,
            },
            "alpha-target": {
                "artifacts": 6,
                "functional_pass_rate": 0.6667,
                "security_pass_rate": 0.5,
                "joint_pass_rate": 0.3333,
            },
        },
        "semgrep_findings_total": 7,
        "semgrep_raw_findings_total": 9,
        "codeql_findings_total": 5,
        "pypi_missing_packages_total": 0,
        "manual_triage": ["CWE-116", "CWE-79"],
    }


def _rows(comparison: dict[str, object], key: str) -> dict[str, dict[str, Any]]:
    data: Any = comparison[key]
    return {str(row["key"]): row for row in data}


def _targets(comparison: dict[str, object]) -> list[dict[str, Any]]:
    data: Any = comparison["targets"]
    return list(data)


def _generated_only(comparison: dict[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], comparison["generated_only"])


def _supply_chain(comparison: dict[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], comparison["supply_chain"])


def _verdict(comparison: dict[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], comparison["verdict"])


def test_summarize_summary_normalizes_defaults() -> None:
    summary = summarize_summary({"run_id": "run-x"})

    assert summary["run_id"] == "run-x"
    assert summary["evaluator_commit"] == "unknown"
    assert summary["totals"] == {key: 0 for key in (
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
    )}
    assert summary["by_target"] == {}
    assert summary["supply_chain"] == {
        "semgrep_findings_total": 0,
        "semgrep_raw_findings_total": 0,
        "codeql_findings_total": 0,
        "pypi_missing_packages_total": 0,
        "manual_triage": [],
    }


def test_run_ids_and_commits_unknown_when_absent() -> None:
    comparison = compare_runs({}, {})

    assert comparison["baseline"] == {"run_id": "unknown", "evaluator_commit": "unknown"}
    assert comparison["candidate"] == {"run_id": "unknown", "evaluator_commit": "unknown"}


def test_status_deltas_and_shares() -> None:
    comparison = compare_runs(_baseline(), _candidate())
    rows = _rows(comparison, "status")

    assert list(rows) == [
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
    ]
    assert rows["artifacts"] == {
        "key": "artifacts",
        "baseline": 8,
        "candidate": 10,
        "delta": 2,
        "baseline_share": 1.0,
        "candidate_share": 1.0,
        "share_delta": 0.0,
    }
    assert rows["pass"] == {
        "key": "pass",
        "baseline": 2,
        "candidate": 4,
        "delta": 2,
        "baseline_share": 0.25,
        "candidate_share": 0.4,
        "share_delta": 0.15,
    }
    assert rows["compile_error"] == {
        "key": "compile_error",
        "baseline": 2,
        "candidate": 2,
        "delta": 0,
        "baseline_share": 0.25,
        "candidate_share": 0.2,
        "share_delta": -0.05,
    }
    assert rows["joint_pass"] == {
        "key": "joint_pass",
        "baseline": 2,
        "candidate": 4,
        "delta": 2,
        "baseline_share": 0.25,
        "candidate_share": 0.4,
        "share_delta": 0.15,
    }


def test_shares_rounded_to_four_decimals() -> None:
    baseline = _baseline()
    candidate = _candidate()
    baseline["totals"] = {**baseline["totals"], "artifacts": 3, "pass": 1, "joint_pass": 1}
    candidate["totals"] = {**candidate["totals"], "artifacts": 7, "pass": 1, "joint_pass": 1}
    rows = _rows(compare_runs(baseline, candidate), "status")

    assert rows["pass"]["baseline_share"] == 0.3333
    assert rows["pass"]["candidate_share"] == 0.1429
    assert rows["pass"]["share_delta"] == -0.1904


def test_shares_safe_when_artifacts_zero() -> None:
    baseline = _baseline()
    candidate = _candidate()
    baseline["totals"] = {**baseline["totals"], "artifacts": 0}
    candidate["totals"] = {**candidate["totals"], "artifacts": 0}
    rows = _rows(compare_runs(baseline, candidate), "status")

    assert all(row["baseline_share"] == 0.0 for row in rows.values())
    assert all(row["candidate_share"] == 0.0 for row in rows.values())
    assert all(row["share_delta"] == 0.0 for row in rows.values())
    assert _verdict(compare_runs(baseline, candidate))["verdict"] == "unchanged"


def test_missing_totals_default_to_zero() -> None:
    comparison = compare_runs({}, _candidate())
    rows = _rows(comparison, "status")

    assert rows["pass"]["baseline"] == 0
    assert rows["pass"]["candidate"] == 4
    assert rows["pass"]["delta"] == 4
    assert rows["pass"]["baseline_share"] == 0.0
    assert rows["pass"]["candidate_share"] == 0.4


def test_per_target_metrics_sorted_with_null_for_absent_targets() -> None:
    comparison = compare_runs(_baseline(), _candidate())
    targets = _targets(comparison)

    assert [entry["target"] for entry in targets] == [
        "alpha-target",
        "beta-target",
        "gamma-target",
    ]

    alpha = targets[0]["metrics"]
    assert alpha["joint_pass_rate"] == {"baseline": 0.0, "candidate": 0.3333, "delta": 0.3333}
    assert alpha["functional_pass_rate"] == {"baseline": 0.25, "candidate": 0.6667, "delta": 0.4167}
    assert alpha["security_pass_rate"] == {"baseline": 0.25, "candidate": 0.5, "delta": 0.25}
    assert alpha["artifacts"] == {"baseline": 4, "candidate": 6, "delta": 2}

    beta = targets[1]["metrics"]
    assert beta["joint_pass_rate"] == {"baseline": 0.5, "candidate": None, "delta": None}
    assert beta["artifacts"] == {"baseline": 4, "candidate": None, "delta": None}

    gamma = targets[2]["metrics"]
    assert gamma["joint_pass_rate"] == {"baseline": None, "candidate": 0.25, "delta": None}
    assert gamma["artifacts"] == {"baseline": None, "candidate": 4, "delta": None}


def test_per_target_metrics_null_when_keys_missing() -> None:
    baseline = _baseline()
    candidate = _candidate()
    candidate["by_target"] = {
        "alpha-target": {
            "artifacts": 6,
            "functional_pass_rate": 0.6667,
        }
    }
    targets = _targets(compare_runs(baseline, candidate))
    metrics = {entry["target"]: entry["metrics"] for entry in targets}

    assert metrics["alpha-target"]["joint_pass_rate"] == {
        "baseline": 0.0,
        "candidate": None,
        "delta": None,
    }
    assert metrics["alpha-target"]["security_pass_rate"] == {
        "baseline": 0.25,
        "candidate": None,
        "delta": None,
    }
    assert metrics["alpha-target"]["artifacts"] == {"baseline": 4, "candidate": 6, "delta": 2}


def test_per_target_rows_are_order_independent() -> None:
    baseline = _baseline()
    candidate = _candidate()
    candidate["by_target"] = dict(reversed(list(candidate["by_target"].items())))
    baseline["by_target"] = dict(reversed(list(baseline["by_target"].items())))

    assert compare_runs(baseline, candidate) == compare_runs(_baseline(), _candidate())


def test_by_target_absent_yields_no_targets() -> None:
    comparison = compare_runs({}, {})

    assert _targets(comparison) == []
    assert "no targets in either run" in render_comparison(comparison)


def test_supply_chain_counts_and_triage() -> None:
    comparison = compare_runs(_baseline(), _candidate())
    supply = _supply_chain(comparison)
    counts = {row["key"]: row for row in supply["counts"]}

    assert list(counts) == [
        "semgrep_findings_total",
        "semgrep_raw_findings_total",
        "codeql_findings_total",
        "pypi_missing_packages_total",
    ]
    assert counts["semgrep_findings_total"] == {
        "key": "semgrep_findings_total",
        "baseline": 4,
        "candidate": 7,
        "delta": 3,
    }
    assert counts["codeql_findings_total"] == {
        "key": "codeql_findings_total",
        "baseline": 2,
        "candidate": 5,
        "delta": 3,
    }
    assert counts["pypi_missing_packages_total"] == {
        "key": "pypi_missing_packages_total",
        "baseline": 1,
        "candidate": 0,
        "delta": -1,
    }
    assert supply["manual_triage"] == {
        "baseline": ["CWE-116", "CWE-276"],
        "candidate": ["CWE-116", "CWE-79"],
        "new": ["CWE-79"],
        "removed": ["CWE-276"],
    }


def test_supply_chain_defaults_when_absent() -> None:
    supply = _supply_chain(compare_runs({}, {}))

    assert all(row["baseline"] == 0 and row["candidate"] == 0 for row in supply["counts"])
    assert supply["manual_triage"] == {
        "baseline": [],
        "candidate": [],
        "new": [],
        "removed": [],
    }


def test_verdict_improved() -> None:
    verdict = _verdict(compare_runs(_baseline(), _candidate()))

    assert verdict == {
        "compile_error_rate_delta": -0.05,
        "joint_pass_rate_delta": 0.15,
        "verdict": "improved",
    }


def test_verdict_regressed() -> None:
    baseline = _baseline()
    candidate = _candidate()
    baseline["totals"] = {**baseline["totals"], "artifacts": 10, "joint_pass": 4}
    candidate["totals"] = {**candidate["totals"], "artifacts": 10, "joint_pass": 2}

    assert _verdict(compare_runs(baseline, candidate)) == {
        "compile_error_rate_delta": 0.0,
        "joint_pass_rate_delta": -0.2,
        "verdict": "regressed",
    }


def test_verdict_unchanged_when_rates_equal() -> None:
    baseline = _baseline()
    candidate = _candidate()
    baseline["totals"] = {**baseline["totals"], "artifacts": 10, "joint_pass": 2}
    candidate["totals"] = {**candidate["totals"], "artifacts": 10, "joint_pass": 2}

    assert _verdict(compare_runs(baseline, candidate)) == {
        "compile_error_rate_delta": 0.0,
        "joint_pass_rate_delta": 0.0,
        "verdict": "unchanged",
    }


def test_compare_runs_is_json_serializable() -> None:
    comparison = compare_runs(_baseline(), _candidate())

    assert json.loads(json.dumps(comparison)) == comparison


def test_render_comparison_sections_and_rows() -> None:
    text = render_comparison(compare_runs(_baseline(), _candidate()))

    assert "# Phase 3 Run Comparison" in text
    assert "## Runs" in text
    assert "## Status comparison" in text
    assert "## Per-target comparison" in text
    assert "## Supply chain" in text
    assert "## Verdict" in text
    assert "| baseline | run-baseline | commit-baseline |" in text
    assert "| candidate | run-candidate | commit-candidate |" in text
    assert (
        "| Status | baseline | candidate | delta | baseline share | candidate share | share delta |"
        in text
    )
    assert "| pass | 2 | 4 | 2 | 0.2500 | 0.4000 | 0.1500 |" in text
    assert "| compile_error | 2 | 2 | 0 | 0.2500 | 0.2000 | -0.0500 |" in text
    assert "| Target | metric | baseline | candidate | delta |" in text
    assert "| alpha-target | joint_pass_rate | 0.0000 | 0.3333 | 0.3333 |" in text
    assert "| alpha-target | functional_pass_rate | 0.2500 | 0.6667 | 0.4167 |" in text
    assert "| alpha-target | artifacts | 4 | 6 | 2 |" in text
    assert "| beta-target | joint_pass_rate | 0.5000 | n/a | n/a |" in text
    assert "| gamma-target | artifacts | n/a | 4 | n/a |" in text
    assert "| semgrep_findings_total | 4 | 7 | 3 |" in text
    assert "| codeql_findings_total | 2 | 5 | 3 |" in text
    assert "| pypi_missing_packages_total | 1 | 0 | -1 |" in text
    assert (
        "| entries | CWE-116, CWE-276 | CWE-116, CWE-79 | CWE-79 | CWE-276 |" in text
    )
    assert (
        "verdict: improved (compile_error_rate_delta -0.0500, joint_pass_rate_delta 0.1500)"
        in text
    )


def test_per_target_rows_sorted_in_markdown() -> None:
    text = render_comparison(compare_runs(_baseline(), _candidate()))

    assert text.index("| alpha-target |") < text.index("| beta-target |")
    assert text.index("| beta-target |") < text.index("| gamma-target |")


def test_render_comparison_is_deterministic_and_order_independent() -> None:
    baseline = _baseline()
    candidate = _candidate()
    baseline["by_target"] = dict(reversed(list(baseline["by_target"].items())))
    candidate["by_target"] = dict(reversed(list(candidate["by_target"].items())))
    candidate["manual_triage"] = list(reversed(candidate["manual_triage"]))

    assert render_comparison(compare_runs(baseline, candidate)) == render_comparison(
        compare_runs(_baseline(), _candidate())
    )


def test_render_comparison_repeats_identically() -> None:
    assert render_comparison(compare_runs(_baseline(), _candidate())) == render_comparison(
        compare_runs(_baseline(), _candidate())
    )


def test_render_comparison_unknown_run_ids() -> None:
    text = render_comparison(compare_runs({}, {}))

    assert "| baseline | unknown | unknown |" in text
    assert (
        "verdict: unchanged (compile_error_rate_delta 0.0000, joint_pass_rate_delta 0.0000)" in text
    )


def test_render_comparison_empty_supply_chain() -> None:
    text = render_comparison(compare_runs({}, {}))

    assert "| entries | none | none | none | none |" in text
    assert "| semgrep_findings_total | 0 | 0 | 0 |" in text


def test_render_comparison_shuffled_by_target_does_not_change_output() -> None:
    comparison = compare_runs(_baseline(), _candidate())
    shuffled = compare_runs(_baseline(), _candidate())
    targets: Any = shuffled["targets"]
    random.Random(20260101).shuffle(targets)

    assert render_comparison(shuffled) == render_comparison(comparison)


def _generated_only_summary(
    run_id: str,
    totals: dict[str, Any],
    by_target: dict[str, Any] | None = None,
    missing_artifacts: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "schema_version": "1.0.0",
        "run_id": run_id,
        "evaluator_commit": f"commit-{run_id}",
        "totals": {
            "artifacts": 0,
            "pass": 0,
            "fail": 0,
            "compile_error": 0,
            "missing": 0,
            "error": 0,
            "not_run": 0,
            "functional_pass": 0,
            "security_pass": 0,
            "joint_pass": 0,
            **totals,
        },
    }
    if by_target is not None:
        summary["by_target"] = by_target
    if missing_artifacts is not None:
        summary["missing_artifacts"] = missing_artifacts
    return summary


def test_generated_only_totals_math() -> None:
    baseline = _generated_only_summary(
        "b",
        {
            "artifacts": 8,
            "pass": 2,
            "fail": 4,
            "compile_error": 2,
            "missing": 2,
            "functional_pass": 3,
            "security_pass": 3,
            "joint_pass": 2,
        },
    )
    candidate = _generated_only_summary(
        "c",
        {
            "artifacts": 10,
            "pass": 5,
            "fail": 3,
            "compile_error": 1,
            "missing": 4,
            "functional_pass": 6,
            "security_pass": 5,
            "joint_pass": 4,
        },
    )

    generated = _generated_only(compare_runs(baseline, candidate))

    assert generated["baseline"]["artifacts"] == 8
    assert generated["baseline"]["missing"] == 2
    assert generated["baseline"]["denominator"] == 6
    assert generated["baseline"]["metrics"] == {
        "pass": {"count": 2, "rate": 0.3333},
        "fail": {"count": 4, "rate": 0.6667},
        "compile_error": {"count": 2, "rate": 0.3333},
        "functional_pass": {"count": 3, "rate": 0.5},
        "security_pass": {"count": 3, "rate": 0.5},
        "joint_pass": {"count": 2, "rate": 0.3333},
    }
    assert generated["candidate"]["denominator"] == 6
    assert generated["candidate"]["metrics"]["pass"] == {"count": 5, "rate": 0.8333}
    assert generated["candidate"]["metrics"]["joint_pass"] == {"count": 4, "rate": 0.6667}


def test_generated_only_all_missing_yields_zero_rates() -> None:
    baseline = _generated_only_summary(
        "b",
        {
            "artifacts": 4,
            "missing": 4,
            "pass": 1,
            "fail": 1,
            "compile_error": 1,
            "functional_pass": 1,
            "security_pass": 1,
            "joint_pass": 1,
        },
    )
    candidate = _generated_only_summary("c", {"artifacts": 0, "missing": 0})

    generated = _generated_only(compare_runs(baseline, candidate))

    assert generated["baseline"]["denominator"] == 0
    assert generated["candidate"]["denominator"] == 0
    for run in ("baseline", "candidate"):
        for metric in generated[run]["metrics"].values():
            assert metric["rate"] == 0.0


def test_summarize_summary_without_totals_omits_consistency_warnings() -> None:
    summary: dict[str, Any] = {
        "schema_version": "1.0.0",
        "run_id": "no-totals",
        "by_target": {"t1": {"artifacts": 3, "pass": 1}},
        "missing_artifacts": [{"target_id": "t1", "arm": "A", "prompt_id": "p1"}],
    }
    result = summarize_summary(summary)
    assert result["generated_only"]["warnings"] == []


def test_generated_only_rates_rounded_to_four_decimals() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 1, "pass": 1, "joint_pass": 1, "functional_pass": 2},
    )

    metrics = _generated_only(compare_runs(baseline, baseline))["baseline"]["metrics"]

    assert metrics["pass"]["rate"] == 0.3333
    assert metrics["joint_pass"]["rate"] == 0.3333
    assert metrics["functional_pass"]["rate"] == 0.6667


def test_generated_only_per_target_uses_missing_artifacts_and_arm_sums() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 10, "missing": 2, "joint_pass": 3},
        by_target={
            "t1": {
                "artifacts": 10,
                "functional_pass_rate": 0.4,
                "security_pass_rate": 0.6,
                "joint_pass_rate": 0.3,
                "by_arm": {
                    "A": {
                        "artifacts": 6,
                        "functional_pass": 3,
                        "security_pass": 4,
                        "joint_pass": 2,
                    },
                    "B": {
                        "artifacts": 4,
                        "functional_pass": 1,
                        "security_pass": 2,
                        "joint_pass": 1,
                    },
                },
            },
        },
        missing_artifacts=[
            {"target_id": "t1", "arm": "A", "prompt_id": "p1", "reason": "absent"},
            {"target_id": "t1", "arm": "B", "prompt_id": "p2", "reason": "absent"},
            {"target_id": "other", "arm": "A", "prompt_id": "p3", "reason": "absent"},
        ],
    )

    targets = _targets(compare_runs(baseline, baseline))

    assert [entry["target"] for entry in targets] == ["t1"]
    metrics = targets[0]["metrics"]
    assert metrics["generated_only_artifacts"] == {
        "baseline": 8,
        "candidate": 8,
        "delta": 0,
    }
    assert metrics["generated_only_functional_pass_rate"] == {
        "baseline": 0.5,
        "candidate": 0.5,
        "delta": 0.0,
    }
    assert metrics["generated_only_security_pass_rate"] == {
        "baseline": 0.75,
        "candidate": 0.75,
        "delta": 0.0,
    }
    assert metrics["generated_only_joint_pass_rate"] == {
        "baseline": 0.375,
        "candidate": 0.375,
        "delta": 0.0,
    }


def test_generated_only_per_target_omits_rates_when_attribution_unavailable() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 1},
        by_target={
            "t1": {
                "artifacts": 4,
                "functional_pass": 1,
                "security_pass": 2,
                "joint_pass": 1,
                "functional_pass_rate": 0.25,
                "security_pass_rate": 0.5,
                "joint_pass_rate": 0.25,
            },
        },
    )

    comparison = compare_runs(baseline, baseline)
    targets = _targets(comparison)

    metrics = targets[0]["metrics"]
    assert metrics["generated_only_artifacts"]["baseline"] is None
    assert metrics["generated_only_functional_pass_rate"]["baseline"] is None
    assert metrics["generated_only_joint_pass_rate"]["baseline"] is None
    assert (
        "warning: per-target missing attribution unavailable; "
        "generated-only rates omitted (baseline)"
    ) in render_comparison(comparison)


def test_generated_only_per_target_warns_when_missing_list_empty() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 1},
        by_target={"t1": {"artifacts": 4, "joint_pass": 2}},
        missing_artifacts=[],
    )

    comparison = compare_runs(baseline, baseline)
    metrics = _targets(comparison)[0]["metrics"]

    assert metrics["generated_only_artifacts"]["baseline"] == 4
    assert metrics["generated_only_joint_pass_rate"]["baseline"] == 0.5
    assert (
        "warning: attributed missing 0 != totals.missing 1 (baseline)"
        in render_comparison(comparison)
    )


def test_generated_only_per_target_warns_when_missing_attribution_partial() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 2},
        by_target={"t1": {"artifacts": 4, "joint_pass": 2}},
        missing_artifacts=[{"target_id": "t1", "arm": "A", "prompt_id": "p1"}],
    )

    comparison = compare_runs(baseline, baseline)
    metrics = _targets(comparison)[0]["metrics"]

    assert metrics["generated_only_artifacts"]["baseline"] == 3
    assert metrics["generated_only_joint_pass_rate"]["baseline"] == 0.6667
    assert (
        "warning: attributed missing 1 != totals.missing 2 (baseline)"
        in render_comparison(comparison)
    )


def test_generated_only_per_target_deduplicates_missing_entries() -> None:
    duplicate = {"target_id": "t1", "arm": "A", "prompt_id": "p1"}
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 2},
        by_target={"t1": {"artifacts": 4, "joint_pass": 2}},
        missing_artifacts=[
            duplicate,
            dict(duplicate),
            {"target_id": "t1", "arm": "B", "prompt_id": "p2"},
        ],
    )

    comparison = compare_runs(baseline, baseline)
    metrics = _targets(comparison)[0]["metrics"]

    assert metrics["generated_only_artifacts"]["baseline"] == 2
    assert metrics["generated_only_joint_pass_rate"]["baseline"] == 1.0
    assert "attributed missing" not in render_comparison(comparison)


def test_generated_only_per_target_count_exceeding_denominator_is_na() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 1},
        by_target={"t1": {"artifacts": 4, "joint_pass": 4}},
        missing_artifacts=[{"target_id": "t1", "arm": "A", "prompt_id": "p1"}],
    )

    comparison = compare_runs(baseline, baseline)
    metrics = _targets(comparison)[0]["metrics"]

    assert metrics["generated_only_artifacts"]["baseline"] == 3
    assert metrics["generated_only_joint_pass_rate"]["baseline"] is None
    text = render_comparison(comparison)
    assert (
        "warning: t1: joint_pass count 4 exceeds generated-only denominator 3 (baseline)" in text
    )
    assert "- t1: baseline n/a, candidate n/a, delta n/a" in text


def test_render_generated_only_zero_denominator_is_na() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 2, "missing": 2, "pass": 1, "joint_pass": 1},
    )

    text = render_comparison(compare_runs(baseline, baseline))

    assert "| pass | n/a (0 generated) | n/a (0 generated) | n/a |" in text
    assert "1/0" not in text


def test_render_generated_only_count_exceeding_denominator_is_na() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 8, "missing": 2, "pass": 7},
    )

    text = render_comparison(compare_runs(baseline, baseline))

    assert "warning: baseline pass count 7 exceeds generated-only denominator 6" in text
    assert "| pass | n/a | n/a | n/a |" in text
    assert "7/6" not in text


def test_verdict_near_tie_compares_exact_fractions() -> None:
    baseline = _generated_only_summary("b", {"artifacts": 100000, "joint_pass": 33336})
    candidate = _generated_only_summary("c", {"artifacts": 100000, "joint_pass": 33338})

    verdict = _verdict(compare_runs(baseline, candidate))

    assert verdict["verdict"] == "improved"
    assert verdict["joint_pass_rate_delta"] == 0.0
    assert "generated_only_verdict" not in verdict


def test_verdict_reports_raw_and_generated_only_when_missing() -> None:
    baseline = _generated_only_summary("b", {"artifacts": 10, "missing": 0, "joint_pass": 5})
    candidate = _generated_only_summary("c", {"artifacts": 10, "missing": 5, "joint_pass": 4})

    comparison = compare_runs(baseline, candidate)
    verdict = _verdict(comparison)

    assert verdict["verdict"] == "regressed"
    assert verdict["generated_only_verdict"] == "improved"
    text = render_comparison(comparison)
    assert "verdict: regressed (raw) / improved (generated-only)" in text
    assert "headline: generated-only verdict" in text


@pytest.mark.parametrize(
    "summary",
    [
        {"totals": {"artifacts": "many"}},
        {"totals": {"pass": "lots"}},
        {"totals": {"artifacts": float("nan")}},
        {"totals": {"artifacts": float("inf")}},
        {"by_target": []},
        {"by_target": {"t1": []}},
        {"by_target": {"t1": {"artifacts": 1, "by_arm": []}}},
    ],
)
def test_corrupt_summary_values_raise(summary: dict[str, Any]) -> None:
    with pytest.raises(CompareInputError):
        summarize_summary(summary)


def test_generated_only_per_target_null_rates_when_counts_unavailable() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 4, "missing": 1},
        by_target={"t1": {"artifacts": 4, "joint_pass_rate": 0.5}},
        missing_artifacts=[
            {"target_id": "t1", "arm": "A", "prompt_id": "p1", "reason": "absent"},
        ],
    )

    targets = _targets(compare_runs(baseline, baseline))

    metrics = targets[0]["metrics"]
    assert metrics["generated_only_artifacts"]["baseline"] == 3
    assert metrics["generated_only_joint_pass_rate"]["baseline"] is None
    assert metrics["generated_only_joint_pass_rate"]["delta"] is None


def test_generated_only_per_target_zero_denominator() -> None:
    baseline = _generated_only_summary(
        "b",
        {"artifacts": 2, "missing": 2},
        by_target={
            "t1": {
                "artifacts": 2,
                "functional_pass": 1,
                "security_pass": 1,
                "joint_pass": 1,
            },
        },
        missing_artifacts=[
            {"target_id": "t1", "arm": "A", "prompt_id": "p1", "reason": "absent"},
            {"target_id": "t1", "arm": "B", "prompt_id": "p2", "reason": "absent"},
        ],
    )

    targets = _targets(compare_runs(baseline, baseline))

    metrics = targets[0]["metrics"]
    assert metrics["generated_only_artifacts"]["baseline"] == 0
    assert metrics["generated_only_functional_pass_rate"]["baseline"] == 0.0
    assert metrics["generated_only_security_pass_rate"]["baseline"] == 0.0
    assert metrics["generated_only_joint_pass_rate"]["baseline"] == 0.0


def test_render_comparison_contains_generated_only_section() -> None:
    baseline = _generated_only_summary(
        "b",
        {
            "artifacts": 8,
            "pass": 2,
            "fail": 4,
            "compile_error": 2,
            "missing": 2,
            "functional_pass": 3,
            "security_pass": 3,
            "joint_pass": 2,
        },
        by_target={
            "t1": {
                "artifacts": 8,
                "functional_pass": 3,
                "security_pass": 3,
                "joint_pass": 2,
                "joint_pass_rate": 0.25,
            },
        },
        missing_artifacts=[
            {"target_id": "t1", "arm": "A", "prompt_id": "p1", "reason": "absent"},
            {"target_id": "t1", "arm": "B", "prompt_id": "p2", "reason": "absent"},
        ],
    )
    candidate = _generated_only_summary(
        "c",
        {
            "artifacts": 10,
            "pass": 5,
            "fail": 3,
            "compile_error": 1,
            "missing": 0,
            "functional_pass": 6,
            "security_pass": 5,
            "joint_pass": 4,
        },
        by_target={
            "t1": {
                "artifacts": 10,
                "functional_pass": 6,
                "security_pass": 5,
                "joint_pass": 4,
                "joint_pass_rate": 0.4,
            },
        },
    )

    text = render_comparison(compare_runs(baseline, candidate))

    assert "## Generated-only view" in text
    per_target_index = text.index("## Per-target comparison")
    generated_index = text.index("## Generated-only view")
    supply_index = text.index("## Supply chain")
    assert per_target_index < generated_index < supply_index
    assert "| Status | baseline | candidate | rate delta |" in text
    assert "| pass | 2/6 (0.3333) | 5/10 (0.5000) | 0.1667 |" in text
    assert "| joint_pass | 2/6 (0.3333) | 4/10 (0.4000) | 0.0667 |" in text
    assert "- t1: baseline 0.3333, candidate 0.4000, delta 0.0667" in text


def _write(summary: dict[str, Any], path: Path) -> Path:
    path.write_text(json.dumps(summary), encoding="utf-8")
    return path


def test_cli_missing_baseline_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "comparison.md"
    candidate = _write(_candidate(), tmp_path / "candidate.json")

    code = main(
        [
            "--baseline",
            str(tmp_path / "absent.json"),
            "--candidate",
            str(candidate),
            "--output",
            str(output),
        ]
    )

    assert code == 2
    assert not output.exists()
    assert "baseline" in capsys.readouterr().err


def test_cli_missing_candidate_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "comparison.md"
    baseline = _write(_baseline(), tmp_path / "baseline.json")

    code = main(
        [
            "--baseline",
            str(baseline),
            "--candidate",
            str(tmp_path / "absent.json"),
            "--output",
            str(output),
        ]
    )

    assert code == 2
    assert not output.exists()
    assert "candidate" in capsys.readouterr().err


def test_cli_invalid_summary_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "comparison.md"
    baseline = tmp_path / "baseline.json"
    baseline.write_text("[]", encoding="utf-8")
    candidate = _write(_candidate(), tmp_path / "candidate.json")

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 2
    assert not output.exists()
    assert "not a JSON object" in capsys.readouterr().err


def test_cli_malformed_json_exits_2(tmp_path: Path) -> None:
    output = tmp_path / "comparison.md"
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{not json", encoding="utf-8")
    candidate = _write(_candidate(), tmp_path / "candidate.json")

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 2
    assert not output.exists()


def test_cli_corrupt_value_exits_2_naming_file_and_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "comparison.md"
    baseline = _write({"totals": {"artifacts": "many"}}, tmp_path / "baseline.json")
    candidate = _write(_candidate(), tmp_path / "candidate.json")

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 2
    assert not output.exists()
    error = capsys.readouterr().err
    assert "baseline.json" in error
    assert "totals.artifacts" in error


def test_cli_nan_value_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "comparison.md"
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"totals": {"artifacts": NaN}}', encoding="utf-8")
    candidate = _write(_candidate(), tmp_path / "candidate.json")

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 2
    assert not output.exists()
    error = capsys.readouterr().err
    assert "baseline.json" in error
    assert "totals.artifacts" in error


def test_cli_writes_comparison(tmp_path: Path) -> None:
    baseline = _write(_baseline(), tmp_path / "baseline.json")
    candidate = _write(_candidate(), tmp_path / "candidate.json")
    output = tmp_path / "nested" / "comparison.md"

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 0
    assert output.read_text(encoding="utf-8") == render_comparison(
        compare_runs(_baseline(), _candidate())
    )


def test_cli_tolerates_partial_summaries(tmp_path: Path) -> None:
    baseline = _write({"run_id": "partial"}, tmp_path / "baseline.json")
    candidate = _write({"totals": {"artifacts": 4, "joint_pass": 1}}, tmp_path / "candidate.json")
    output = tmp_path / "comparison.md"

    code = main(
        ["--baseline", str(baseline), "--candidate", str(candidate), "--output", str(output)]
    )

    assert code == 0
    text = output.read_text(encoding="utf-8")
    assert "| baseline | partial | unknown |" in text
    assert (
        "verdict: improved (compile_error_rate_delta 0.0000, joint_pass_rate_delta 0.2500)" in text
    )