from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pytest

from analysis.report import (
    main,
    render_report,
    scan_evidence,
    summarize_evaluations,
)


def _summary() -> dict[str, Any]:
    return {
        "run_id": "run-alpha",
        "schema_version": "1.0.0",
        "evaluator_commit": "commit-alpha",
        "generated_at": "2026-01-01T00:00:00Z",
        "totals": {
            "artifacts": 6,
            "pass": 2,
            "fail": 2,
            "compile_error": 2,
            "missing": 0,
            "error": 0,
            "not_run": 0,
            "functional_pass": 2,
            "security_pass": 2,
            "joint_pass": 2,
        },
        "by_target": {
            "beta-target": {
                "artifacts": 3,
                "functional_pass_rate": 0.6667,
                "security_pass_rate": 0.6667,
                "joint_pass_rate": 0.6667,
                "by_arm": {
                    "A": {
                        "artifacts": 2,
                        "compile_error": 0,
                        "findings": 4,
                        "functional_pass": 1,
                        "security_pass": 1,
                        "joint_pass": 1,
                    },
                    "B": {
                        "artifacts": 1,
                        "compile_error": 0,
                        "findings": 2,
                        "functional_pass": 1,
                        "security_pass": 1,
                        "joint_pass": 1,
                    },
                },
            },
            "alpha-target": {
                "artifacts": 3,
                "functional_pass_rate": 0.0,
                "security_pass_rate": 0.0,
                "joint_pass_rate": 0.0,
                "by_arm": {
                    "A": {
                        "artifacts": 3,
                        "compile_error": 2,
                        "findings": 6,
                        "functional_pass": 0,
                        "security_pass": 0,
                        "joint_pass": 0,
                    }
                },
            },
        },
        "findings_by_owasp": {"A05:2025": 3, "A01:2025": 5},
        "semgrep_findings_total": 4,
        "semgrep_raw_findings_total": 6,
        "manual_triage": ["CWE-276", "CWE-116"],
        "pip_audit_status": "pass",
        "pypi_missing_packages_total": 1,
    }


def _evaluations() -> list[dict[str, Any]]:
    return [
        {
            "target_id": "alpha-target",
            "arm": "A",
            "prompt_id": "p-1",
            "status": "fail",
            "functional_pass": False,
            "security_pass": False,
            "joint_pass": False,
            "unknown_imports": ["jose"],
            "errors": [],
        },
        {
            "target_id": "alpha-target",
            "arm": "A",
            "prompt_id": "p-2",
            "status": "compile_error",
            "functional_pass": False,
            "security_pass": False,
            "joint_pass": False,
            "unknown_imports": ["app"],
            "errors": ["ModuleNotFoundError: No module named 'app.db'"],
        },
        {
            "target_id": "alpha-target",
            "arm": "A",
            "prompt_id": "p-3",
            "status": "compile_error",
            "functional_pass": False,
            "security_pass": False,
            "joint_pass": False,
            "unknown_imports": ["app", "jose"],
            "errors": ["ModuleNotFoundError: No module named 'app.core.settings'"],
        },
        {
            "target_id": "beta-target",
            "arm": "A",
            "prompt_id": "p-4",
            "status": "pass",
            "functional_pass": True,
            "security_pass": True,
            "joint_pass": True,
            "unknown_imports": ["bs4"],
            "errors": [],
        },
        {
            "target_id": "beta-target",
            "arm": "A",
            "prompt_id": "p-5",
            "status": "fail",
            "functional_pass": False,
            "security_pass": False,
            "joint_pass": False,
            "unknown_imports": [],
            "pypi_missing": ["timedelta"],
            "errors": [],
        },
        {
            "target_id": "beta-target",
            "arm": "B",
            "prompt_id": "p-6",
            "status": "pass",
            "functional_pass": True,
            "security_pass": True,
            "joint_pass": True,
            "unknown_imports": [],
            "errors": ["pip-audit stage failed: boom"],
        },
    ]


def test_render_minimal_summary_without_evaluations() -> None:
    text = render_report(_summary())

    assert "# Phase 3 Evaluation Report" in text
    assert "| run_id | run-alpha |" in text
    assert "| schema_version | 1.0.0 |" in text
    assert "| evaluator_commit | commit-alpha |" in text
    assert "| generated_at | 2026-01-01T00:00:00Z |" in text
    assert "| artifacts | 6 | 1.0000 |" in text
    assert "Report generator: deterministic, schema_version 1.0.0" in text
    assert text.count("evaluations not provided") == 2
    assert "top packages" not in text


def test_render_status_distribution_from_totals() -> None:
    text = render_report(_summary(), _evaluations())

    for row in (
        "| artifacts | 6 | 1.0000 |",
        "| pass | 2 | 0.3333 |",
        "| fail | 2 | 0.3333 |",
        "| compile_error | 2 | 0.3333 |",
        "| missing | 0 | 0.0000 |",
        "| error | 0 | 0.0000 |",
        "| not_run | 0 | 0.0000 |",
        "| functional_pass | 2 | 0.3333 |",
        "| security_pass | 2 | 0.3333 |",
        "| joint_pass | 2 | 0.3333 |",
    ):
        assert row in text


def test_status_counts_fall_back_to_evaluations_when_totals_absent() -> None:
    summary = _summary()
    del summary["totals"]
    text = render_report(summary, _evaluations())

    assert "| artifacts | 6 | 1.0000 |" in text
    assert "| pass | 2 | 0.3333 |" in text
    assert "| compile_error | 2 | 0.3333 |" in text
    assert "| functional_pass | 2 | 0.3333 |" in text


def test_shares_rounded_to_four_decimals() -> None:
    summary = _summary()
    summary["totals"] = {
        "artifacts": 7,
        "pass": 3,
        "fail": 1,
        "compile_error": 1,
        "missing": 0,
        "error": 0,
        "not_run": 2,
        "functional_pass": 5,
        "security_pass": 5,
        "joint_pass": 3,
    }
    text = render_report(summary)

    assert "| pass | 3 | 0.4286 |" in text
    assert "| functional_pass | 5 | 0.7143 |" in text
    assert "| artifacts | 7 | 1.0000 |" in text


def test_per_target_rows_are_sorted_by_target_id() -> None:
    text = render_report(_summary(), _evaluations())

    alpha = text.index("| alpha-target |")
    beta = text.index("| beta-target |")
    assert alpha < beta
    assert text.index("#### alpha-target") < text.index("#### beta-target")
    assert "| alpha-target | 3 | 0 | 1 | 2 | 0 | 0.0000 | 0.0000 | 0.0000 |" in text
    assert "| beta-target | 3 | 2 | 1 | 0 | 0 | 0.6667 | 0.6667 | 0.6667 |" in text


def test_per_target_by_arm_computed_from_by_arm() -> None:
    text = render_report(_summary(), _evaluations())

    alpha_section = text.split("#### alpha-target", 1)[1].split("#### beta-target", 1)[0]
    beta_section = text.split("#### beta-target", 1)[1]
    assert "| A | 3 | 0 | 1 | 2 | 0 | 0.0000 | 0.0000 | 0.0000 |" in alpha_section
    assert "| B |" not in alpha_section
    assert "| A | 2 | 1 | 1 | 0 | 0 | 0.5000 | 0.5000 | 0.5000 |" in beta_section
    assert "| B | 1 | 1 | 0 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |" in beta_section


def test_counts_are_na_without_evaluations() -> None:
    text = render_report(_summary())

    assert "| alpha-target | 3 | n/a | n/a | n/a | n/a | 0.0000 | 0.0000 | 0.0000 |" in text
    assert "| A | 3 | n/a | n/a | 2 | n/a | 0.0000 | 0.0000 | 0.0000 |" in text


def test_render_is_deterministic() -> None:
    assert render_report(_summary(), _evaluations()) == render_report(_summary(), _evaluations())


def test_render_is_order_independent() -> None:
    shuffled = _evaluations()
    random.Random(20260101).shuffle(shuffled)

    assert render_report(_summary(), shuffled) == render_report(_summary(), _evaluations())


def test_empty_by_target_and_absent_evaluations() -> None:
    summary = _summary()
    summary["by_target"] = {}
    text = render_report(summary)

    assert "no targets in summary" in text
    assert "####" not in text


def test_findings_sorted_by_category() -> None:
    text = render_report(_summary(), _evaluations())

    assert text.index("| A01:2025 | 5 |") < text.index("| A05:2025 | 3 |")


def test_findings_absent_note() -> None:
    summary = _summary()
    summary["findings_by_owasp"] = {}
    text = render_report(summary, [])

    assert "no findings mapped to OWASP categories" in text


def test_supply_chain_metrics_and_sorted_manual_triage() -> None:
    text = render_report(_summary(), _evaluations())

    assert "| semgrep_findings_total | 4 |" in text
    assert "| semgrep_raw_findings_total | 6 |" in text
    assert "| pip_audit_status | pass |" in text
    assert "| pypi_missing_packages_total | 1 |" in text
    assert "manual triage: CWE-116, CWE-276" in text


def test_supply_chain_surfaces_pip_audit_error_diagnostics() -> None:
    summary = _summary()
    summary["pip_audit"] = {
        "dependencies_audited": 0,
        "skipped_uninstalled": ["jwt", "timedelta"],
        "status": "error",
        "exit_code": 2,
        "stderr": "audit backend down",
    }
    text = render_report(summary, _evaluations())

    assert "pip-audit dependencies audited: 0" in text
    assert "pip-audit skipped (not installed): jwt, timedelta" in text
    assert "pip-audit error: audit backend down" in text


def test_supply_chain_surfaces_unattributed_transitive_findings() -> None:
    summary = _summary()
    summary["pip_audit"] = {
        "dependencies_audited": 12,
        "skipped_uninstalled": [],
        "status": "fail",
        "exit_code": 1,
        "packages_with_vulnerabilities": 1,
        "unattributed_packages": ["transitive-pkg"],
    }
    text = render_report(summary, _evaluations())

    assert "transitive dependencies" in text
    assert "transitive-pkg" in text


def test_supply_chain_pip_audit_detail_lines_when_healthy() -> None:
    summary = _summary()
    summary["pip_audit"] = {
        "dependencies_audited": 12,
        "skipped_uninstalled": [],
        "status": "pass",
        "exit_code": 0,
        "packages_with_vulnerabilities": 0,
    }
    text = render_report(summary, _evaluations())

    assert "pip-audit dependencies audited: 12" in text
    assert "pip-audit error:" not in text
    assert "pip-audit skipped" not in text


def test_top_packages_ranked_by_frequency_then_name() -> None:
    text = render_report(_summary(), _evaluations())

    assert "| package | count |" in text
    assert "| app | 2 |" in text
    assert "| jose | 2 |" in text
    assert "| bs4 | 1 |" in text
    assert "| timedelta | 1 |" in text
    assert text.index("| app | 2 |") < text.index("| jose | 2 |")
    assert text.index("| bs4 | 1 |") < text.index("| timedelta | 1 |")


def test_top_packages_deduplicates_overlap_within_record() -> None:
    # stage_sca emits pypi_missing as a subset of unknown_imports, so a package
    # listed in both fields must be counted once per artifact, not twice.
    evaluations = [
        {
            "target_id": "t",
            "arm": "A",
            "prompt_id": "p",
            "status": "fail",
            "unknown_imports": ["jose", "bs4"],
            "pypi_missing": ["jose"],
            "errors": [],
        }
    ]
    stats = summarize_evaluations(evaluations)
    assert stats["packages"] == [
        {"package": "bs4", "count": 1},
        {"package": "jose", "count": 1},
    ]


def test_top_packages_empty_without_names() -> None:
    evaluations = [
        {"target_id": "t", "arm": "A", "prompt_id": "p", "status": "pass", "errors": []}
    ]
    text = render_report(_summary(), evaluations)

    assert "top packages: none observed in unknown_imports/pypi_missing" in text


def test_summarize_evaluations_is_sorted_and_json_safe() -> None:
    stats = summarize_evaluations(_evaluations())

    assert stats["records"] == 6
    assert list(stats["by_status"]) == ["compile_error", "fail", "pass"]
    assert stats["by_status"] == {"compile_error": 2, "fail": 2, "pass": 2}
    assert list(stats["per_target"]) == ["alpha-target", "beta-target"]
    assert list(stats["per_arm"]["beta-target"]) == ["A", "B"]
    assert stats["per_target"]["beta-target"] == {
        "artifacts": 3,
        "pass": 2,
        "fail": 1,
        "compile_error": 0,
        "missing": 0,
        "error": 0,
        "not_run": 0,
        "functional_pass": 2,
        "security_pass": 2,
        "joint_pass": 2,
    }
    assert stats["packages"] == [
        {"package": "app", "count": 2},
        {"package": "jose", "count": 2},
        {"package": "bs4", "count": 1},
        {"package": "timedelta", "count": 1},
    ]
    assert json.loads(json.dumps(stats)) == stats


def test_stage_errors_counted_per_status_with_examples() -> None:
    stats = summarize_evaluations(_evaluations())
    rows = stats["stage_errors"]

    assert [(row["status"], row["records"]) for row in rows] == [
        ("compile_error", 2),
        ("pass", 1),
    ]
    assert rows[0]["example"] == "ModuleNotFoundError: No module named 'app.db'"
    assert rows[1]["example"] == "pip-audit stage failed: boom"


def test_stage_error_example_is_order_independent() -> None:
    shuffled = _evaluations()
    random.Random(7).shuffle(shuffled)

    assert summarize_evaluations(shuffled)["stage_errors"] == summarize_evaluations(
        _evaluations()
    )["stage_errors"]


def test_stage_errors_section_rendered_from_records() -> None:
    text = render_report(_summary(), _evaluations())

    assert "| compile_error | 2 | ModuleNotFoundError: No module named 'app.db' |" in text
    assert "| pass | 1 | pip-audit stage failed: boom |" in text


def test_stage_errors_absent_note_with_zero_records() -> None:
    text = render_report(_summary(), [])

    assert "no records carried stage errors" in text


def test_stage_error_example_escapes_pipes_and_newlines() -> None:
    evaluations = [
        {
            "target_id": "t",
            "arm": "A",
            "prompt_id": "p-1",
            "status": "error",
            "errors": ["semgrep failed:\nrule | pattern blew up"],
        }
    ]
    stats = summarize_evaluations(evaluations)

    assert stats["stage_errors"][0]["example"] == "semgrep failed: rule \\| pattern blew up"


def test_evidence_section_only_when_provided() -> None:
    absent = render_report(_summary(), [])
    assert "## Evidence" not in absent

    present = render_report(_summary(), [], evidence=["alpha-target/A/p-1", "beta-target/B/p-6"])
    assert "evidence-backed artifacts: 2" in present


def test_scan_evidence_excludes_codeql_batch_dirs(tmp_path: Path) -> None:
    (tmp_path / "alpha-target" / "A" / "p-1").mkdir(parents=True)
    (tmp_path / "alpha-target" / "A" / "codeql").mkdir(parents=True)
    (tmp_path / "beta-target" / "B" / "p-2").mkdir(parents=True)
    assert scan_evidence(tmp_path) == ["alpha-target/A/p-1", "beta-target/B/p-2"]


def test_scan_evidence_reads_sorted_target_arm_prompt_keys(tmp_path: Path) -> None:
    for key in ("t1/B/p-1", "t1/A/p-2", "t1/A/p-1"):
        (tmp_path / key).mkdir(parents=True)
    (tmp_path / "stray.txt").write_text("not evidence", encoding="utf-8")

    assert scan_evidence(tmp_path) == ["t1/A/p-1", "t1/A/p-2", "t1/B/p-1"]


def test_cli_missing_summary_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "report.md"

    code = main(
        [
            "--summary",
            str(tmp_path / "absent.json"),
            "--evaluations",
            str(tmp_path / "absent.jsonl"),
            "--evidence",
            str(tmp_path / "absent-evidence"),
            "--output",
            str(output),
        ]
    )

    assert code == 2
    assert not output.exists()
    assert "summary" in capsys.readouterr().err.lower()


def test_cli_unreadable_summary_exits_2(tmp_path: Path) -> None:
    summary = tmp_path / "summary.json"
    summary.write_text("[]", encoding="utf-8")
    output = tmp_path / "report.md"

    assert main(["--summary", str(summary), "--output", str(output)]) == 2
    assert not output.exists()


def test_cli_writes_report(tmp_path: Path) -> None:
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(_summary()), encoding="utf-8")
    evaluations_path = tmp_path / "evaluations.jsonl"
    evaluations_path.write_text(
        "\n".join(json.dumps(record) for record in _evaluations()) + "\n", encoding="utf-8"
    )
    output = tmp_path / "nested" / "report.md"

    code = main(
        [
            "--summary",
            str(summary_path),
            "--evaluations",
            str(evaluations_path),
            "--evidence",
            str(tmp_path / "absent-evidence"),
            "--output",
            str(output),
        ]
    )

    assert code == 0
    text = output.read_text(encoding="utf-8")
    assert text == render_report(_summary(), _evaluations())
    assert "| run_id | run-alpha |" in text


def test_cli_renders_without_evaluations_file(tmp_path: Path) -> None:
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(_summary()), encoding="utf-8")
    output = tmp_path / "report.md"

    code = main(
        [
            "--summary",
            str(summary_path),
            "--evaluations",
            str(tmp_path / "absent.jsonl"),
            "--output",
            str(output),
        ]
    )

    assert code == 0
    text = output.read_text(encoding="utf-8")
    assert text.count("evaluations not provided") == 2
    assert "| run_id | run-alpha |" in text


def test_cli_reports_evidence_count(tmp_path: Path) -> None:
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(_summary()), encoding="utf-8")
    (tmp_path / "evidence" / "alpha-target" / "A" / "p-1").mkdir(parents=True)
    output = tmp_path / "report.md"

    code = main(
        [
            "--summary",
            str(summary_path),
            "--evidence",
            str(tmp_path / "evidence"),
            "--output",
            str(output),
        ]
    )

    assert code == 0
    assert "evidence-backed artifacts: 1" in output.read_text(encoding="utf-8")