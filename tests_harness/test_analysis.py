from __future__ import annotations

import json
from pathlib import Path

import pytest

from analysis.compile_error_taxonomy import (
    APP_MODULE,
    IMPORT_SYMBOL,
    OTHER,
    SYNTAX,
    THIRD_PARTY,
    build_taxonomy,
    classify,
)


def test_classify_app_module_hallucination() -> None:
    text = "ModuleNotFoundError: No module named 'app.db'"
    assert classify(text) == (APP_MODULE, "app.db")


def test_classify_app_submodule_hallucination() -> None:
    text = "ModuleNotFoundError: No module named 'app.core.settings'"
    assert classify(text) == (APP_MODULE, "app.core.settings")


def test_classify_third_party_module_missing() -> None:
    text = "ModuleNotFoundError: No module named 'jose'"
    assert classify(text) == (THIRD_PARTY, "jose")


def test_classify_import_symbol_missing() -> None:
    text = (
        "ImportError: cannot import name 'get_current_user' "
        "from 'app.schemas.auth' (/tmp/repo/x)"
    )
    assert classify(text) == (IMPORT_SYMBOL, "get_current_user <- app.schemas.auth")


def test_classify_syntax_error() -> None:
    text = "SyntaxError: 'await' outside async function"
    assert classify(text) == (SYNTAX, "SyntaxError")


def test_classify_other() -> None:
    text = "NameError: name 'get_current_user' is not defined"
    assert classify(text) == (OTHER, "")


def _compile_error_row(target: str = "t", arm: str = "A", prompt: str = "p") -> dict[str, str]:
    return {
        "target_id": target,
        "arm": arm,
        "prompt_id": prompt,
        "status": "compile_error",
    }


def test_build_taxonomy_counts_unclassified_rows(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text(
        json.dumps(_compile_error_row(prompt="p1"))
        + "\n"
        + json.dumps(_compile_error_row(prompt="p2"))
        + "\n",
        encoding="utf-8",
    )
    evidence = tmp_path / "evidence" / "t" / "A" / "p1"
    evidence.mkdir(parents=True)
    (evidence / "junit.xml").write_text(
        '<testsuite><testcase name="test_functional_x" file="test_functional.py">'
        "<error message=\"ModuleNotFoundError: No module named 'app.db'\">trace</error>"
        "</testcase></testsuite>",
        encoding="utf-8",
    )
    report = build_taxonomy(evaluations, tmp_path / "evidence")
    assert report["total_compile_errors"] == 2
    assert report["classified"] == 1
    assert report["unclassified"] == ["t/A/p2"]


def test_build_taxonomy_whitespace_suite_error_is_unclassified(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text(json.dumps(_compile_error_row()) + "\n", encoding="utf-8")
    evidence = tmp_path / "evidence" / "t" / "A" / "p"
    evidence.mkdir(parents=True)
    (evidence / "junit.xml").write_text(
        "<testsuite><error>   </error></testsuite>",
        encoding="utf-8",
    )
    report = build_taxonomy(evaluations, tmp_path / "evidence")
    assert report["total_compile_errors"] == 1
    assert report["classified"] == 0
    assert report["unclassified"] == ["t/A/p"]


def test_taxonomy_cli_reports_missing_evaluations_file(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    import analysis.compile_error_taxonomy as taxonomy

    exit_code = taxonomy.main(
        [
            "--evaluations",
            str(tmp_path / "missing.jsonl"),
            "--evidence-root",
            str(tmp_path / "evidence"),
            "--output",
            str(tmp_path / "out.json"),
        ]
    )
    assert exit_code == 2
    assert "unreadable evaluation input" in capsys.readouterr().err


def test_taxonomy_cli_reports_malformed_record(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    import analysis.compile_error_taxonomy as taxonomy

    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text("{ not json\n", encoding="utf-8")
    exit_code = taxonomy.main(
        [
            "--evaluations",
            str(evaluations),
            "--evidence-root",
            str(tmp_path / "evidence"),
            "--output",
            str(tmp_path / "out.json"),
        ]
    )
    assert exit_code == 2
    assert "malformed JSON" in capsys.readouterr().err


def test_taxonomy_cli_reports_non_object_record(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    import analysis.compile_error_taxonomy as taxonomy

    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text("[1, 2]\n", encoding="utf-8")
    exit_code = taxonomy.main(
        [
            "--evaluations",
            str(evaluations),
            "--evidence-root",
            str(tmp_path / "evidence"),
            "--output",
            str(tmp_path / "out.json"),
        ]
    )
    assert exit_code == 2
    assert "expected a JSON object" in capsys.readouterr().err


def test_build_taxonomy_run_id_from_summary(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text(json.dumps(_compile_error_row()) + "\n", encoding="utf-8")
    summary = tmp_path / "summary.json"
    summary.write_text(json.dumps({"run_id": "run-alpha"}), encoding="utf-8")
    report = build_taxonomy(evaluations, tmp_path / "evidence", summary_path=summary)
    assert report["run_id"] == "run-alpha"


def test_build_taxonomy_run_id_unknown_without_usable_summary(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text(json.dumps(_compile_error_row()) + "\n", encoding="utf-8")
    assert build_taxonomy(evaluations, tmp_path / "evidence")["run_id"] == "unknown"
    broken = tmp_path / "broken.json"
    broken.write_text("{ not json", encoding="utf-8")
    report = build_taxonomy(evaluations, tmp_path / "evidence", summary_path=broken)
    assert report["run_id"] == "unknown"


def test_build_taxonomy_top_details_tie_order_is_stable(tmp_path: Path) -> None:
    rows = []
    for index, detail in enumerate(["zeta", "alpha"]):
        prompt = f"p{index}"
        rows.append(json.dumps(_compile_error_row(prompt=prompt)))
        evidence = tmp_path / "evidence" / "t" / "A" / prompt
        evidence.mkdir(parents=True)
        (evidence / "junit.xml").write_text(
            f'<testsuite><testcase name="test_functional_x" file="test_functional.py">'
            f'<error message="cannot import name \'{detail}\' from \'app.schemas\'">t</error>'
            "</testcase></testsuite>",
            encoding="utf-8",
        )
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text("\n".join(reversed(rows)) + "\n", encoding="utf-8")
    report = build_taxonomy(evaluations, tmp_path / "evidence")
    buckets = report["buckets"]
    assert isinstance(buckets, dict)
    bucket = buckets[IMPORT_SYMBOL]
    assert isinstance(bucket, dict)
    details = bucket["top_details"]
    assert details == [("alpha <- app.schemas", 1), ("zeta <- app.schemas", 1)]


def test_build_taxonomy_defaults_run_id_to_unknown(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text("", encoding="utf-8")
    report = build_taxonomy(evaluations, tmp_path / "evidence")
    assert report["run_id"] == "unknown"


def test_build_taxonomy_reads_run_id_from_summary(tmp_path: Path) -> None:
    evaluations = tmp_path / "evaluations.jsonl"
    evaluations.write_text("", encoding="utf-8")
    summary = tmp_path / "summary.json"
    summary.write_text(json.dumps({"run_id": "run-123"}), encoding="utf-8")
    report = build_taxonomy(evaluations, tmp_path / "evidence", summary)
    assert report["run_id"] == "run-123"


def test_taxonomy_cli_does_not_borrow_repo_summary_for_custom_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import analysis.compile_error_taxonomy as taxonomy

    repo_summary = tmp_path / "repo_summary.json"
    repo_summary.write_text(json.dumps({"run_id": "repo-run"}), encoding="utf-8")
    monkeypatch.setattr(taxonomy, "DEFAULT_SUMMARY", repo_summary)
    monkeypatch.setattr(taxonomy, "DEFAULT_EVALUATIONS", tmp_path / "repo_evals.jsonl")
    monkeypatch.setattr(taxonomy, "DEFAULT_EVIDENCE", tmp_path / "repo_evidence")
    (tmp_path / "repo_evals.jsonl").write_text("", encoding="utf-8")
    (tmp_path / "repo_evidence").mkdir()

    custom_evaluations = tmp_path / "custom.jsonl"
    custom_evaluations.write_text("", encoding="utf-8")
    custom_evidence = tmp_path / "custom_evidence"
    custom_evidence.mkdir()
    output = tmp_path / "out.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "compile_error_taxonomy.py",
            "--evaluations",
            str(custom_evaluations),
            "--evidence-root",
            str(custom_evidence),
            "--output",
            str(output),
        ],
    )
    assert taxonomy.main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["run_id"] == "unknown"
