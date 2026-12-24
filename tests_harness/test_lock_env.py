from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pipeline import lock_env

REAL_LOCK = lock_env.ROOT / "versions.lock.json"
DOCKERFILE = lock_env.ROOT / "docker" / "Dockerfile.eval"
DRIFT_WORKFLOW = lock_env.ROOT / ".github" / "workflows" / "versions-drift.yml"
IMAGE_DIGEST = "sha256:" + "a" * 64

CODEQL_PACKS = {
    "steps": [
        {
            "found": {
                "codeql/python-queries": {
                    "1.7.2": {
                        "path": "/root/.codeql/packages/codeql/python-queries/1.7.2",
                        "kind": "library",
                    }
                }
            }
        }
    ]
}

PROBE_VERSIONS = (
    "python=Python 3.12.11\n"
    "semgrep=1.187.0\n"
    "codeql=2.27.6\n"
    "pip_audit=2.8.0\n"
    "ruff=0.6.9\n"
)


@pytest.fixture(autouse=True)
def _protect_real_lock() -> Iterator[None]:
    original = REAL_LOCK.read_bytes()
    yield
    assert REAL_LOCK.read_bytes() == original


def _tmp_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    lock = tmp_path / "versions.lock.json"
    lock.write_text(REAL_LOCK.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(lock_env, "LOCK", lock)
    return lock


def _stub_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    probes = tmp_path / "tool_versions.txt"
    probes.write_text(PROBE_VERSIONS, encoding="utf-8")
    packs = tmp_path / "codeql_packs.json"
    packs.write_text(json.dumps(CODEQL_PACKS), encoding="utf-8")
    monkeypatch.setattr(
        "pipeline.lock_env.subprocess.check_output", _docker_inspect_ok
    )
    return probes, packs


def _docker_inspect_ok(*_args: Any, **_kwargs: Any) -> str:
    return f"{IMAGE_DIGEST}\n"


def test_dockerfile_tool_versions_reproduce_committed_lock(tmp_path: Path) -> None:
    copy = tmp_path / "committed.lock.json"
    copy.write_text(REAL_LOCK.read_text(encoding="utf-8"), encoding="utf-8")
    committed = json.loads(copy.read_text(encoding="utf-8"))["tool_versions"]
    parsed = lock_env._dockerfile_tool_versions(DOCKERFILE)
    assert parsed == committed
    assert set(parsed) == set(lock_env.TOOL_VERSION_MAPPING.values())
    assert json.loads(json.dumps(parsed)) == committed


def test_tool_version_mapping_matches_drift_workflow() -> None:
    text = DRIFT_WORKFLOW.read_text(encoding="utf-8")
    block = re.search(r"mapping = \{(.*?)\}", text, re.DOTALL)
    assert block is not None
    declared = dict(re.findall(r'"([A-Za-z_][\w-]*)":\s*"(\w+)"', block.group(1)))
    assert declared == lock_env.TOOL_VERSION_MAPPING


def test_dockerfile_parser_reads_pins(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM python:3.11-slim\n"
        "ARG CODEQL_VERSION=9.9.9\n"
        "ARG CODEQL_PYTHON_PACK=codeql/python-all@1.2.3\n"
        "RUN pip install --no-cache-dir \\\n"
        "    semgrep==1.2.3 \\\n"
        "    pip-audit==4.5.6\n",
        encoding="utf-8",
    )
    assert lock_env._dockerfile_tool_versions(dockerfile) == {
        "codeql": "9.9.9",
        "codeql_python_pack": "codeql/python-all@1.2.3",
        "python": "3.11",
        "semgrep": "1.2.3",
        "pip_audit": "4.5.6",
    }


def test_post_stamps_image_digest_and_refreshes_tool_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    probes, packs = _stub_inputs(tmp_path, monkeypatch)
    data = lock_env.post(probes, packs)
    assert data["docker_image"] == "ai-sec-eval:latest"
    assert data["image_digest"] == IMAGE_DIGEST
    tools = data["tool_versions"]
    assert isinstance(tools, dict)
    assert set(tools) == set(lock_env.TOOL_VERSION_MAPPING.values())
    assert tools["codeql"] == "2.27.6"
    assert tools["codeql_python_pack"] == "codeql/python-queries@1.7.2"
    assert tools["python"] == "3.12"
    assert tools["semgrep"] == "1.187.0"
    assert tools["pip_audit"] == "2.8.0"
    probed = data["image_tool_versions"]
    assert isinstance(probed, dict)
    assert probed["ruff"] == "0.6.9"
    assert lock.read_text(encoding="utf-8") == REAL_LOCK.read_text(encoding="utf-8")
    assert "WARNING" not in capsys.readouterr().err


def test_post_write_is_atomic_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    probes, packs = _stub_inputs(tmp_path, monkeypatch)
    assert lock_env.main(["lock_env.py", "post", str(probes), str(packs)]) == 0
    written = json.loads(lock.read_text(encoding="utf-8"))
    assert written["image_digest"] == IMAGE_DIGEST
    assert written["tool_versions"]["codeql"] == "2.27.6"
    assert written["codeql_packs"]["codeql/python-queries"]["version"] == "1.7.2"
    assert written["semgrep_rules_count"] == 6
    assert not list(tmp_path.glob("*.tmp"))


def test_post_preserves_recorded_digest_when_probe_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    recorded = "sha256:" + "b" * 64
    seed = json.loads(lock.read_text(encoding="utf-8"))
    seed["image_digest"] = recorded
    lock.write_text(json.dumps(seed), encoding="utf-8")
    probes, packs = _stub_inputs(tmp_path, monkeypatch)

    def _missing(*_args: Any, **_kwargs: Any) -> str:
        raise FileNotFoundError("docker")

    monkeypatch.setattr("pipeline.lock_env.subprocess.check_output", _missing)
    data = lock_env.post(probes, packs)
    assert data["image_digest"] == recorded


def test_post_records_unknown_digest_when_nothing_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    seed = json.loads(lock.read_text(encoding="utf-8"))
    seed.pop("image_digest", None)
    lock.write_text(json.dumps(seed), encoding="utf-8")
    probes, packs = _stub_inputs(tmp_path, monkeypatch)

    def _missing(*_args: Any, **_kwargs: Any) -> str:
        raise FileNotFoundError("docker")

    monkeypatch.setattr("pipeline.lock_env.subprocess.check_output", _missing)
    data = lock_env.post(probes, packs)
    assert data["image_digest"] == "unknown"


def test_write_lock_failure_preserves_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    original = lock.read_text(encoding="utf-8")

    def _broken_replace(_self: Path, _target: Any) -> Path:
        raise OSError("simulated disk failure")

    monkeypatch.setattr(Path, "replace", _broken_replace)
    with pytest.raises(OSError):
        lock_env._write_lock({"image_digest": IMAGE_DIGEST})
    assert lock.read_text(encoding="utf-8") == original
    assert not list(tmp_path.glob("*.tmp"))


def test_pre_write_is_atomic_and_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = _tmp_lock(tmp_path, monkeypatch)
    assert lock_env.main(["lock_env.py", "pre"]) == 0
    written = json.loads(lock.read_text(encoding="utf-8"))
    assert written["semgrep_rules_count"] == 6
    assert written["fastapi_custom_rules_sha256"] != "missing"
    assert not list(tmp_path.glob("*.tmp"))


def test_missing_docker_degrades_to_unknown_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _tmp_lock(tmp_path, monkeypatch)

    def _missing(*_args: Any, **_kwargs: Any) -> str:
        raise FileNotFoundError("docker")

    monkeypatch.setattr("pipeline.lock_env.subprocess.check_output", _missing)
    assert lock_env._docker_image_digest() == "unknown"
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "unknown" in captured.err


def test_docker_inspect_failure_degrades_to_unknown_with_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _tmp_lock(tmp_path, monkeypatch)

    def _failed(*_args: Any, **_kwargs: Any) -> str:
        raise subprocess.CalledProcessError(125, ["docker", "inspect"])

    monkeypatch.setattr("pipeline.lock_env.subprocess.check_output", _failed)
    assert lock_env._docker_image_digest() == "unknown"
    captured = capsys.readouterr()
    assert "WARNING" in captured.err


def test_missing_dockerfile_degrades_to_unknown_with_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    absent = tmp_path / "absent.Dockerfile"
    assert lock_env._dockerfile_tool_versions(absent) == {}
    captured = capsys.readouterr()
    assert "WARNING" in captured.err


def test_sha256_normalizes_crlf_to_lf(tmp_path: Path) -> None:
    # M5: .gitattributes checks text out as eol=lf, but a working tree can
    # still carry CRLF; the stamp must be identical so versions.lock.json does
    # not drift between a Windows checkout and the LF CI that generates it.
    lf = tmp_path / "lf.yaml"
    crlf = tmp_path / "crlf.yaml"
    lf.write_bytes(b"a: 1\nb: 2\n")
    crlf.write_bytes(b"a: 1\r\nb: 2\r\n")
    assert lock_env._sha256(crlf) == lock_env._sha256(lf)
    assert lock_env._sha256(lf) == hashlib.sha256(b"a: 1\nb: 2\n").hexdigest()