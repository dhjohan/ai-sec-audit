"""Deterministic versions.lock.json writer for the evaluation environment.

Usage:
  python pipeline/lock_env.py pre
  python pipeline/lock_env.py post <tool_versions_file> <codeql_packs_json>

``post`` writes ``tool_versions`` from the pins declared in
``docker/Dockerfile.eval`` (mapped through ``TOOL_VERSION_MAPPING``, the same
mapping ``.github/workflows/versions-drift.yml`` checks) and stamps
``image_digest`` from ``docker image inspect``. The versions probed from the
built image are recorded separately under ``image_tool_versions`` so the
canonical pins stay comparable with the Dockerfile. Stamping degrades to
``"unknown"`` with a loud stderr warning when docker is unavailable, so a
recorded digest is never silently lost.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "versions.lock.json"
DOCKER_IMAGE = "ai-sec-eval:latest"
DOCKERFILE = ROOT / "docker" / "Dockerfile.eval"

TOOL_VERSION_MAPPING = {
    "CODEQL_VERSION": "codeql",
    "CODEQL_PYTHON_PACK": "codeql_python_pack",
    "PYTHON_VERSION": "python",
    "semgrep": "semgrep",
    "pip-audit": "pip_audit",
}

_ARG_VERSION = re.compile(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", re.MULTILINE)
_FROM_PYTHON = re.compile(r"^FROM\s+python:(\d+\.\d+)-", re.MULTILINE)
_PINNED_PACKAGE = re.compile(r"^\s*(\w[\w.-]*)==(\d[\w.]*)", re.MULTILINE)


def _sha256(path: Path) -> str:
    """SHA-256 of a file with CRLF line endings normalized to LF.

    ``.gitattributes`` checks text files out as ``eol=lf``, but a working tree
    can still carry CRLF; normalizing before hashing keeps the stamp identical
    across platforms so ``versions.lock.json`` does not drift between a Windows
    checkout and the LF CI that generates it.
    """
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _load() -> dict[str, object]:
    if LOCK.exists():
        loaded: dict[str, object] = json.loads(LOCK.read_text(encoding="utf-8"))
        return loaded
    return {}


def _stamp_warning(reason: str) -> None:
    sys.stderr.write(
        f"WARNING: versions.lock.json provenance not stamped - {reason}; "
        "recording 'unknown'\n"
    )


def _docker_image_digest() -> str:
    try:
        completed = subprocess.check_output(
            ["docker", "inspect", "--format={{.Id}}", DOCKER_IMAGE],
            text=True,
        )
    except subprocess.CalledProcessError as error:
        _stamp_warning(f"docker inspect {DOCKER_IMAGE} exited {error.returncode}")
        return "unknown"
    except FileNotFoundError:
        _stamp_warning(f"docker CLI unavailable; cannot inspect {DOCKER_IMAGE}")
        return "unknown"
    digest = completed.strip()
    if not digest:
        _stamp_warning(f"docker inspect {DOCKER_IMAGE} returned no image id")
        return "unknown"
    return digest


def _dockerfile_tool_versions(path: Path = DOCKERFILE) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        _stamp_warning(f"cannot read {path}: {error}")
        return {}
    declared: dict[str, str] = dict(_ARG_VERSION.findall(text))
    base_image = _FROM_PYTHON.search(text)
    if base_image:
        declared["PYTHON_VERSION"] = base_image.group(1)
    for package, version in _PINNED_PACKAGE.findall(text):
        declared.setdefault(package, version)
    versions = {
        lock_key: declared[name]
        for name, lock_key in TOOL_VERSION_MAPPING.items()
        if name in declared
    }
    if not versions:
        _stamp_warning(f"no tool pins found in {path}")
    return versions


def _probe_tool_versions(path: Path) -> dict[str, str]:
    versions: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            versions[key.strip()] = value.strip()
    return versions


def _write_lock(data: dict[str, object]) -> None:
    staged = LOCK.with_name(f"{LOCK.name}.tmp")
    payload = json.dumps(data, indent=2) + "\n"
    try:
        staged.write_text(payload, encoding="utf-8")
        staged.replace(LOCK)
    except OSError:
        staged.unlink(missing_ok=True)
        raise


def pre() -> dict[str, object]:
    requirements = ROOT / "sandbox_template" / "requirements.lock"
    if not requirements.exists():
        raise SystemExit(
            "ERROR: sandbox_template/requirements.lock missing. "
            "Generate it with pip-compile or pip freeze first."
        )
    rules_dir = ROOT / "rules" / "semgrep"
    rule_hashes = [_sha256(path) for path in sorted(rules_dir.rglob("*.y*ml"))]
    data = _load()
    data["sandbox_template_requirements_lock_sha256"] = _sha256(requirements)
    data["semgrep_rules_sha256"] = (
        hashlib.sha256("".join(rule_hashes).encode()).hexdigest()
        if rule_hashes
        else "missing"
    )
    data["semgrep_rules_count"] = len(rule_hashes)
    custom_rules = ROOT / "rules" / "semgrep" / "fastapi_custom.yaml"
    data["fastapi_custom_rules_sha256"] = (
        _sha256(custom_rules) if custom_rules.exists() else "missing"
    )
    return data


def _codeql_packs(path: Path) -> dict[str, dict[str, str]]:
    """Normalize `codeql resolve packs --format=json` to name -> metadata.

    The CLI emits two shapes: `by-name` steps put `version` on scan entries,
    while `by-name-and-version` steps nest `found[name][version]` (the pack cache).
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    packs: dict[str, dict[str, str]] = {}
    for step in raw.get("steps", []):
        for name, versions in step.get("found", {}).items():
            if not isinstance(versions, dict):
                continue
            for version, info in versions.items():
                if isinstance(info, dict) and "path" in info:
                    packs[name] = {
                        "version": str(version),
                        "kind": str(info.get("kind", "")),
                        "path": str(info["path"]),
                    }
        for scan in step.get("scans", []):
            for name, info in scan.get("found", {}).items():
                if isinstance(info, dict) and "version" in info:
                    packs[name] = {
                        "version": str(info["version"]),
                        "kind": str(info.get("kind", "")),
                        "path": str(info.get("path", "")),
                    }
    if "codeql/python-queries" not in packs:
        raise SystemExit(
            "ERROR: codeql/python-queries missing from `codeql resolve packs`"
        )
    return dict(sorted(packs.items()))


def post(tool_versions_file: Path, codeql_packs_file: Path) -> dict[str, object]:
    data = _load()
    data["docker_image"] = DOCKER_IMAGE
    probed_digest = _docker_image_digest()
    recorded_digest = data.get("image_digest")
    if (
        probed_digest == "unknown"
        and isinstance(recorded_digest, str)
        and recorded_digest not in ("", "unknown")
    ):
        # A failed probe must not erase a previously recorded digest; keep the
        # real value so provenance is not silently downgraded to "unknown".
        data["image_digest"] = recorded_digest
    else:
        data["image_digest"] = probed_digest
    data["tool_versions"] = _dockerfile_tool_versions()
    data["image_tool_versions"] = _probe_tool_versions(tool_versions_file)
    data["codeql_packs"] = _codeql_packs(codeql_packs_file)
    return data


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in {"pre", "post"}:
        print(__doc__)
        return 2
    if argv[1] == "pre":
        data = pre()
    else:
        if len(argv) < 4:
            print(
                "ERROR: post requires a tool_versions file and a "
                "codeql_packs JSON file"
            )
            return 2
        data = post(Path(argv[2]), Path(argv[3]))
    _write_lock(data)
    print(f"versions.lock.json written ({argv[1]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
