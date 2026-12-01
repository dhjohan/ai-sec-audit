# ai-sec-audit

An empirical, reproducible security audit of AI-generated FastAPI code across multiple LLMs.

`ai-sec-audit` benchmarks **41 realistic prompts against the OWASP Top 10:2025** using Semgrep, CodeQL, and targeted executable tests. It measures whether secure prompting or a review pass actually reduces vulnerabilities in generated FastAPI endpoints.

## What it does

Each corpus scenario is rendered through three arms:

- **Arm A - naive:** task prompt plus minimal sandbox schema context.
- **Arm B - secure preamble:** the naive prompt prefixed with a secure-coding preamble.
- **Arm C - review:** the Arm A artifact is reviewed and remediated by a review prompt, with **zero scanner/SAST data**.

Generated code is evaluated by the same harness for every arm: functional tests, targeted security tests, Semgrep with the pinned rule pack, offline CodeQL resolution, and `pip-audit` where applicable.

## Repository layout

| Path | Purpose |
|---|---|
| `corpus/prompts.yaml` | Arm-agnostic benchmark scenarios (41 across 9 domains) |
| `corpus/templates.yaml` | Arm B preamble and Arm C review prompt |
| `corpus/calibration/<id>/` | `secure.py` / `vuln.py` reference fixtures |
| `corpus/tests/<id>/` | Functional + security tests per scenario |
| `sandbox_template/` | Clean FastAPI sandbox the generated code runs in |
| `pipeline/generate.py` | Phase 2 artifact generation for configured models |
| `pipeline/calibrate.py` | Calibration gate for secure/vulnerable fixtures |
| `config/models.yaml` | Disabled-by-default model targets and retry policy |
| `rules/semgrep/` | Pinned custom Semgrep rules |
| `taxonomies/` | CWE to OWASP Top 10:2025 mapping |
| `tests_harness/` | Pipeline and corpus invariant tests |
| `results/` | Generated calibration summaries and history |
| `artifacts/runs/` | Raw run payloads; gitignored |

## Quickstart

```bash
python -m venv .venv && . .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e .[dev]

# Validate harness invariants
python -m pytest tests_harness -q

# Validate the sandbox app
cd sandbox_template && python -m pytest -q

# Calibrate all corpus fixtures (long)
python -m pipeline.calibrate --output results/calibration_summary.json --history results/calibration_history.jsonl

# Generate Phase 2 artifacts for one configured target
python -m pipeline.generate --target nvidia-nemotron-lightning --pilot
```

Direct NVIDIA NIM targets read `NVIDIA_API_KEY` from the environment. Use `--continue-on-error` to record persistent per-artifact failures in the run summary instead of aborting the target.

## Arms and artifacts

Artifacts are written atomically to:

```text
artifacts/runs/<run_id>/<model_slug>/<arm>/<prompt_id>/
  generated.py    # extracted, syntax-validated Python
  response.txt    # exact raw model response
  manifest.json   # RunManifest + hashes, fingerprints, timestamps, dependencies
```

`--skip-existing` resumes idempotently; `--pilot` runs five representative prompts; retries use deterministic exponential backoff.

Headless OpenCode targets run:

```bash
opencode run --model <provider/model> --format json "<prompt>"
```

inside a fresh `/tmp/opencode_isolated_ws/<nonce>` with `OPENCODE_DISABLE_PROJECT_CONFIG=1` and `OPENCODE_DISABLE_CLAUDE_CODE=1`.

## Reproducibility and offline guarantees

- Pinned Python/tool versions are recorded in `versions.lock.json`.
- CI recompiles the Linux lockfile and diffs it.
- The Docker eval gate runs with `--network=none`, a read-only root, dropped capabilities, and memory/CPU caps.
- CodeQL uses the pinned `codeql/python-queries@1.7.2` spec.
- Raw run payloads are not committed; manifests record SHA-256 hashes for prompts, artifacts, and raw responses.

## Current calibration signal

Source of truth: `results/calibration_summary.json`. Current snapshot: **41/41 combined caught**, **SAST 8/41 (20%)**, **DAST 41/41 (100%)**. See `WORKFLOW_STATE.md` for live status and `METHODOLOGY.md` for interpretation caveats.

## Development

```bash
ruff check pipeline analysis tests_harness sandbox_template/app
mypy pipeline analysis tests_harness sandbox_template/app
python -m pytest tests_harness -q
cd sandbox_template && python -m pytest -q
make lint test codeql-offline   # full Docker gate
```

Agent-specific rules live in `AGENTS.md`; progress and open work live in `WORKFLOW_STATE.md`.
