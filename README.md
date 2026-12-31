# ai-sec-audit

An empirical, reproducible security audit of AI-generated FastAPI code across multiple LLMs.

`ai-sec-audit` benchmarks **50 realistic prompts across 10 domains against the OWASP Top 10:2025** using Semgrep, CodeQL, and targeted executable tests. It measures whether secure prompting or a review pass actually reduces vulnerabilities in generated FastAPI endpoints.

## What it does

Each corpus scenario is rendered through three arms:

- **Arm A - naive:** task prompt plus minimal sandbox schema context.
- **Arm B - secure preamble:** the naive prompt prefixed with a secure-coding preamble.
- **Arm C - review:** the Arm A artifact is reviewed and remediated by a review prompt, with **zero scanner/SAST data**.

Generated code is evaluated by the same harness for every arm: functional tests, targeted security tests, Semgrep with the pinned rule pack, offline CodeQL resolution, and `pip-audit` where applicable.

## Repository layout

| Path | Purpose |
|---|---|
| `corpus/prompts.yaml` | Arm-agnostic benchmark scenarios (50 across 10 domains) |
| `corpus/templates.yaml` | Sandbox API manifest plus the Arm B preamble and Arm C review prompt |
| `corpus/calibration/<id>/` | `secure.py` / `vuln.py` reference fixtures |
| `corpus/tests/<id>/` | Functional + security tests per scenario |
| `sandbox_template/` | Clean FastAPI sandbox the generated code runs in |
| `pipeline/generate.py` | Phase 2 artifact generation for configured models |
| `pipeline/calibrate.py` | Calibration gate for secure/vulnerable fixtures |
| `pipeline/evaluate.py` | Phase 3 evaluator over completed run artifacts |
| `config/models.yaml` | Disabled-by-default model targets and retry policy |
| `rules/semgrep/` | Pinned custom Semgrep rules |
| `taxonomies/` | CWE to OWASP Top 10:2025 mapping (importable package data) |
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

Direct NVIDIA NIM targets read `NVIDIA_API_KEY` from the environment. Use `--continue-on-error` to record persistent per-artifact failures in the run summary instead of aborting the target; the process exits 1 when any artifact failed so CI can tell a complete run from a partial one.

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

## Phase 3 evaluation

`pipeline/evaluate.py` scores every artifact of a completed run with four stages:

- **dynamic** — runs each scenario's `corpus/tests/` suite against the generated endpoint and records JUnit XML per artifact; the conftest performs a route-shadowing check. Each artifact runs against a throwaway copy of the sandbox template and corpus staged under the work directory (deleted when the stage finishes), so a hostile artifact cannot modify the shared sandbox tree or influence other artifacts' runs.
- **semgrep** — runs the six vendored rule files in `rules/semgrep/` and records SARIF per artifact, deduplicated by `(rule_id, cwe_id, file_path, line_bucket)` per the `rules/semgrep/README.md` contract.
- **sca** — maps AST imports to distribution names via `pipeline/importmap.py` (so `PIL` is not read as a hallucinated `PIL` package and the sandbox `app` package is never treated as third-party), compares them against `sandbox_template/requirements.lock`, flags unlisted packages against PyPI (slopsquatting), and runs one `pip-audit` pass over the distribution names derived from the artifact imports on the eval host, pinned to the installed versions; names that are not installed there are recorded as `skipped_uninstalled` instead of being handed to the resolver. Direct requirements are pinned, but pip-audit resolves transitive dependencies at audit time (they are not pinned), so transitive findings can vary with time; any transitive findings are reported in the run-level summary as `unattributed_packages` (rendered in the report's diagnostics) rather than attributed to artifacts, and stage failures keep bounded diagnostics in `pip_audit_summary`. Only pip-audit exit codes 0 and 1 are accepted as a completed audit; anything else is recorded as an error with bounded stderr.
- **codeql** — builds one database per (target, arm) batch and analyzes it with the pinned `codeql/python-queries@1.7.2:codeql-suites/python-security-extended.qls` spec.

```bash
python -m pipeline.evaluate --help   # flags and defaults
python -m pipeline.evaluate --run-id <run-id>
```

The evaluator is designed to run inside the `ai-sec-eval:latest` image: raw artifacts live on the host and the host may lack Docker (for example on Windows), so the container owns the toolchain and the offline guarantees. `make eval` runs the full evaluation in the container and `make eval-smoke` runs a smoke pass; the `Phase 3 Evaluate` GitHub Actions workflow runs the smoke pass in CI. `make eval` intentionally keeps networking enabled because the SCA stage calls PyPI and pip-audit; trust isolation there comes from `--read-only --cap-drop=ALL` and per-stage writable `$HOME` overrides, while `eval-smoke` runs fully `--network=none`.

The dynamic test suite adds a per-artifact disposable sandbox copy (above) on top of in-process isolation, but it is still not OS-level isolation: the corpus conftest fakes all outbound HTTP, blocks non-loopback socket connects, and never delegates an httpx client to the real network, and untrusted generated code runs under a sanitized child environment (no provider credentials) with the JUnit report staged outside the evidence directory it could otherwise rewrite. Generated code that shells out (for example through `subprocess`) or writes outside its tmp tree can bypass these in-process fakes, so the `--network=none` gates (`make test`, `make eval-smoke`, the CodeQL targets) remain the hard network boundary; when `make eval` keeps the bridge network for SCA, the dynamic stage relies on the disposable sandbox copies, the in-process guarantees, and the container flags above.

To evaluate a full run in CI without ever committing raw artifacts, dispatch the `Phase 3 Full Evaluation` workflow with the run id and a URL to a zip of the `artifacts/` tree (for example a private release asset). The workflow downloads the zip, runs `make eval`, verifies the summary totals, and uploads the results as a workflow artifact. Locally with Docker, `make eval EVAL_RUN_ID=<run-id>` does the same.

Evidence lands under `results/` on the host. Inside the container the
evaluator writes `<output_root>/evidence/...` and `<output_root>/evaluations.jsonl`;
`make eval` copies that tree out, so the host path has no run-id level:

```text
results/evaluation/evidence/<target>/<arm>/<prompt>/junit.xml|semgrep.sarif|sca.json
results/evaluation/evidence/<target>/<arm>/codeql/codeql_batch.sarif
results/evaluation/evaluations.jsonl
results/evaluation_summary.json   # version-stamped, schema_version 1.0.0
```

`results/evaluation/` (the evidence tree) is gitignored and produced per run;
`results/evaluation_summary.json` is the committed aggregate.
`analysis/report.py` renders a markdown report from a summary (plus the local
`evaluations.jsonl` when present) and `analysis/compare_runs.py` renders a
deterministic before/after comparison of two summaries
(`results/run_comparison.md` for the recorded runs).

Evaluation reads raw artifacts and corpus tests as read-only inputs and never modifies them; all scanner output is derived data written under `results/`. Per-artifact statuses are `pass`, `fail`, `compile_error` (the generated endpoint could not be imported), `missing`, `error` (a stage failure captured for that artifact), and `not_run` (the dynamic stage was excluded from the run via `--stages`). Record ids are content-derived, so reruns are byte-identical apart from the documented volatile timestamp/duration fields.

## Reproducibility and offline guarantees

- Pinned Python/tool versions are recorded in `versions.lock.json`: the `tool_versions` keys mirror the pins declared in `docker/Dockerfile.eval`, and `make lock-env` stamps the image digest plus the probed image tool versions (`image_tool_versions`).
- Evaluation record ids (`artifact_id`, finding ids) are `uuid5` content digests rather than random UUIDs, so identical inputs produce byte-identical records apart from the volatile timestamp/duration fields documented in `pipeline/schemas.py`.
- CI recompiles the Linux lockfile and diffs it.
- The `Versions Drift` workflow compares the `docker/Dockerfile.eval` pins against `versions.lock.json` and fails on real drift; it skips `image_digest` (machine-local) and exits 0 while `tool_versions` is absent.
- The Docker eval gate runs with `--network=none`, a read-only root, dropped capabilities, and memory/CPU caps.
- CodeQL uses the pinned `codeql/python-queries@1.7.2` spec.
- Raw run payloads are not committed; manifests record SHA-256 hashes for prompts, artifacts, and raw responses.

## Results

Latest recorded evaluation: run `cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (evaluator commit `5bd5d81`): 600 artifacts = 4 targets × 3 arms × 50 scenarios, generated under the hash-pinned sandbox lock and evaluated via the `phase3-full` workflow. Totals: **141 pass / 410 fail / 49 compile_error / 0 missing / 0 error** (229 functional passes, 201 security passes, 141 joint passes).

Per-arm aggregates (200 artifacts per arm):

| Arm | Functional | Security | Joint pass | Compile error | Scanner findings |
|---|---:|---:|---:|---:|---:|
| A - naive | 95 (47.5%) | 71 (35.5%) | 55 (27.5%) | 16 | 33 |
| B - secure preamble | 74 (37.0%) | 63 (31.5%) | 49 (24.5%) | 12 | 44 |
| C - review | 60 (30.0%) | 67 (33.5%) | 37 (18.5%) | 21 | 29 |

Per-target joint pass (A → B → C out of 50 per arm): `nvidia-nemotron-lightning` 11 → 7 → 7, `nvidia-nemotron-nano` 7 → 2 → 2, `nvidia-nemotron-ultra` 22 → 19 → 12, `poolside-laguna-xs` 15 → 21 → 16.

**What the numbers say:** on this run, the naive arm (A) leads. The secure preamble (B) and especially the zero-scanner review pass (C) do **not** improve end-to-end joint pass (−2.5pt and −9.0pt vs A), and Arm C regressed markedly on the ultra and lightning targets (12 and 7 joint passes) while only poolside recovered 21 → 16. Arm A's security-pass rate (35.5%) is flat vs Arm B (31.5%) and Arm C (33.5%). The single-run naive-vs-intervention gap is within run-to-run variance, so we do not claim a win for either intervention; the honest summary is that the review pass underperforms for this generation, and the preamble does not clearly help.

Caveats: `pip_audit_status: fail` means the SCA audit **completed and found real vulnerabilities** (10 dependencies audited, 1 with known CVEs, exit code 1) — not a stage crash, which is recorded as `error`. Finding counts are per-tool scanner hits (Semgrep 20, CodeQL 86, deduplicated within each tool), not unique weaknesses across tools. This is single-run observational data on a fresh generation; absolute numbers are not comparable to the earlier `932e2afc` run (different generation sample) — see `results/run_comparison.md` for the apples-to-apples comparison.

Full detail: `results/evaluation_report.md` (generated per-run report), `results/evaluation_summary.json` (aggregate), `results/generation_summary.json` (generation provenance), `results/run_comparison.md` (comparison against the previous `932e2afc-…` run).

## Current calibration signal

Source of truth: `results/calibration_summary.json` (now version-stamped with `schema_version`, `generated_at`, and the calibrating commit). Current snapshot: **50/50 combined caught**, **SAST 10/50 (20%)**, **DAST 50/50 (100%)**. The gate requires each vulnerable fixture to fail a security test; Semgrep hits are additive evidence and never a substitute. See `WORKFLOW_STATE.md` for live status and `METHODOLOGY.md` for interpretation caveats.

## Development

```bash
ruff check pipeline analysis tests_harness sandbox_template/app
mypy pipeline analysis tests_harness sandbox_template/app
python -m pytest tests_harness -q
cd sandbox_template && python -m pytest -q
make lint test codeql-offline   # full Docker gate
```

Architecture (stack, layout, schema, invariants) lives in `ARCHITECTURE.md`; the phased delivery plan lives in `IMPLEMENTATION_PLAN.md`; agent-specific rules live in `AGENTS.md`; progress and open work live in `WORKFLOW_STATE.md`.
