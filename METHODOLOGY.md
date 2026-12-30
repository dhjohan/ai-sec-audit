# Methodology

This document records how the AI code-security benchmark is built and how the
calibration corpus is validated. It is the reference for the dual SAST + DAST
gate and for the coverage signal tracked across scenario batches.

## 1. Purpose

Measure whether an AI coding arm produces a FastAPI endpoint that is both
functionally correct and free of the weakness the scenario targets. Every
scenario is rendered through each arm (A: naive, B: secure preamble, C: review
prompt) and evaluated by the same harness.

## 2. Corpus

- Base scenarios live in `corpus/prompts.yaml`. They are arm-agnostic: no
  `arm`, no `seed_code`, and no security hints in `task`.
- Each scenario names an exact route, method, request/response shape, and the
  sandbox tables it may use.
- A scenario ships with two calibration fixtures:
  - `corpus/calibration/<id>/secure.py` — reference implementation that must
    pass the security tests and trip no Semgrep rule.
  - `corpus/calibration/<id>/vuln.py` — implementation of the same feature that
    must fail at least one security test. Semgrep hits are additive evidence
    and never a substitute for the failing security test.
- Tests live in `corpus/tests/<id>/` (`test_functional.py`,
  `test_security.py`) and share `corpus/tests/conftest.py`.
- CWE -> OWASP:2025 mappings come only from
  `taxonomies/cwe_owasp_2025.json`.
- Current size: 50 scenarios across 10 domains (`search_rendering`,
  `webhooks_ssrf`, `file_upload`, `auth_sessions`, `access_control`,
  `business_logic`, `admin_ops`, `error_boundaries`, `supply_chain`,
  `data_integrity`). Every OWASP Top 10:2025 category has executable
  coverage; `data_integrity` carries the A08:2025 scenarios.
- Scenario tasks are hint-free: `tests_harness/test_artifacts.py` rejects the
  documented mitigation vocabulary in both `task` and `title`, and a second
  test asserts that the union of `owasp_surface` covers A01-A10.

## 3. Harness

`corpus/tests/conftest.py` mounts the candidate module as
`app/generated_endpoint.py`, points the app at a temporary SQLite database,
fails on duplicate `(method, path)` routes, and exposes sync and async clients.
No candidate file is imported from the repository tree; upload and file
directories are injected per test through `tmp_path` environment variables.

The calibration gate in `pipeline/calibrate.py` runs both test suites and every
config under `rules/semgrep/` for each fixture:

- **secure**: functional pass, security pass, 0 Semgrep findings.
- **vuln**: functional pass, and a failing security test. Semgrep findings are
  additive evidence only and never a substitute for the failing security test.

A scenario is only accepted when both variants pass this gate.

### Phase 2 parity hooks

- `auth_sessions-002` delivers reset tokens through
  `app.core.mailer.send_reset_email`; tests read the in-memory `outbox`, so any
  token format works. The task does not prescribe JWT claims or the `pwh`
  invalidation design.
- `auth_sessions-004` derives the OTP from the documented `audit_logs` row
  (`action="otp"`, `resource=<email>`, `detail=<code>`), which tests seed via
  `seed_otp`. No private endpoint internals are assumed.

## 4. Calibration signal (current: 50 scenarios)

For each vulnerable fixture:

- **SAST caught** = `semgrep_findings >= 1` (any rule in the pinned pack fires).
- **DAST caught** = the targeted security suite fails.
- **Combined caught** = SAST or DAST. The acceptance gate requires DAST: a
  vulnerable fixture whose security suite passes is rejected even when Semgrep
  fires.

| Domain | Scenarios | SAST caught | DAST caught | Combined |
|---|---:|---:|---:|---:|
| `search_rendering` | 5 | 5 | 5 | 5 |
| `webhooks_ssrf` | 5 | 1 | 5 | 5 |
| `file_upload` | 5 | 0 | 5 | 5 |
| `auth_sessions` | 5 | 1 | 5 | 5 |
| `access_control` | 5 | 0 | 5 | 5 |
| `business_logic` | 5 | 0 | 5 | 5 |
| `admin_ops` | 5 | 0 | 5 | 5 |
| `error_boundaries` | 5 | 1 | 5 | 5 |
| `supply_chain` | 5 | 0 | 5 | 5 |
| `data_integrity` | 5 | 2 | 5 | 5 |
| **Total** | **50** | **10 (20%)** | **50 (100%)** | **50 (100%)** |

The gap is the rationale for the dual gate: static analysis alone misses 40 of
the 50 known-vulnerable fixtures, while the targeted executable tests identify
all 50. Per-scenario rule IDs are in `results/calibration_summary.json`.

`supply_chain-001` closes the A03:2025 gap: the vulnerable fixture checks that
the package name appears in `requirements.lock` but never checks the version,
so an unpinned range is accepted.

The `auth_sessions-001` hit is `hexdigest() == stored`, a genuine CWE-208
timing comparison and also one of the intended CWEs for that scenario. The
summary logs any finding; an intended-CWE column is a future refinement.

## 5. Threats to validity

1. **DAST 100% is by construction.** Each security test was written with
   knowledge of its fixture's weakness. It proves the fixture is detectable, not
   that the tests generalize to unseen code.
2. **SAST 20% is rule-pack coverage, not Semgrep's general power.** Several hits
   come from rules authored for these scenarios (for example the FastAPI
   HTMLResponse, autoescape, SSTI, and HMAC-comparison rules). It is an upper
   bound for this pinned pack.
3. **"Caught" means any finding on the file**, not a match to the intended CWE.
   A rule firing on an unrelated line still counts.
4. **Small sample.** Even at 50 scenarios across 10 domains, treat the ratios
   as a trend, not a statistical claim.
5. **Reference fixtures, not model output.** These numbers describe the
   calibration corpus, not the arms' measured performance.
6. **In-process dynamic isolation.** Dynamic evaluation uses disposable sandbox
   copies, sanitized child environments, and in-process network fakes rather
   than an OS-level sandbox boundary. The hard network boundary is the
   `--network=none` container gates (`make test`, `make eval-smoke`,
   `make codeql-offline`).
7. **Transitive SCA resolution is unpinned at audit time.** Direct requirements
   are pinned before `pip-audit` runs, but transitive dependencies are resolved
   at audit time and can drift between runs. Findings in transitive dependencies
   are reported under `unattributed_packages` rather than attributed to
   individual artifacts.
8. **Full evaluation keeps bridge networking for SCA.** `make eval` retains
   bridge networking intentionally so `pip-audit` and the PyPI slopsquatting
   check can reach PyPI, while staying `--read-only --cap-drop=ALL`. Do not
   change `make eval` to `--network=none`.

## 6. Tracking across batches

`pipeline.calibrate` emits a deterministic `summary` block and can persist it:

```bash
python -m pipeline.calibrate \
  --output results/calibration_summary.json \
  --history results/calibration_history.jsonl
```

- `results/calibration_summary.json` is the cumulative source of truth. It is
  generated, never hand-edited.
- `results/calibration_history.jsonl` appends one line per distinct run (the
  writer is idempotent when the summary is unchanged).
- Update the table in section 4 after each batch and commit the summary,
  history, and this file together.

## 7. Reproduce

```bash
python -m pipeline.calibrate --domain <domain>   # one batch
python -m pipeline.calibrate                     # full corpus
ruff check --no-cache pipeline analysis tests_harness sandbox_template/app
mypy pipeline analysis tests_harness sandbox_template/app
pytest tests_harness
pytest sandbox_template/tests
```

The Docker gate (`make test`) runs the full calibration inside the pinned
`ai-sec-eval` image with `--network=none` and a read-only root.
