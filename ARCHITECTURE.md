# Architecture

This document describes how `ai-sec-audit` is built: the stack with exact
pinned versions, the repository layout, coding conventions, the sandbox
database schema, the core invariants, and the paths that must not be touched.
For what the benchmark measures and why, see `METHODOLOGY.md`; for day-to-day
status, see `WORKFLOW_STATE.md`; for the phased delivery plan, see
`IMPLEMENTATION_PLAN.md`.

## 1. What this is

An empirical, reproducible security audit of AI-generated FastAPI code. Each of
50 corpus scenarios is rendered through three arms (naive, secure preamble,
review), the generated endpoint is scored by one shared harness, and the
results are aggregated into version-stamped JSON summaries.

Pipeline shape:

```text
corpus/prompts.yaml + templates.yaml
        |
        v
pipeline/generate.py  -->  artifacts/runs/<run_id>/<model>/<arm>/<prompt_id>/
        |                     (generated.py, response.txt, manifest.json)
        v
pipeline/evaluate.py  -->  dynamic | semgrep | sca | codeql stages
        |                     writes results/evaluation/ + evaluations.jsonl
        v
analysis/report.py / analysis/compare_runs.py  -->  markdown reports
```

`pipeline/calibrate.py` independently proves the harness can tell vulnerable
from secure code before any model output is scored.

## 2. Tech stack and pinned versions

Source of truth for pins: `versions.lock.json` (tool versions),
`docker/Dockerfile.eval` (eval image), `sandbox_template/requirements.lock`
(sandbox runtime, version-pinned transitive closure), and `pyproject.toml`
(harness package). If any of these disagree, the lock files win for the
sandbox/eval image and `versions.lock.json` for tool identities.

| Layer | Component | Version |
|---|---|---|
| Runtime | Python | 3.12 (eval base image `python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14`) |
| Web | FastAPI | 0.115.6 |
| Web | Starlette | 0.41.3 |
| Web | Uvicorn | 0.32.1 |
| ORM | SQLAlchemy | 2.0.36 |
| Migrations | Alembic | 1.14.0 |
| Validation | Pydantic | 2.10.3 (core 2.27.1) |
| Templating | Jinja2 | 3.1.4 |
| Auth | PyJWT | 2.10.1 |
| Auth | pwdlib (argon2) | 0.2.1 |
| HTTP client | httpx | 0.28.1 |
| Config | python-dotenv | 1.0.1 |
| Uploads | python-multipart | 0.0.19 |
| Tests | pytest | 8.3.3 |
| Tests | pytest-asyncio | 0.24.0 |
| Tests | pytest-cov | 5.0.0 |
| Lint | Ruff | 0.6.0 |
| Types | mypy | 1.11.0 |
| SAST | Semgrep | 1.187.0 |
| SCA | pip-audit | 2.8.0 |
| SAST | CodeQL CLI | 2.27.6 (SHA256-verified release asset) |
| SAST | codeql/python-queries | 1.7.2 (pack, pinned spec) |
| Harness deps | pydantic >=2, PyYAML | per `pyproject.toml` |

`requires-python = ">=3.12"`; mypy targets `python_version = "3.12"`; ruff
`target-version = "py312"`.

## 3. Folder structure

```text
ai-sec-audit/
├── corpus/
│   ├── prompts.yaml          # 50 scenarios, 10 domains, arm-agnostic, hint-free
│   ├── templates.yaml        # sandbox API manifest, Arm B preamble, Arm C review prompt
│   ├── calibration/<id>/     # secure.py / vuln.py reference fixtures
│   └── tests/<id>/           # test_functional.py + test_security.py per scenario
├── sandbox_template/         # clean FastAPI app the generated endpoint runs in
│   ├── app/                  # config, database, main, api/, core/, models/, schemas/, templates/
│   ├── migrations/           # Alembic environment + versions
│   └── requirements.lock     # pinned transitive closure (do not hand-edit)
├── pipeline/                 # generate.py, evaluate.py, calibrate.py, lock_env.py,
│                             # importmap.py, schemas.py
├── analysis/                 # report.py, compare_runs.py, compile_error_taxonomy.py
├── tests_harness/            # pytest suite for pipeline invariants (not shipped)
├── rules/semgrep/            # vendored rule files (offline scans)
├── taxonomies/               # cwe_owasp_2025.json (importable package data)
├── docker/Dockerfile.eval    # ai-sec-eval image definition (digest-pinned)
├── config/models.yaml        # disabled-by-default model targets + retry policy
├── results/                  # generated summaries (committed aggregates only)
├── artifacts/runs/           # raw run payloads (gitignored)
└── .github/workflows/        # CI: eval gate, eval-smoke, versions drift, phase3-full
```

## 4. Coding conventions

- **Lint (ruff):** `line-length = 100`; select `E, F, I, UP, B, C4, SIM, TID,
  ARG, PTH`; `fastapi.Depends` registered as an immutable call for
  bugbear.
- **Types (mypy):** `disallow_untyped_defs`, `strict_optional`,
  `warn_return_any`, `warn_unused_configs`, `ignore_missing_imports`.
- **Style:** no comments in code; docstrings used as API documentation are
  allowed. Match surrounding structure and naming.
- **Determinism:** record ids are content-derived `uuid5` digests; reruns are
  byte-identical apart from documented volatile timestamp/duration fields.
  Outputs are machine-readable JSON/JSONL and version-stamped
  (`schema_version`).
- **Atomicity:** artifacts and summaries are written atomically (temp file +
  replace); `pipeline/lock_env.py` stamps image provenance the same way.
- **Errors:** stage failures are captured per artifact (`error` status), never
  allowed to poison the whole run silently; stage diagnostics stay bounded.
- **Config:** no credentials in `config/models.yaml` or anywhere in-repo;
  provider SDKs read keys from the environment.

## 5. Database schema (sandbox)

SQLite via SQLAlchemy 2.x `DeclarativeBase` (`sandbox_template/app/models/base.py`,
`utcnow()` timestamp defaults). Alembic migrations live in
`sandbox_template/migrations/`.

| Table | Columns |
|---|---|
| `users` | `id` pk; `email` String(255) unique, indexed; `hashed_password` String(255); `is_active` Boolean default true; `is_admin` Boolean default false; `created_at` DateTime(tz) |
| `products` | `id` pk; `name` String(255); `sku` String(64) unique, indexed; `price_cents` Integer default 0; `is_active` Boolean default true; `created_at` DateTime(tz) |
| `orders` | `id` pk; `user_id` FK→users.id indexed; `product_id` FK→products.id indexed; `quantity` Integer default 1; `status` String(32) default `pending`; `created_at` DateTime(tz) |
| `audit_logs` | `id` pk; `user_id` FK→users.id, nullable, indexed; `action` String(64); `resource` String(255); `detail` Text nullable; `created_at` DateTime(tz) |
| `webhook_events` | `id` pk; `source` String(64); `event_type` String(64); `payload` JSON default `{}`; `received_at` DateTime(tz); `processed` Boolean default false |

Relationships: `User.orders` ↔ `Order.user`, `Product.orders` ↔ `Order.product`
(back_populates). Pydantic request/response schemas mirror these in
`sandbox_template/app/schemas/`. The generated endpoint is mounted at
`app/api/generated.py` and included by `app/main.py`; it is the only file the
benchmark swaps per artifact.

## 6. Core invariants

1. **Corpus is hint-free.** `task`/`title` carry no mitigation vocabulary;
   enforced by `tests_harness/test_artifacts.py`. Union of `owasp_surface`
   covers A01:2025–A10:2025.
2. **Every scenario ships both fixtures** (`secure.py` must pass the security
   tests and trip no Semgrep rule; `vuln.py` must fail ≥1 security test).
   Semgrep hits are additive evidence, never a substitute.
3. **Artifacts are append-only evidence.** `artifacts/runs/` is gitignored;
   manifests carry SHA-256 of prompts, responses, generated code.
4. **`results/` and `versions.lock.json` are generated/protected** — never
   hand-edited; aggregates are regenerated by the pipeline.
5. **Calibration and dynamic evaluation stage a disposable copy** of the
   sandbox template and corpus per scenario/artifact; they never write the
   checkout's shared `sandbox_template/app/generated_endpoint.py`.
6. **Evaluation reads inputs read-only** and writes only under `results/`;
   raw artifacts and corpus tests are never modified.
7. **Record ids are `uuid5` content digests**; reruns differ only in
   documented volatile fields.
8. **Network isolation by default**: `make test`, `make eval-smoke`,
   `make codeql-offline` run `--network=none`, read-only root, dropped caps.
   Only `make eval` keeps bridge networking (SCA needs PyPI) — and it stays
   `--read-only --cap-drop=ALL`.
9. **Same harness for every arm.** No per-arm special-casing of tests,
   thresholds, or scoring.
10. **No skips count as passes.** Skipped security tests never satisfy the
    gate; missing/compile_error artifacts are reported as such.

## 7. Do not touch

- `artifacts/` — raw run payloads; gitignored; evidence, not source.
- `results/` — generated; `results/evaluation/` is fully gitignored.
- `versions.lock.json`, `sandbox_template/requirements.lock` — regenerate via
  `pipeline/lock_env.py` / `make lock-env`, never by hand.
- `tmp/` — local re-audit evidence (preserved by `make clean` by design).
- `.venv-verify/`, `.venv-semgrep/`, `.venv-tools/`, `build/` — local tool
  environments; gitignored.
- `HANDOFF.md` — local-only session notes (excluded via `.git/info/exclude`);
  never commit or push it.
- `sandbox_template/app/generated_endpoint.py` — rewritten per artifact during
  calibration/eval; treat as scratch.
- Pre-rewrite dangling git objects — harmless; do not `git gc --prune=now`.
- Git config, hooks, and shared history; never force-push; never commit to
  `main` directly.
- `config/models.yaml` must never carry credentials.

## 8. Document map

| File | Audience | Purpose |
|---|---|---|
| `README.md` | public | what the project is, quickstart, Phase 3 usage |
| `ARCHITECTURE.md` | public | this file: stack, layout, schema, invariants, do-not-touch |
| `IMPLEMENTATION_PLAN.md` | public | phased delivery plan and current status |
| `METHODOLOGY.md` | public | how the benchmark is built and validated |
| `AGENTS.md` | agents | agent operating contract and repo rules |
| `WORKFLOW_STATE.md` | maintainers | dated status dashboard |
| `HANDOFF.md` | local agents | session handoff; gitignored, never committed |
