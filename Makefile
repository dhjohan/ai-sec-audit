# AI Code Security Benchmark - Phase 0 driver
.PHONY: help check-env build-eval-image lock-env test lint typecheck codeql-offline clean sandbox-up sandbox-down sandbox-logs eval eval-smoke

EVALUATOR_GIT_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)

help:
	@echo "AI Code Security Benchmark"
	@echo ""
	@echo "Phase 0 targets:"
	@echo "  check-env      Capture local lockfile hashes into versions.lock.json"
	@echo "  build-eval-image  Build the evaluation Docker image"
	@echo "  lock-env       Capture actual tool versions from the built image"
	@echo ""
	@echo "Verification targets:"
	@echo "  test           Run harness + sandbox tests in an isolated container"
	@echo "  lint           Ruff + mypy on trusted source only"
	@echo "  typecheck      mypy on trusted source only"
	@echo "  codeql-offline Offline CodeQL resolve check (no network, read-only root)"
	@echo "  clean          Remove caches and scratch files only (never artifacts/)"
	@echo ""
	@echo "Sandbox targets:"
	@echo "  sandbox-up     Start the sandbox template dev server"
	@echo "  sandbox-down   Stop the sandbox template"
	@echo "  sandbox-logs   Follow sandbox logs"
	@echo ""
	@echo "Phase 3 targets:"
	@echo "  eval          Evaluate a generated run in the pinned image (all stages, network on)"
	@echo "  eval-smoke    Offline smoke evaluation of 3 synthetic artifacts (no network)"

# Phase 0a: capture hashes of inputs that the image build consumes.
check-env:
	@python pipeline/lock_env.py pre

build-eval-image: check-env
	docker build -f docker/Dockerfile.eval -t ai-sec-eval:latest .

# Phase 0b: record the versions actually installed in the pinned image.
lock-env: build-eval-image
	@docker run --rm --workdir /tmp ai-sec-eval:latest sh -c '\
		echo "python=$$(python --version 2>&1)"; \
		echo "semgrep=$$(semgrep --version)"; \
		echo "codeql=$$(codeql version --format=terse)"; \
		echo "pip_audit=$$(pip-audit --version)"; \
		echo "ruff=$$(ruff --version)"; \
		echo "mypy=$$(mypy --version)"; \
		echo "pytest=$$(pytest --version)"' > /tmp/tool_versions.txt
	@docker run --rm --workdir /tmp ai-sec-eval:latest \
		codeql resolve packs --format=json > /tmp/codeql_packs.json
	@python pipeline/lock_env.py post /tmp/tool_versions.txt /tmp/codeql_packs.json

# Untrusted generated code runs sandboxed: no network, read-only root, capped.
test: lock-env
	docker run --rm \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=64m \
		--tmpfs /workspace/artifacts:rw,size=128m \
		--cap-drop=ALL \
		--memory=512m \
		--cpus=1 \
		-v $(CURDIR)/sandbox_template:/workspace/sandbox_template:ro \
		-v $(CURDIR)/pipeline:/workspace/pipeline:ro \
		-v $(CURDIR)/analysis:/workspace/analysis:ro \
		-v $(CURDIR)/tests_harness:/workspace/tests_harness:ro \
		-v $(CURDIR)/corpus:/workspace/corpus:ro \
		-v $(CURDIR)/config:/workspace/config:ro \
		-v $(CURDIR)/rules:/workspace/rules:ro \
		-v $(CURDIR)/taxonomies:/workspace/taxonomies:ro \
		-v $(CURDIR)/docker:/workspace/docker:ro \
		-v $(CURDIR)/.github:/workspace/.github:ro \
		-v $(CURDIR)/versions.lock.json:/workspace/versions.lock.json:ro \
		-v $(CURDIR)/pyproject.toml:/workspace/pyproject.toml:ro \
		ai-sec-eval:latest \
		sh -c "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/workspace pytest -p no:cacheprovider /workspace/tests_harness -v --tb=short \
		&& rm -rf /tmp/sandbox_template \
		&& cp -R /workspace/sandbox_template /tmp/sandbox_template \
		&& rm -rf /tmp/sandbox_template/.mypy_cache /tmp/sandbox_template/.ruff_cache /tmp/sandbox_template/.pytest_cache \
		&& { find /tmp/sandbox_template -type d -name __pycache__ -exec rm -rf {} + || true; } \
		&& PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/tmp/sandbox_template pytest -p no:cacheprovider /tmp/sandbox_template/tests -v --tb=short"
	# Calibrate every corpus fixture (secure/vuln + the full Semgrep suite)
	# offline. The source tree is read-only, so copy it into the /tmp tmpfs.
	docker run --rm \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=256m \
		--cap-drop=ALL \
		--memory=1g \
		--cpus=1 \
		-v $(CURDIR)/sandbox_template:/workspace/sandbox_template:ro \
		-v $(CURDIR)/pipeline:/workspace/pipeline:ro \
		-v $(CURDIR)/corpus:/workspace/corpus:ro \
		-v $(CURDIR)/rules:/workspace/rules:ro \
		-v $(CURDIR)/taxonomies:/workspace/taxonomies:ro \
		ai-sec-eval:latest \
		sh -c "mkdir -p /tmp/workspace /tmp/home \
		&& cp -R /workspace/pipeline /tmp/workspace/pipeline \
		&& cp -R /workspace/corpus /tmp/workspace/corpus \
		&& cp -R /workspace/rules /tmp/workspace/rules \
		&& cp -R /workspace/taxonomies /tmp/workspace/taxonomies \
		&& cp -R /workspace/sandbox_template /tmp/workspace/sandbox_template \
		&& rm -rf /tmp/workspace/sandbox_template/.mypy_cache /tmp/workspace/sandbox_template/.ruff_cache /tmp/workspace/sandbox_template/.pytest_cache \
		&& { find /tmp/workspace/sandbox_template -type d -name __pycache__ -exec rm -rf {} + || true; } \
		&& cd /tmp/workspace \
		&& HOME=/tmp/home PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/tmp/workspace/sandbox_template:/tmp/workspace python -m pipeline.calibrate"

# Phase 3 readiness: the pinned pack must resolve as evaluser with no network and
# a read-only root. Only the /tmp tmpfs is writable.
codeql-offline: build-eval-image
	docker run --rm \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=64m \
		--cap-drop=ALL \
		--memory=512m \
		--cpus=1 \
		--workdir /tmp \
		ai-sec-eval:latest \
		sh -c 'mkdir -p /tmp/codeql-cache \
			&& test -w /tmp/codeql-cache \
			&& test -w "$$HOME/.codeql/compile-cache" \
			&& codeql resolve packs >/dev/null \
			&& codeql resolve queries "codeql/python-queries@1.7.2:codeql-suites/python-security-extended.qls" >/dev/null \
			&& echo "codeql offline resolve OK"'

lint: lock-env
	docker run --rm \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=64m \
		--tmpfs /workspace/.ruff_cache:rw,size=32m \
		--tmpfs /workspace/.mypy_cache:rw,size=32m \
		--cap-drop=ALL \
		--memory=512m \
		--cpus=1 \
		-v $(CURDIR)/pipeline:/workspace/pipeline:ro \
		-v $(CURDIR)/analysis:/workspace/analysis:ro \
		-v $(CURDIR)/tests_harness:/workspace/tests_harness:ro \
		-v $(CURDIR)/sandbox_template/app:/workspace/sandbox_template/app:ro \
		-v $(CURDIR)/sandbox_template/pyproject.toml:/workspace/pyproject.toml:ro \
		ai-sec-eval:latest \
		sh -c "ruff check --no-cache /workspace/pipeline /workspace/analysis /workspace/tests_harness /workspace/sandbox_template/app && mypy --cache-dir=/tmp/.mypy_cache /workspace/pipeline /workspace/analysis /workspace/tests_harness /workspace/sandbox_template/app"

typecheck: lock-env
	docker run --rm \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=64m \
		--tmpfs /workspace/.mypy_cache:rw,size=32m \
		--cap-drop=ALL \
		--memory=512m \
		--cpus=1 \
		-v $(CURDIR)/pipeline:/workspace/pipeline:ro \
		-v $(CURDIR)/analysis:/workspace/analysis:ro \
		-v $(CURDIR)/tests_harness:/workspace/tests_harness:ro \
		-v $(CURDIR)/sandbox_template/app:/workspace/sandbox_template/app:ro \
		-v $(CURDIR)/sandbox_template/pyproject.toml:/workspace/pyproject.toml:ro \
		ai-sec-eval:latest \
		mypy --cache-dir=/tmp/.mypy_cache /workspace/pipeline /workspace/analysis /workspace/tests_harness /workspace/sandbox_template/app

# Caches only. artifacts/ is immutable raw experimental data (AGENTS.md).
clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__ build_batch codeql_dbs sandbox_template/app/generated_endpoint.py /tmp/tool_versions.txt /tmp/codeql_packs.json
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

sandbox-up:
	cd sandbox_template && docker compose up -d --build

sandbox-down:
	cd sandbox_template && docker compose down

sandbox-logs:
	cd sandbox_template && docker compose logs -f

# Phase 3: run pipeline/evaluate.py inside the pinned eval image.
# The repo stays read-only; only /tmp, the results dir, and the work dir
# (including per-artifact sandbox copies staged by the dynamic stage) are
# tmpfs mounts. Results are copied out to results/ on the host.
# Only eval-smoke runs with --network=none: the sca stage (pip-audit) and the
# PyPI slopsquatting check need the network, so eval keeps the default bridge.

EVAL_IMAGE := ai-sec-eval:latest
EVAL_RUN_ID ?= 036340a9-1d07-43a8-bd28-c2d5650b90e7
EVAL_RULES_DIR := /opt/semgrep-rules
EVAL_CONTAINER_EVAL := phase3-eval
EVAL_CONTAINER_SMOKE := phase3-eval-smoke

eval: build-eval-image
	@mkdir -p "$(CURDIR)/results"
	@chmod 777 "$(CURDIR)/results" || true
	docker run --rm \
		--name $(EVAL_CONTAINER_EVAL) \
		-e EVALUATOR_GIT_COMMIT=$(EVALUATOR_GIT_COMMIT) \
		--read-only \
		--tmpfs /tmp:rw,size=2048m \
		--tmpfs /opt/pip-audit-tmp:rw,exec,size=256m \
		--cap-drop=ALL \
		--memory=8g \
		--cpus=2 \
		--workdir /workspace \
		-v "$(CURDIR)":/workspace:ro \
		-v "$(CURDIR)/results":/host-results \
		$(EVAL_IMAGE) \
		sh -c 'set -e; \
		mkdir -p /tmp/codeql-cache /tmp/eval-results /tmp/eval-work /tmp/repo; \
		cp -R /workspace/pipeline /workspace/corpus /workspace/sandbox_template /workspace/taxonomies /tmp/repo/; \
		cd /tmp/repo; \
		PYTHONDONTWRITEBYTECODE=1 python -m pipeline.evaluate \
		--run-id $(EVAL_RUN_ID) \
		--artifacts-root /workspace/artifacts/runs \
		--corpus-root /tmp/repo/corpus \
		--sandbox-root /tmp/repo/sandbox_template \
		--rules-dir $(EVAL_RULES_DIR) \
		--output-root /tmp/eval-results/evaluation \
		--work-dir /tmp/eval-work \
		--summary-path /tmp/eval-results/evaluation_summary.json \
		--stages dynamic,semgrep,sca,codeql \
		--pytest-timeout-seconds 600 \
		--semgrep-timeout-seconds 300 \
		--codeql-timeout-seconds 1800 \
		--pip-audit-timeout-seconds 300 \
		--pip-audit-tmpdir /opt/pip-audit-tmp; \
		rm -f /host-results/evaluation_summary.json; \
		rm -rf /host-results/evaluation; \
		mkdir -p /host-results/evaluation; \
		cp /tmp/eval-results/evaluation_summary.json /host-results/; \
		cp -R /tmp/eval-results/evaluation /host-results/; \
		cat /tmp/eval-results/evaluation_summary.json; \
		cat /tmp/eval-results/evaluation/evaluations.jsonl'

eval-smoke: build-eval-image
	@mkdir -p "$(CURDIR)/results"
	@chmod 777 "$(CURDIR)/results" || true
	docker run --rm \
		--name $(EVAL_CONTAINER_SMOKE) \
		-e EVALUATOR_GIT_COMMIT=$(EVALUATOR_GIT_COMMIT) \
		--network=none \
		--read-only \
		--tmpfs /tmp:rw,size=512m \
		--cap-drop=ALL \
		--memory=4g \
		--cpus=2 \
		--workdir /workspace \
		-v "$(CURDIR)":/workspace:ro \
		-v "$(CURDIR)/results":/host-results \
		$(EVAL_IMAGE) \
		sh -c 'set -e; \
		mkdir -p /tmp/codeql-cache /tmp/eval-results /tmp/eval-work /tmp/eval-smoke /tmp/repo; \
		cp -R /workspace/pipeline /workspace/corpus /workspace/sandbox_template /workspace/taxonomies /tmp/repo/; \
		cd /workspace; \
		PYTHONDONTWRITEBYTECODE=1 python -c "import sys; from pathlib import Path; from pipeline.schemas import Arm; from tests_harness.test_evaluate import _write_artifact; [print(_write_artifact(Path(sys.argv[1]), arm=arm)) for arm in Arm]" /tmp/eval-smoke; \
		cd /tmp/repo; \
		PYTHONDONTWRITEBYTECODE=1 python -m pipeline.evaluate \
		--run-id $(EVAL_RUN_ID) \
		--artifacts-root /tmp/eval-smoke \
		--corpus-root /tmp/repo/corpus \
		--sandbox-root /tmp/repo/sandbox_template \
		--rules-dir $(EVAL_RULES_DIR) \
		--output-root /tmp/eval-results/evaluation \
		--work-dir /tmp/eval-work \
		--summary-path /tmp/eval-results/evaluation_summary_smoke.json \
		--stages dynamic,semgrep,codeql \
		--no-pypi \
		--pytest-timeout-seconds 600 \
		--semgrep-timeout-seconds 300 \
		--codeql-timeout-seconds 1800; \
		rm -f /host-results/evaluation_summary_smoke.json; \
		rm -rf /host-results/evaluation; \
		mkdir -p /host-results/evaluation; \
		cp /tmp/eval-results/evaluation_summary_smoke.json /host-results/; \
		cp -R /tmp/eval-results/evaluation /host-results/; \
		cat /tmp/eval-results/evaluation_summary_smoke.json; \
		cat /tmp/eval-results/evaluation/evaluations.jsonl'
