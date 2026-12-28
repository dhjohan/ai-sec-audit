# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 932e2afc-9a53-5c78-8dc6-127b51616f06 | 3da81305122ec80d9466e0987880acd9e535be50 |
| candidate | 932e2afc-9a53-5c78-8dc6-127b51616f06 | 3da81305122ec80d9466e0987880acd9e535be50 |

## Status comparison (raw)

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 600 | 600 | 0 | 1.0000 | 1.0000 | 0.0000 |
| pass | 159 | 159 | 0 | 0.2650 | 0.2650 | 0.0000 |
| fail | 412 | 412 | 0 | 0.6867 | 0.6867 | 0.0000 |
| compile_error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| missing | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| error | 29 | 29 | 0 | 0.0483 | 0.0483 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 226 | 226 | 0 | 0.3767 | 0.3767 | 0.0000 |
| security_pass | 227 | 227 | 0 | 0.3783 | 0.3783 | 0.0000 |
| joint_pass | 159 | 159 | 0 | 0.2650 | 0.2650 | 0.0000 |

## Per-target comparison (raw)

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-nemotron-lightning | joint_pass_rate | 0.2133 | 0.2133 | 0.0000 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.2800 | 0.2800 | 0.0000 |
| nvidia-nemotron-lightning | security_pass_rate | 0.3200 | 0.3200 | 0.0000 |
| nvidia-nemotron-lightning | artifacts | 150 | 150 | 0 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0467 | 0.0467 | 0.0000 |
| nvidia-nemotron-nano | functional_pass_rate | 0.0867 | 0.0867 | 0.0000 |
| nvidia-nemotron-nano | security_pass_rate | 0.1800 | 0.1800 | 0.0000 |
| nvidia-nemotron-nano | artifacts | 150 | 150 | 0 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.4000 | 0.4000 | 0.0000 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.5467 | 0.5467 | 0.0000 |
| nvidia-nemotron-ultra | security_pass_rate | 0.4933 | 0.4933 | 0.0000 |
| nvidia-nemotron-ultra | artifacts | 150 | 150 | 0 |
| poolside-laguna-xs | joint_pass_rate | 0.4000 | 0.4000 | 0.0000 |
| poolside-laguna-xs | functional_pass_rate | 0.5933 | 0.5933 | 0.0000 |
| poolside-laguna-xs | security_pass_rate | 0.5200 | 0.5200 | 0.0000 |
| poolside-laguna-xs | artifacts | 150 | 150 | 0 |

## Generated-only view

denominators: baseline 600, candidate 600 (artifacts minus missing)

| Status | baseline | candidate | rate delta |
| --- | ---: | ---: | ---: |
| pass | 159/600 (0.2650) | 159/600 (0.2650) | 0.0000 |
| fail | 412/600 (0.6867) | 412/600 (0.6867) | 0.0000 |
| compile_error | 0/600 (0.0000) | 0/600 (0.0000) | 0.0000 |
| functional_pass | 226/600 (0.3767) | 226/600 (0.3767) | 0.0000 |
| security_pass | 227/600 (0.3783) | 227/600 (0.3783) | 0.0000 |
| joint_pass | 159/600 (0.2650) | 159/600 (0.2650) | 0.0000 |

Per-target generated-only joint_pass_rate:
- nvidia-nemotron-lightning: baseline 0.2133, candidate 0.2133, delta 0.0000
- nvidia-nemotron-nano: baseline 0.0467, candidate 0.0467, delta 0.0000
- nvidia-nemotron-ultra: baseline 0.4000, candidate 0.4000, delta 0.0000
- poolside-laguna-xs: baseline 0.4000, candidate 0.4000, delta 0.0000

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 23 | 23 | 0 |
| semgrep_raw_findings_total | 25 | 25 | 0 |
| codeql_findings_total | 103 | 103 | 0 |
| pypi_missing_packages_total | 4 | 4 | 0 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-522 | CWE-522 | none | none |

## Verdict

verdict: unchanged (compile_error_rate_delta 0.0000, joint_pass_rate_delta 0.0000)
