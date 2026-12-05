# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 036340a9-1d07-43a8-bd28-c2d5650b90e7 | 938781c1d8efc6f55cb7a45737cf534c7ddd5e81 |
| candidate | 8b1eb3c9-2b31-5c6a-ace7-fc2209e0f747 | 68529157abd599663273f5013a20aed1ec1848cc |

## Status comparison

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 369 | 369 | 0 | 1.0000 | 1.0000 | 0.0000 |
| pass | 12 | 69 | 57 | 0.0325 | 0.1870 | 0.1545 |
| fail | 57 | 205 | 148 | 0.1545 | 0.5556 | 0.4011 |
| compile_error | 295 | 91 | -204 | 0.7995 | 0.2466 | -0.5529 |
| missing | 5 | 4 | -1 | 0.0136 | 0.0108 | -0.0028 |
| error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 26 | 108 | 82 | 0.0705 | 0.2927 | 0.2222 |
| security_pass | 17 | 98 | 81 | 0.0461 | 0.2656 | 0.2195 |
| joint_pass | 12 | 69 | 57 | 0.0325 | 0.1870 | 0.1545 |

## Per-target comparison

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-nemotron-lightning | joint_pass_rate | 0.0000 | 0.1463 | 0.1463 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.0325 | 0.1626 | 0.1301 |
| nvidia-nemotron-lightning | security_pass_rate | 0.0000 | 0.2358 | 0.2358 |
| nvidia-nemotron-lightning | artifacts | 123 | 123 | 0 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0163 | 0.0650 | 0.0487 |
| nvidia-nemotron-nano | functional_pass_rate | 0.0163 | 0.0813 | 0.0650 |
| nvidia-nemotron-nano | security_pass_rate | 0.0163 | 0.1870 | 0.1707 |
| nvidia-nemotron-nano | artifacts | 123 | 123 | 0 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.0813 | 0.3496 | 0.2683 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.1626 | 0.6341 | 0.4715 |
| nvidia-nemotron-ultra | security_pass_rate | 0.1220 | 0.3740 | 0.2520 |
| nvidia-nemotron-ultra | artifacts | 123 | 123 | 0 |

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 17 | 7 | -10 |
| semgrep_raw_findings_total | 17 | 7 | -10 |
| pypi_missing_packages_total | 1 | 0 | -1 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-116, CWE-276 | CWE-522 | CWE-522 | CWE-116, CWE-276 |

## Verdict

verdict: improved (compile_error_rate_delta -0.5529, joint_pass_rate_delta 0.1545)
