# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 8b1eb3c9-2b31-5c6a-ace7-fc2209e0f747 | 68529157abd599663273f5013a20aed1ec1848cc |
| candidate | 2fea7c4b-2a05-5ca9-b3d0-bf14bc0aea58 | 37b7300aa92d41c85cfc19f2807bdbdd3b4d4d31 |

## Status comparison

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 369 | 405 | 36 | 1.0000 | 1.0000 | 0.0000 |
| pass | 69 | 79 | 10 | 0.1870 | 0.1951 | 0.0081 |
| fail | 205 | 217 | 12 | 0.5556 | 0.5358 | -0.0198 |
| compile_error | 91 | 109 | 18 | 0.2466 | 0.2691 | 0.0225 |
| missing | 4 | 0 | -4 | 0.0108 | 0.0000 | -0.0108 |
| error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 108 | 119 | 11 | 0.2927 | 0.2938 | 0.0011 |
| security_pass | 98 | 112 | 14 | 0.2656 | 0.2765 | 0.0109 |
| joint_pass | 69 | 79 | 10 | 0.1870 | 0.1951 | 0.0081 |

## Per-target comparison

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-nemotron-lightning | joint_pass_rate | 0.1463 | 0.1630 | 0.0167 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.1626 | 0.1778 | 0.0152 |
| nvidia-nemotron-lightning | security_pass_rate | 0.2358 | 0.2593 | 0.0235 |
| nvidia-nemotron-lightning | artifacts | 123 | 135 | 12 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0650 | 0.0741 | 0.0091 |
| nvidia-nemotron-nano | functional_pass_rate | 0.0813 | 0.1259 | 0.0446 |
| nvidia-nemotron-nano | security_pass_rate | 0.1870 | 0.1704 | -0.0166 |
| nvidia-nemotron-nano | artifacts | 123 | 135 | 12 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.3496 | 0.3481 | -0.0015 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.6341 | 0.5778 | -0.0563 |
| nvidia-nemotron-ultra | security_pass_rate | 0.3740 | 0.4000 | 0.0260 |
| nvidia-nemotron-ultra | artifacts | 123 | 135 | 12 |

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 7 | 7 | 0 |
| semgrep_raw_findings_total | 7 | 7 | 0 |
| pypi_missing_packages_total | 0 | 0 | 0 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-522 | CWE-522 | none | none |

## Verdict

verdict: improved (compile_error_rate_delta 0.0225, joint_pass_rate_delta 0.0081)
