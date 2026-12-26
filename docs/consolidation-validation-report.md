# Consolidation validation report

**Validation date:** 2026-11-17  
**Canonical entrypoint:** [`run_experiments.py`](../run_experiments.py)  
**Workflow guide:** [`experiment-workflows.md`](experiment-workflows.md)

## Validation environment

The completed runs used Python 3.14.5, Z3 4.16.0.0, defusedxml 0.7.1, and JDK 21.0.13.0.3 on macOS 27.2.1 arm64. Corpus runs used the explicit experiment environment. The framework's historical `pyproject.toml` pin remains Z3 5.0.0.0; it was not changed.

## Consolidation checks

- Canonical generator and consolidation checks: **13 passed, 8 subtests passed**. Coverage included CLI invocation from another working directory, fresh-output protection, configuration-derived completion counts, failure/incomplete status handling, and protocol/source hash enforcement.
- Legacy `xacBench` build delegation and migration pointers were exercised. The separate package command completed and produced a ZIP with a SHA-256 sidecar.
- The shared CLI records command, configuration and source hashes, environment, timestamps, status, exit code, logs, and portable run artifacts. Validation output is separated from generated corpus inputs.

## Corpus runs

Each preset requested four datasets (one baseline and three safety variants); the runner reported four expected and four generated datasets. Both runs used the pilot/follow-up corpus configuration and the 5,000 ms query timeout with the 900 second worker wall limit.

| Fresh run | Result | Recorded checks |
| --- | --- | --- |
| [`20261117T045816Z-77234d72`](../output/xacbench/20261117T045816Z-77234d72/summary.json) (pilot, 100 rules) | PASS, 4/4 | Baseline: 100 feasible source rules, 12 independently redundant, 6 graph removals, 8 exact-all removals. All safety variants were certified safe; each lost 5 Permit inputs and lost 0 must-allow inputs. No inconclusive cases or excluded source rules. |
| [`20261117T045852Z-3b8b1344`](../output/xacbench/20261117T045852Z-3b8b1344/summary.json) (follow-up, 1,000 rules) | PASS, 4/4 | Baseline: 1,000 feasible source rules, 120 independently redundant, 60 graph removals, 80 exact-all removals. All safety variants were certified safe; each lost 5 Permit inputs and lost 0 must-allow inputs. No inconclusive cases or excluded source rules. |

Graph and exact-all outputs were independently checked for final equivalence. Generated input hashes were unchanged by validation in both runs. These policies are synthetic instances in the supported finite fragment; they do not reproduce the source healthcare policy's bag semantics or statistical distribution. Timings in these runs are single local sequential diagnostics, without warmups or randomized order, and do not support a speedup claim.

## Retained paper studies

| Fresh run | Result | Evidence |
| --- | --- | --- |
| [`20261117T045840Z-56e9247e`](../output/paper-studies/20261117T045840Z-56e9247e/summary.json) (accuracy) | PASS | Typed input: 11 rules, 7 candidates, 7 true positives, 0 false positives, 1 false negative; precision 1.0, independent recall 0.875, and final equivalence true. |
| [`20261117T045840Z-1695baed`](../output/paper-studies/20261117T045840Z-1695baed/summary.json) (composition) | PASS | Two cases, 12 valuations per case. Ran from an isolated copy of the frozen inputs, protocol, library, and driver. |
| [`20261117T045840Z-3e512cdc`](../output/paper-studies/20261117T045840Z-3e512cdc/summary.json) (journal validation, size 10) | PASS | Participant sets equal; no loss outside guard; repair monotonic; normalization equivalent; all cases certified safe. |
| [`20261117T045840Z-3234aad9`](../output/paper-studies/20261117T045840Z-3234aad9/summary.json) (Round 2 validation) | UNSUPPORTED | The frozen driver reads `/proc/cpuinfo` unconditionally, which is unavailable on this macOS host. The run records the driver hash and does not fabricate host metadata or alter the frozen source. |

The package command was also exercised on the accuracy run. It produced a 28-file package, ZIP, and checksum under [`20261117T050613Z-92431e9c`](../output/paper-studies/20261117T050613Z-92431e9c/packaging.json).

## Exposed studies not rerun

The shared entrypoint exposes these workflows, but this validation did not execute them: scaling generation, historical benchmarks, journal-confirmatory, Round 4 participant, and scale-sessions. The benchmark workflow still requires its documented flat manifest/XML/schema inputs. These workflows should not be described as validated by this report.

## Retained evidence integrity

After writing this report, the recorded integrity baseline was rechecked against its 431 retained files. All 431 hashes matched. `journal-paper/main.tex` still has SHA-256 `3063d7d16a4b5132cbb7645a1f028d38966c8e9b5ca3957982a978f2f6577cde`. The baseline and latest comparison are [`consolidation-retained-integrity-baseline.json`](consolidation-retained-integrity-baseline.json) and [`consolidation-integrity-result.json`](consolidation-integrity-result.json). The baseline also covers the retained protocols, study outputs, and existing validated xacBench corpus and archive.
