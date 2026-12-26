# graph-smt-experiment

Experiment code for **typed graph filtering, SMT verification, and finite-state repair of permit-only ABAC (XACML) policies**. The repository contains the Python package `abac_filter_verify`, the xacBench finite XACML policy generator, the experiment and study drivers, small input datasets, and the result tables used in the accompanying journal paper.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/abac_filter_verify/` | Core library: policy normalization, typed graph construction, Z3-based SMT verification, containment, safety checks, rewriting and repair, certificates |
| `run_experiments.py` | Command-line entry point for generation, validation, studies and packaging |
| `tools/xacbench/` | Java XACML policy generator (prebuilt JAR plus `build.sh`) |
| `experiments/` | Study drivers: accuracy, scaling, benchmarks, corpus scaling, journal validation and confirmatory runs, Round 2 and Round 4 studies, table rendering |
| `scripts/` | Extra study scripts (Round 3 ablation and stress, multi-constraint study, optimization-equivalence check) |
| `independent_oracle/` | Independent reference oracle used to cross-check results |
| `tests/` | pytest suite with fixture policies and a reference implementation |
| `data/` | Small input datasets (`typed`, `continue`, `generated`) |
| `results/` | Frozen result tables, metadata and reports from earlier runs |
| `schemas/` | JSON schemas for generated artifacts |
| `docs/` | Semantic contract, empirical protocol, theorem-to-implementation map, study configurations |
| `PATCHES/` | Portability changes applied when packaging |

Generated output is written to `output/`, which is excluded from git.

## Requirements

- Python 3.11 or newer
- JDK 21 (only needed for the xacBench generator)
- macOS or Linux. Native Windows is not supported, so use WSL2 there. The Round 2 study reports `UNSUPPORTED` on systems without `/proc/cpuinfo`.

The reference environment was macOS arm64 with Python 3.14.5 and SapMachine JDK 21.0.13.1. To reproduce results byte for byte, or to compare timings, use the same versions.

## Installation

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements-runtime.txt
python -m pip install --no-deps -e .
```

`pyproject.toml` pins `z3-solver==5.0.0.0`, but the recorded experiment runs used `z3-solver==4.16.0.0`. `requirements-runtime.txt` installs 4.16.0.0, and `--no-deps` stops pip from replacing it with the pinned version.

For tests, also run `python -m pip install -r requirements-dev.txt`, which installs pytest.

## Quick check

```sh
python run_experiments.py list     # list available workflows
python run_experiments.py doctor   # check Python, Java and dependencies
python -m pytest -q                # run the test suite
```

To rebuild the generator JAR, run `sh tools/xacbench/build.sh`.

## Usage

### Generate a policy corpus

```sh
python run_experiments.py generate --preset pilot    --output output/xacbench/generated-100
python run_experiments.py generate --preset followup --output output/xacbench/generated-1000
```

### Generate and validate a corpus

```sh
python run_experiments.py corpus --preset pilot --timeout-ms 5000 \
  --worker-wall-seconds 900 --output output/xacbench/validated-pilot-100
```

This checks import, feasibility, graph/SMT cleanup, safety repair, must-allow preservation and the generated manifests. It takes much longer than generation alone.

### Corpus-scaling study (100 and 1,000 rules)

```sh
python run_experiments.py study corpus-scaling --sizes 100,1000 \
  --seeds 20261117,20261118,20261119 --repeats 3 --warmups 1 \
  --timeout-ms 5000 --worker-wall-seconds 3600 --audit-wall-seconds 7200 --budget-hours 24
```

This study measures full-pipeline scaling and compares cleanup-before-repair with direct repair. It can run for up to 24 hours. Timed-out or incomplete rows stay in the ledger and are left out of the paired summaries. Results go to `output/paper-studies/`.

### Other studies

`python run_experiments.py study <name>` also runs `accuracy`, `scaling`, `benchmarks`, the journal validation and confirmatory studies, the Round 2 and Round 4 studies, and others. Use `list` to see all of them. To package a finished run:

```sh
python run_experiments.py package output/paper-studies/<RUN_ID>
```

### Reproduce the journal evidence

```sh
./reproduce_journal.sh
```

This script runs the test suite, the journal validation and confirmatory studies, the Round 2 and Round 4 studies, the semantic taxonomy and literature audit, and then renders the tables and evidence manifest into `results/`.

## Further documentation

- `docs/experiment-workflows.md` explains each workflow in detail.
- `docs/empirical-protocol.md` and `docs/semantic-contract.md` describe the experimental protocol and the policy semantics.
- `docs/theorem-implementation-map.md` maps the paper's theorems to the code.
- `docs/result-fields.md` describes the columns in the result tables.
- `CHANGELOG.md` and `VALIDATION.md` record packaging changes and validation notes.
- `PACKAGE-README.md` is the original bundle README. Its paths are written relative to the bundle root.

## Notes

- The November 24 historical run with 100, 1,000 and 10,000 rules did not finish, and its 10,000-rule records are not reported as a completed evaluation. The current scope is 100 and 1,000 rules per policy.
- Do not pool smoke runs, interrupted pilots or historical observations with new measured repetitions.

## License

Released under the [MIT License](LICENSE).
