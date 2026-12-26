# Experiment code bundle (30 November 2026)

This ZIP consolidates the maintained experiment runner, finite XACML dataset generator, graph/SMT framework, retained paper-study drivers, their small input datasets, and frozen reference-study artifacts. It does **not** contain or modify `journal-paper/main.tex`.

## Start here

1. Extract the ZIP.
2. Read [the detailed change log](CHANGELOG.md) and the run instructions below.
3. Install the recorded Python dependencies and JDK 21.
4. Run the short environment checks before selecting an experiment.

The current packaged run is scoped to 100 and 1,000 rules per policy. The Nov. 24 historical 100/1,000/10,000-rule run was **incomplete**; its 10,000-rule records below are retained only as historical evidence. This bundle does not resume it or represent it as a completed evaluation. See [the retained-run note](prior-run-evidence/README.md).

## What is included

- `draft_v2_graph_smt/`: experiment CLI, policy generator and validator, ABAC graph/SMT implementation, study drivers, schemas, source data, tests, and small historical result tables.
- `journal-paper/artifacts/`: only files named by each frozen artifact manifest; no manuscript or paper PDF.
- `prior-run-evidence/corpus-scaling-20261124/`: compact, hash-bound source changes, generator configurations, ledgers, observations, and stop receipts. The large generated XML/output archive is omitted.
- `PATCHES/package-portability.diff`: package-only portability changes against the canonical workspace source.
- `requirements-runtime.txt`: dependency versions observed in the Nov. 24 experiment environment. The original `pyproject.toml` pin is preserved and its difference is explained below.

## Install and check

The recorded host was macOS arm64 with Python 3.14.5 and SapMachine JDK 21.0.13.1. Python 3.11+ and JDK 21 are required; byte-for-byte or timing replay should use the recorded versions and platform. Linux supports most workflows. Round 2 reports `UNSUPPORTED` without `/proc/cpuinfo`. Native Windows is not a supported target; use WSL2 if needed.

From the extracted bundle root:

    python3 -m venv .venv
    . .venv/bin/activate
    python -m pip install --upgrade pip setuptools wheel
    python -m pip install -r requirements-runtime.txt
    python -m pip install --no-deps -e draft_v2_graph_smt

The historical project metadata pins `z3-solver==5.0.0.0`, while the retained xacBench run recorded `z3-solver==4.16.0.0`. Runtime requirements intentionally use the recorded 4.16.0.0. Install with `--no-deps` so pip does not replace it with the historical pin. This packaging note does not alter `pyproject.toml`.

The included Java generator JAR is ready to run. Check prerequisites and list workflows:

    cd draft_v2_graph_smt
    python run_experiments.py list
    python run_experiments.py doctor

To rebuild the JAR, install JDK 21 and run from the project directory:

    sh tools/xacbench/build.sh

Optional development dependency: `python -m pip install -r ../requirements-dev.txt`. This installs pytest but does not run it.

## Generate data and run the scaling experiment

### Generate one xacBench corpus without running the scaling study

From `draft_v2_graph_smt/`, each command writes to a new directory under `output/xacbench/`:

    python run_experiments.py generate --preset pilot --output output/xacbench/generated-100
    python run_experiments.py generate --preset followup --output output/xacbench/generated-1000

These generator-only examples create files but do not run graph/SMT validation or reproduce the paired full pipeline. Use the 100- and 1,000-rule study command below for the current experiment scope.

To generate **and validate** the 100-rule pilot, use a separate fresh output path:

    python run_experiments.py corpus --preset pilot --timeout-ms 5000 --worker-wall-seconds 900 --output output/xacbench/validated-pilot-100

The corpus workflow checks import, feasibility, graph/SMT cleanup, safety repair, must-allow preservation, and generated manifests. Validation takes substantially longer than generation alone.

### Run the 100/1,000-rule end-to-end study

This study measures full-pipeline scaling and compares cleanup before repair with direct repair. It generates paired layouts and safety variants using the study's fixed 96-subject, 96-resource, five-level domains at each size.

    python run_experiments.py study corpus-scaling --sizes 100,1000 --seeds 20261117,20261118,20261119 --repeats 3 --warmups 1 --timeout-ms 5000 --worker-wall-seconds 3600 --audit-wall-seconds 7200 --budget-hours 24

The default run is long-running: pilot studies and audits precede measured repetitions, workers run serially, each pipeline worker may run for up to one hour, each audit up to two hours, and the overall cap is 24 hours. The run may end `INCOMPLETE` at the cap. Incomplete rows remain in the ledger and are excluded from paired summaries. A timeout or missing repetition is not a successful result. Output goes under `output/paper-studies/`; set `--output output/paper-studies/<new-name>` to choose a fresh path.

Use `--seeds`, `--repeats`, `--warmups`, `--timeout-ms`, `--worker-wall-seconds`, `--audit-wall-seconds`, and `--budget-hours` to scope the run. For a short code-path smoke, use generator-only commands instead of the full study.

When `../journal-paper/main.tex` exists, the wrapper automatically records its byte hash. This extracted experiment-only bundle has no manuscript, so its receipt marks the guard disabled and makes no preservation claim. You may pass `--protected-manuscript /absolute/path/to/main.tex` explicitly; a specified but missing file is an error.

### Other retained workflows

Run `python run_experiments.py list` to see all workflows. The CLI supports `generate`, `corpus`, and `study <name>` including accuracy, scaling, benchmarks, journal validation/confirmatory, Round 2, Round 4, composition, scale sessions, and corpus scaling. Confirmatory, artifact, and scaling studies can take a long time. Historical benchmarks require matching flat `.manifest.json`, `.xml`, and `.schema.json` files; nested xacBench output is not a valid benchmark input.

Studies write to `draft_v2_graph_smt/output/`. Package a completed run with:

    python run_experiments.py package output/paper-studies/<RUN_ID>

## What changed and what did not

The Nov. 24 experiment changes are recorded in the original [implementation diff](prior-run-evidence/corpus-scaling-20261124/checks/implementation/implementation.diff), manifest, hashes and verification receipt. Nov. 30 packaging-only changes are listed in [CHANGELOG.md](CHANGELOG.md) and the patch. Canonical sources and the manuscript remain untouched.

This ZIP does not claim a completed 100/1,000-rule campaign. Do not pool the earlier 25-rule implementation smoke, interrupted-run pilots, or historical observations with new measured repetitions.
