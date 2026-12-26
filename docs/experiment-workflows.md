# Experiment workflows

Run the consolidated entrypoint from any working directory:

    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py list
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py doctor
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py generate --preset pilot
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py corpus --preset pilot
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py corpus --preset followup
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py corpus --config /path/to/custom.properties
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py study accuracy
    python /absolute/path/to/draft_v2_graph_smt/run_experiments.py study composition

generate writes datasets only. corpus generates datasets and validates each one. Both accept --output to select a new directory below output/xacbench; the path must not exist. Corpus execution also accepts --timeout-ms and --worker-wall-seconds. The default query timeout is 5,000 ms and default worker wall limit is 900 seconds.

Each corpus execution derives its expected completion count from safety_instances_per_family in the selected Java properties file: one baseline plus three safety families for each configured instance. pilot and followup are defaults; a custom properties file takes precedence. The generator rejects invalid rule budgets and writes its effective configuration in corpus.json.

## Paper studies

### Generated corpus scaling and initial-cleanup ablation

    python run_experiments.py study corpus-scaling --sizes 100,1000

The bundled study defaults to 100 and 1,000 **source rules per policy** with
96 subject values, 96 resource values and five fixed integer levels at every
size. It retains distributed background redundancy and adds a terminal-duplicate
cluster; subsets and union motifs remain isolated background cases. Each size
and layout has a baseline and three separate exact singleton safety scenarios.
All XML is produced by the Java generator; never edit generated inputs.

Both arms share the same pipeline after the initial-cleanup choice. The direct
arm records `initial_normalization: null`, explicitly indicating skipped cleanup.
Total timing starts at schema/XML loading and ends at the final certificate.
Imports, input hashing, scenario JSON reading, independent post-timing audits,
generation and serialization are excluded. Process peak RSS is sampled at the
workflow end; SMT-LIB encoding bytes are measured afterward.

The pilot uses seed 20261117 and precedes replication. Cells passing both arms
and independent baseline/case audits expand to seeds 20261117, 20261118 and
20261119, one excluded warmup pair and three measured pairs per seed. Workers
are serial and first-arm order alternates. Default limits: 5 seconds per SMT
query, 1 hour per pipeline worker, 2 hours per audit worker, and 24 hours overall.
Incomplete observations are retained and excluded from paired effect summaries.

The study executes a frozen source snapshot and stores `protocol.json`,
`decisions.jsonl`, `run-ledger.jsonl`, generator inputs/witnesses/hashes, raw
observations, phase costs, receipts, plots and a consolidated `report.md` under
the new paper-study output directory. Historical corpora/timings and
`journal-paper/main.tex` remain unchanged.

For a smaller smoke execution or explicit limits:

    python run_experiments.py study corpus-scaling --sizes 100 --seeds 20261117 --repeats 1 --warmups 0 --budget-hours 1

`--timeout-ms`, `--worker-wall-seconds`, `--audit-wall-seconds`, `--budget-hours`,
`--seeds`, `--repeats` and `--warmups` configure this study without changing the
retained studies' protocols. Domains remain fixed within a study.

    python run_experiments.py study accuracy
    python run_experiments.py study scaling --sizes 25,50,100 --rhos 0.05,0.25,0.50,0.90
    python run_experiments.py study benchmarks --data-dir /path/to/flat-benchmark-data --repeats 5 --warmups 1
    python run_experiments.py study journal-validation --sizes 10
    python run_experiments.py study journal-confirmatory
    python run_experiments.py study round2-validation
    python run_experiments.py study round4-participant
    python run_experiments.py study composition
    python run_experiments.py study scale-sessions

Every study gets a fresh directory under output/paper-studies. The runner stores a log, execution metadata, source and input hashes, and a source snapshot with the results. It keeps each driver's configured timeouts, seeds, warmups, repetitions, strategies, and session order. Confirmatory, Round 4, composition, and scale-session executions can be expensive; the list command marks relative cost. Run only the studies needed for the current evaluation.

The historical benchmark workflow expects a flat folder of matching *.manifest.json, *.xml, and *.schema.json files. A nested xacBench corpus is not a valid benchmark input unless an explicit flattening adapter is implemented. study scaling creates compatible flat inputs.

Round 2 is reported as UNSUPPORTED on hosts without /proc/cpuinfo. Its frozen driver reads that path unconditionally. The wrapper does not fabricate CPU metadata or change its executing source.

The composition driver runs from an isolated copy of its frozen inputs, protocol, library, and driver. The scale-session driver also runs from a fresh isolated copy. The wrapper copies only paths listed in the scale-session freeze manifest, plus the unchanged driver and freeze file, so its refusal to reuse an existing execution-start.json remains effective. Hash and environment checks stay active.

## Output and packaging

Corpus runs go in output/xacbench; paper studies go in output/paper-studies. A run directory contains execution.json with UTC timestamps, environment, config, source hashes, exit code, and status; logs/; source-snapshot/; result files; and, for corpus runs, separate inputs/ and validation/ trees. The validation workers receive their output path explicitly, so input manifests and datasets remain unchanged. A SHA-256 file manifest, portable ZIP, and ZIP checksum accompany each run.

To make another portable package directory from a completed run:

    python run_experiments.py package output/paper-studies/RUN_ID

The package command copies the completed run into a new output directory and writes a ZIP and checksum there. Never point --output at results/, docs/protocols/, journal-paper/, or the existing xacBench archive; output paths are restricted to the two new output roots and must be fresh.

Existing results under results/, frozen protocols, source snapshots, artifact runs, and xacBench/paper-profile/output/validated-corpus/ remain historical evidence. New executions are stored separately and must be cited as fresh runs, not historical measurements. journal-paper/main.tex is not modified.

## Environment

The historical framework environment remains defined by pyproject.toml and its z3-solver==5.0.0.0 pin. Do not silently replace it. The separately documented environment associated with the validated xacBench corpus was Python 3.14.5, Z3 4.16.0.0, defusedxml 0.7.1, and JDK 21.0.13.0.3 on macOS arm64. tools/xacbench/requirements-experiment.txt lists the Python packages for that experiment environment. Java dataset generation needs JDK 21. For byte-for-byte or timing-sensitive reproduction, use the recorded versions and platform. doctor reports the active environment before execution.

The generated policies are new synthetic policies in the supported finite fragment. They do not preserve the source healthcare policy's bag semantics or statistical distribution. Existing historical study files retain their own protocol limits; the xacBench query and worker limits are used only for the xacBench corpus.
