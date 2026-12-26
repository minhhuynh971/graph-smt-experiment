# Change log and file guide

## 2026-11-30 — portable experiment bundle

Assembled from `draft_v2_graph_smt` and freeze-listed composition and scale-session artifacts. Framework, generator, and retained result files are copied into this bundle; canonical workspace files were not edited.

### Package-only code adjustments

These changes exist only in the bundled copy and appear in `PATCHES/package-portability.diff`:

1. The corpus-scaling wrapper accepts `--protected-manuscript PATH`. An explicit path must exist and is byte-hash checked. Without an explicit path, it checks the adjacent `journal-paper/main.tex` only if present. A clean experiment-only extraction therefore runs without a manuscript.
2. `manuscript-preservation.json` and `summary.json` distinguish an active hash guard from no guard. With no guard, verification values are `null` instead of an unsupported preservation claim.
3. The results consolidator accepts a disabled guard only when the receipt makes no preservation claim; its audit and report record the guard status.
4. The packaged corpus-scaling default and documented command are limited to 100 and 1,000 rules per policy. The underlying study code remains parameterized; no 10,000-rule one-off config or generated output is included.
5. Rebuilt the included generator JAR from its included Java source with JDK 21 during the short generator-only checks. The JAR is a derived binary; its source code was not changed in this packaging pass.

Other additions are runtime requirements, run instructions, validation record, manifest, and compact run provenance. The bundle root README is the operator guide; the short framework README points back to it, instead of duplicating the legacy checkout README. The historical project dependency pin is unchanged.

## 2026-11-24 — experiment implementation included here

The implementation snapshot is described by `prior-run-evidence/corpus-scaling-20261124/checks/implementation/implementation-manifest.json` and `implementation.diff`. In brief, it:

- Adds a 100/1,000/10,000-rule scaling study with deterministic seeds, fixed finite domains, distributed and terminal-cluster layouts, and insert/delete, forbidden-path, and protected-state-modification scenarios.
- Compares `cleanup-first` and `direct-repair` using the same downstream pipeline. It records phases, query counts, workflow time, memory, provenance, and paired decision-mask agreement.
- Extends xacBench with terminal duplicate clusters and study layouts; updates validation, protocol docs, and control coverage.
- Uses serial workers, pilot/audit gates, 5-second SMT query limits, 1-hour pipeline worker limits, 2-hour audit worker limits, and a 24-hour default total budget.

The retained Nov. 24 run was stopped before repeated measurements. It generated 72 policies (266,400 source rules), recorded 18 passing pilot pairs, 17 passing full audits, two timed-out full audits, and **zero measured pairs**. Its first 10,000-rule distributed baseline audit passed, but the study is incomplete. See `prior-run-evidence/corpus-scaling-20261124/STOPPED-SUMMARY.md`. The ZIP does not fill in any missing run outcome.

## Included paths

| Path | Purpose |
|---|---|
| `draft_v2_graph_smt/run_experiments.py` | Single CLI for data generation and retained studies |
| `draft_v2_graph_smt/tools/xacbench/` | Java generator, validator, presets and built JAR |
| `draft_v2_graph_smt/src/` | Graph, SMT, policy, repair and safety implementation |
| `draft_v2_graph_smt/experiments/` | Study drivers and corpus-scaling consolidation |
| `draft_v2_graph_smt/data/`, `schemas/`, `independent_oracle/` | Inputs and independent finite/reference oracles |
| `draft_v2_graph_smt/docs/`, `results/`, `tests/` | Protocols, retained results and regression-test source |
| `journal-paper/artifacts/` | Freeze-listed artifact inputs/drivers; no `main.tex` |
| `prior-run-evidence/` | Compact Nov. 24 provenance and incomplete-run records |
| `PATCHES/package-portability.diff` | Exact delta from canonical framework code and workflow docs |
| `MANIFEST.sha256` | Per-file SHA-256 integrity manifest |
