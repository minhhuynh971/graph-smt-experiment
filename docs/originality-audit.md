# Reproducible Originality Audit

Audit date: **2026-10-29**
Scope: access-control policy analysis, change impact, graph filtering,
monitoring, refinement, repair, and post-repair normalization.

## Discovery record

`experiments/run_literature_audit.py` fixes five English bibliographic queries,
the 2000–2026 publication interval, and twenty returned records per query for
Crossref and OpenAlex. It retains the raw responses, URLs, query strings,
hashes, and a deduplicated screening sheet. The latest frozen-query rerun on
2026-10-29 could not reach either API because the network proxy returned HTTP
403 for every query. The ten failure records are preserved in
`results/literature-audit/manifest.json`; they are not silently converted into
an absence finding.

The executable fallback imported the 47 records in the committed bibliography
and marked 40 automatically relevant by title. Thirteen cited systems then
received the source-level feature assessment below. This supports a bounded
audit of the closest systems already cited by the manuscript. It does not
support an exhaustive-absence or priority claim. The API search must be rerun
in a network environment before submission and every retained new system must
receive the same assessment.

## Screening rules

Include work whose title, abstract, or full text reports a method for
access-control policy analysis, verification, monitoring, change impact,
refinement, repair, or closely related authorization enforcement. Exclude an
item only when it uses “policy,” “graph,” or “repair” in an unrelated domain,
contains no access-control method, or duplicates a retained work. Record an
unclear item as unresolved rather than excluded.

## Feature definitions

The comparison uses three values: **reported**, **adjacent/partial**, and **not
reported in the examined source**. The last value is scoped to the examined
paper and is not an assertion that the authors never implemented the feature.

1. **Occurrence identity:** distinct normalized duplicate occurrences remain
   independently addressable across source, graph, solver, and audit records.
2. **Structural screen:** a non-SMT structural or graph test soundly reduces an
   exact query set.
3. **Exact deletion gate:** a whole-policy logical query certifies that one
   deletion changes no decision.
4. **Compiled monitor:** an independently defined trace property is compiled
   into finite enforcement state.
5. **Exact participant gate:** every rule not structurally rejected is checked
   for intersection with a history-aware terminal guard.
6. **Deliberate restriction:** the method intentionally removes authorization
   to satisfy a constraint.
7. **Post-repair renormalization:** equivalence-certified redundancy removal is
   rerun after restrictive repair.
8. **Distinct records:** equivalence and safety outcomes have different typed
   postconditions or certificate classes.

## Source-level feature ledger

The machine-readable ledger is
`results/literature-audit/originality-feature-ledger.csv`. Its evidence column
names the paper and DOI used for the judgment. The closest components found in
the bounded corpus are:

- Margrave and later XACML SMT analysis provide exact policy/change queries,
  but do not report the combined history-aware repair pipeline
  (`10.1145/1062455.1062502`, `10.1016/j.cose.2017.01.009`).
- EXAM combines a structural filter with exact access-control analysis, making
  it the closest precedent for the filter-then-exact pattern
  (`10.1007/s10207-010-0106-1`).
- GABAC and the graph formalization work provide graph-centric ABAC analysis,
  without reporting the full monitor-to-repair composition
  (`10.1007/978-3-031-65172-4_1`, `10.1007/s10207-025-01130-z`).
- Cheminod et al., Eiers et al., and Restricter provide refinement, repair, or
  tightening precedents; these bound any claim of novelty for deliberate
  restriction (`10.1016/j.cose.2018.09.013`,
  `10.1145/3597926.3598078`, `10.1007/978-3-032-22752-2_6`).
- Usage-control and obligation-monitor work provides monitor compilation and
  runtime-enforcement precedents (`10.1007/978-0-387-73655-6_29`,
  `10.1145/2414456.2414501`).

The supported contribution claim is therefore compositional: **within this
bounded, source-checked corpus, no examined paper reports the complete chain of
occurrence-preserving representation, two sound filters with exact gates,
finite-state guard compilation, guard-local restriction, certified final
normalization, and separately typed equivalence and safety evidence.** No
component priority or exhaustive literature absence is claimed.

## Reproduction

```bash
cd draft_v2_graph_smt
.venv/bin/python experiments/run_literature_audit.py
```

An online run is complete only when `failed_searches` is empty and every
retained `manual_disposition` in `screening.csv` has a reason and source-level
feature assessment. Until then the manuscript must retain the bounded-corpus
wording.
