# Theorem-to-Implementation Boundary

This map records which paper statements are executable in the current
artifact. It is a correspondence aid, not an external proof review.

| Paper result | Executable evidence | Boundary |
|---|---|---|
| Typed normalization correspondence | `normalize.py`, raw-source oracle, exhaustive typed tests | Strict closed Permit-only fragment |
| Exact template compilation | `monitor.py`, `independent_oracle/trace_language_oracle.py`, trace-language tests | Two-event, reset-free, exact singleton bindings |
| Conservative compiler completeness | `monitor.py`, `independent_oracle/trace_language_oracle.py`, Round 2 validation | Requires named loss approval; 54 deterministic structures and targeted controls do not establish mutation adequacy or operational prevalence |
| Deletion equivalence | `verify.py`, SMT and exhaustive tests | Finite declared request/history domain |
| Participant completeness | `participants.py`, filtered versus exact-all tests | Inconclusive results remain possible participants or abort |
| Rewrite fidelity | `rewrite.py`, SMT and finite-domain tests | Occurrence-local guard negation in the admitted complement basis |
| Monitored witness elimination | `safety.py`, complete finite-product tests | Request attributes plus generated history are the complete executable state |
| General system-policy-monitor product | Paper specification only | Independent mutable system state is not implemented; such templates are rejected |
| Atomic publication and recovery | `deployment-contract.md` | Persistent realization is contract-only |

The separately coded oracles in `independent_oracle/` parse raw XML, evaluate
a plain serialized graph, or interpret neutral trace templates without
importing production monitor logic. They strengthen implementation
correspondence evidence but do not replace review by an independent person.
