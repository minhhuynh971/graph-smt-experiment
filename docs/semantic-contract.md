# Integrated Pipeline Semantic Contract

## Enforcement decision

The accepted input is a closed, finite, Permit-only XACML fragment. XACML
`Permit` maps to the binary enforcement result **permit**. Within the
declared closed world, admitted-fragment `NotApplicable` maps to enforcement
**deny**. The phrase “permit-overrides with default deny” is shorthand for
this two-layer mapping, not a claim that the XACML combining algorithm itself
returns Deny on fall-through.

## Monitor compiler

The implementation provides one parameterized two-event monitor compiler with
three template-family identifiers:

- insert-after-delete;
- forbidden transitive step; and
- protected-state modification.

Each family supplies its own prerequisite and terminal event predicates.
The common compiler produces `cold`, `armed`, and `bad` states, a
canonical terminal guard, and an exact/conservative label. The current
implementation supports persistent, reset-free history only.

Exact singleton binding is the artifact-supported default within the admitted
model. A conservative template is accepted only with a non-empty named
authorization-loss approval. That record does not establish that the loss is
acceptable in another policy or operational setting.

“Protected-state modification” replaces the earlier “negative cycle” label.
The implemented prohibited language requires a protected-state visit followed
by a modification; it does not require a return edge and therefore does not
claim to detect a graph cycle.

## Safety boundaries

- Events are semantic and rule-identity independent.
- Attribute and binding domains are finite.
- Generated history is an exact Boolean attribute in the analysis schema.
- The executable state is limited to request attributes plus generated
  history (`request-and-generated-history-only`). It has no independent
  mutable system-state component. Declared post-state values may update
  request-side observed fields before a monitor transition.
- A template requiring an independently mutable system state is rejected.
- A decision and monitor update are assumed atomic or serializable.
- Missing, forged, reordered, or unsynchronized events invalidate the
  witness-elimination claim.
- An inconclusive participant query remains a possible participant.
- An inconclusive rewrite commits no policy version.
- An inconclusive final reachability check produces no safety certificate.
- Dependency-scoped reuse requires explicit proof support; otherwise all
  affected analysis artifacts are invalidated conservatively.

## Certificate meanings

- A deletion certificate establishes decision equivalence over the declared
  finite request-monitor-state domain.
- A repair certificate establishes elimination of the compiled prohibited
  prefix under the stated observation, atomicity, and executable-state-scope
  assumptions.
- Final normalization establishes equivalence to the repaired policy, not to
  the original over-permissive policy.
