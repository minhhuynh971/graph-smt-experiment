# Reference Single-Enforcement-Point Deployment Contract

This document specifies deployment requirements. The artifact implements a
complete immutable replacement in memory and fail-closed analysis results.
Persistent atomic publication, rollback, version mismatch handling, and crash
recovery remain contract-only. The authoritative status inventory is
`docs/deployment-conformance.json`.

## Components and trust boundary

1. **Policy Administration Point** stores immutable policy versions and
   administrator-approved safety-template instances.
2. **Policy Decision Point** evaluates one policy version and its synchronized
   monitor state.
3. **Policy Enforcement Point** permits an operation only after receiving the
   decision and commits the corresponding semantic event with that operation.
4. **Monitor Store** persists the current finite-state valuation and an
   append-only event sequence number.
5. **Certification Store** binds policy, schema, encoder, monitor-domain,
   occurrence-formula, solver, and result hashes.

All five components are inside the trusted boundary for this reference
deployment. Distributed enforcement points are outside scope.

## Transaction

For each request:

1. authenticate the request and event source;
2. read one policy version and monitor-state version;
3. evaluate the authorization decision;
4. if denied, record the denial without advancing semantic history;
5. if permitted, execute the operation and append its semantic event;
6. advance monitor state and commit the operation/event/state tuple atomically;
7. retry on optimistic-version conflict.

A process crash before the atomic commit leaves both operation and monitor
state uncommitted. A crash after commit recovers from the durable tuple and
sequence number. An event gap, invalid signature, state/version mismatch, or
replay causes fail-closed denial and operator review.

## Policy repair and rollback

A proposed repair is staged against an immutable source snapshot. All
participant, rewrite-fidelity, must-allow, and safety checks must finish before
the new version becomes active. Activation swaps one policy-version pointer
atomically. Rollback restores the previous pointer and its compatible monitor
snapshot; it never mixes a policy with monitor state from another version.

## Administrative responsibility

| Decision | Required role | Required evidence |
|---|---|---|
| Define a safety constraint | Security policy owner | template instance, scope, event fields |
| Accept authorization loss | Business/data owner | named lost requests and must-allow results |
| Accept conservative repair | Security policy owner | named approval, abstraction label, quantitative false-blocking analysis, affected must-allow cases |
| Activate a repair | Change approver | complete certificate bundle |
| Trigger rollback | Incident/change manager | failed check, incident, or approved reversal |

These role names are reference roles. The authors must map them to the actual
deployment organization before making an operational claim.
