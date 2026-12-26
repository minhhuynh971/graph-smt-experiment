"""Finite-state safety-template compiler for the journal pipeline.

The supported templates share one explicit two-event monitor schema.  Template
families remain distinct data values with independently supplied prerequisite
and terminal predicates; the implementation therefore does not overstate them
as three unrelated compiler algorithms.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Mapping, Sequence

from .containment import admitted_values
from .normalize import Predicate, PredicateOp
from .schema import AttributeKind, AttributeSchema, Scalar


class TemplateFamily(StrEnum):
    INSERT_DELETE = "insert-delete"
    FORBIDDEN_TRANSITIVE = "forbidden-transitive"
    PROTECTED_STATE_MODIFICATION = "protected-state-modification"


class MonitorState(StrEnum):
    COLD = "cold"
    ARMED = "armed"
    BAD = "bad"


@dataclass(frozen=True, slots=True)
class EventPattern:
    """A rule-identity-independent semantic event predicate."""

    permission: Scalar
    predicates: tuple[Predicate, ...] = ()

    def matches(self, request: Mapping[str, Scalar], schema: AttributeSchema) -> bool:
        if request[schema.action_id] != self.permission:
            return False
        return all(
            request[predicate.attribute_id] in admitted_values(predicate, schema)
            for predicate in self.predicates
        )


@dataclass(frozen=True, slots=True)
class SafetyTemplate:
    id: str
    family: TemplateFamily
    prerequisite: EventPattern
    terminal: EventPattern
    history_attribute_id: str
    binding_attribute_ids: tuple[str, ...] = ()
    observable_attribute_ids: tuple[str, ...] = ()
    exact: bool = False
    conservative_loss_approval: str = ""
    requires_system_state: bool = False


@dataclass(frozen=True, slots=True)
class TerminalGuard:
    permission: Scalar
    predicates: tuple[Predicate, ...]
    template_id: str
    exact: bool

    def matches(self, request: Mapping[str, Scalar], schema: AttributeSchema) -> bool:
        if request[schema.action_id] != self.permission:
            return False
        return all(
            request[predicate.attribute_id] in admitted_values(predicate, schema)
            for predicate in self.predicates
        )


@dataclass(frozen=True, slots=True)
class CompiledMonitor:
    template: SafetyTemplate
    guard: TerminalGuard
    validated_contract: tuple[str, ...]

    @property
    def initial_state(self) -> MonitorState:
        return MonitorState.COLD

    def history_value(self, state: MonitorState) -> bool:
        return state in (MonitorState.ARMED, MonitorState.BAD)

    def transition(
        self,
        state: MonitorState,
        request: Mapping[str, Scalar],
        schema: AttributeSchema,
    ) -> MonitorState:
        if state is MonitorState.BAD:
            return state
        if state is MonitorState.ARMED and self.template.terminal.matches(request, schema):
            return MonitorState.BAD
        if self.template.prerequisite.matches(request, schema):
            return MonitorState.ARMED
        return state


class TemplateCompilationError(ValueError):
    pass


def _pattern_domains(pattern: EventPattern, schema: AttributeSchema) -> dict[str, frozenset[Scalar]]:
    """Return each explicitly constrained field's admitted values."""
    domains: dict[str, frozenset[Scalar]] = {}
    for predicate in pattern.predicates:
        values = frozenset(admitted_values(predicate, schema))
        previous = domains.get(predicate.attribute_id)
        domains[predicate.attribute_id] = values if previous is None else previous & values
    return domains


def prohibited_two_event_trace(
    template: SafetyTemplate,
    trace: Sequence[Mapping[str, Scalar]],
    schema: AttributeSchema,
) -> bool:
    """Shared-code two-event consistency reference for compiled monitors.

    This helper deliberately reuses ``EventPattern.matches``.  The separately
    implemented neutral evaluator in ``independent_oracle`` supplies the
    differential boundary for monitor-language correspondence.
    """
    for terminal_index, terminal in enumerate(trace):
        if not template.terminal.matches(terminal, schema):
            continue
        for prerequisite in trace[:terminal_index]:
            if not template.prerequisite.matches(prerequisite, schema):
                continue
            if all(
                prerequisite[attribute_id] == terminal[attribute_id]
                for attribute_id in template.binding_attribute_ids
            ):
                return True
    return False


def compile_template(template: SafetyTemplate, schema: AttributeSchema) -> CompiledMonitor:
    if template.requires_system_state:
        raise TemplateCompilationError(
            "the executable safety product supports request/history state only; "
            "independent mutable system state is unimplemented"
        )
    if not template.exact and not template.conservative_loss_approval.strip():
        raise TemplateCompilationError(
            "conservative aggregation requires a named authorization-loss approval record"
        )
    history = schema.get(template.history_attribute_id)
    if history.kind is not AttributeKind.BOOLEAN or set(history.domain) != {False, True}:
        raise TemplateCompilationError("history attribute must have the exact Boolean domain")
    pattern_domains = []
    for pattern in (template.prerequisite, template.terminal):
        if pattern.permission not in schema.get(schema.action_id).domain:
            raise TemplateCompilationError(f"permission {pattern.permission!r} is outside the action domain")
        for predicate in pattern.predicates:
            spec = schema.get(predicate.attribute_id)
            if predicate.side is not spec.side or predicate.kind is not spec.kind:
                raise TemplateCompilationError(
                    f"predicate declaration disagrees with schema for {predicate.attribute_id}"
                )
            try:
                admitted_values(predicate, schema)
            except (KeyError, TypeError, ValueError) as error:
                raise TemplateCompilationError(
                    f"invalid predicate for {predicate.attribute_id}: {error}"
                ) from error
            if predicate.attribute_id == template.history_attribute_id:
                raise TemplateCompilationError("source event patterns cannot depend on generated history")
        pattern_domains.append(_pattern_domains(pattern, schema))

    required_observables = {
        schema.action_id,
        *(predicate.attribute_id for predicate in template.prerequisite.predicates),
        *(predicate.attribute_id for predicate in template.terminal.predicates),
        *template.binding_attribute_ids,
    }
    if not required_observables <= set(template.observable_attribute_ids):
        missing = sorted(required_observables - set(template.observable_attribute_ids))
        raise TemplateCompilationError(f"unobservable event or binding fields: {missing}")
    if template.history_attribute_id in template.observable_attribute_ids:
        raise TemplateCompilationError("generated history is not a source-observable field")

    prerequisite_domains, terminal_domains = pattern_domains
    for attribute_id in template.binding_attribute_ids:
        schema.get(attribute_id)
        if attribute_id not in prerequisite_domains or attribute_id not in terminal_domains:
            raise TemplateCompilationError(
                f"binding field {attribute_id!r} must be constrained in both event patterns"
            )
        if prerequisite_domains[attribute_id] != terminal_domains[attribute_id]:
            raise TemplateCompilationError(
                f"binding field {attribute_id!r} is not preserved across event patterns"
            )
        if template.exact and len(prerequisite_domains[attribute_id]) != 1:
            raise TemplateCompilationError(
                f"Boolean-history exact compilation requires singleton binding field {attribute_id!r}"
            )

    overlap = (
        template.prerequisite.permission == template.terminal.permission
        and all(
            prerequisite_domains.get(spec.id, frozenset(spec.domain))
            & terminal_domains.get(spec.id, frozenset(spec.domain))
            for spec in schema.attributes
            if spec.id not in (schema.action_id, template.history_attribute_id)
        )
    )
    if overlap:
        raise TemplateCompilationError("prerequisite and terminal event predicates overlap")
    if template.exact and not template.binding_attribute_ids:
        raise TemplateCompilationError("exact templates require an explicit nonempty binding tuple")
    history_predicate = Predicate(
        template.history_attribute_id,
        history.side,
        history.kind,
        # Boolean history uses equality in the admitted predicate fragment.
        PredicateOp.EQ,
        True,
    )
    guard = TerminalGuard(
        template.terminal.permission,
        tuple(sorted(template.terminal.predicates + (history_predicate,), key=Predicate.canonical)),
        template.id,
        template.exact,
    )
    validated_contract = (
        "schema-checked",
        "observable-fields-complete",
        "event-predicates-disjoint",
        "terminal-guard-by-construction",
        "binding-preserved" if template.binding_attribute_ids else "binding-aggregated",
        "exact" if template.exact else "conservative",
        (
            "exact-binding-default"
            if template.exact
            else f"conservative-loss-approved:{template.conservative_loss_approval}"
        ),
    )
    return CompiledMonitor(template, guard, validated_contract)
