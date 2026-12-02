"""Revision mode for correlation matching.

In revision mode events are ingested with explicit identifiers and may arrive out of
order. Plain (base) rule hits are reported immediately as :class:`~sigma.matching.match.SigmaMatch`
objects. Correlation alerts are *tentative*: after every ingest the whole event history is
replayed in canonical order (timestamp, then event id) through the regular matching machinery,
and the resulting correlation matches are reconciled against the previously reported state as
``upsert`` (new or changed evidence) and ``remove`` (withdrawn) operations.

Once the watermark reaches a point in time, all alerts whose triggering event is not later than
the watermark are finalized: they can neither be updated nor removed by late data.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, TypedDict

from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
)
from sigma.matching.correlation_matcher import SigmaCorrelationRuleMatcher
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch

if TYPE_CHECKING:
    from sigma.matching.matcher import SigmaMatcher

#: Key identifying a single correlation alert: (triggering event id, correlation rule name, index).
RevisionKey = tuple[str, str, int]


class IngestResult(TypedDict):
    """Result returned by :meth:`~sigma.matching.matcher.SigmaMatcher.ingest` for one event."""

    #: Plain-rule matches fired by the ingested event.
    base: list[SigmaMatch]
    #: Alerts that are new or whose supporting evidence changed, keyed by alert key.
    upsert: dict[RevisionKey, SigmaMatch]
    #: Alert keys that were withdrawn by the latest reconciliation.
    remove: set[RevisionKey]


class CorrelationRevisionEngine:
    """Maintains revisable correlation alert state for a :class:`~sigma.matching.matcher.SigmaMatcher`.

    The engine stores one base-rule evaluation per ingested event so that every plain rule is
    evaluated exactly once. Correlation results are derived by replaying the stored events in
    canonical order through fresh :class:`~sigma.matching.correlation_matcher.SigmaCorrelationRuleMatcher`
    instances, which makes the regular (non-revision) matching semantics the single source of
    truth for grouping, inclusive sliding windows and the per-match event limit.
    """

    def __init__(self, matcher: SigmaMatcher) -> None:
        self._matcher = matcher
        #: Ingested events keyed by their unique event id.
        self._events: dict[str, Event] = {}
        #: Base rule matches keyed by the id of the event that produced them.
        self._base_matches: dict[str, list[SigmaMatch]] = {}
        #: Identity map of stored event objects to their event id, for evidence extraction.
        self._event_ids: dict[int, str] = {}
        #: Current watermark; ``None`` until the first advance.
        self._watermark: datetime | None = None
        #: Tentative alerts that may still be revised.
        self._open: dict[RevisionKey, SigmaMatch] = {}
        #: Alerts finalized by the watermark, keyed like :attr:`_open`.
        self._finalized: dict[RevisionKey, SigmaMatch] = {}

    @property
    def watermark(self) -> datetime | None:
        """Current watermark time, or ``None`` before the first :meth:`advance_watermark`."""
        return self._watermark

    def ingest(self, event: Event, event_id: str) -> IngestResult:
        """Validate and store an event, then reconcile correlation alerts.

        See :meth:`SigmaMatcher.ingest <sigma.matching.matcher.SigmaMatcher.ingest>` for the
        validation rules and the structure of the returned mapping. Validation failures leave
        the stored state untouched.
        """
        self._validate_ingest(event, event_id)

        # Base rules run exactly once per accepted event, before any revision state changes.
        base_matches = self._matcher.match_base_rules(event)
        self._events[event_id] = event
        self._base_matches[event_id] = base_matches
        self._event_ids[id(event)] = event_id

        current = self._replay()
        upsert, remove = self._reconcile(current)
        return {"base": base_matches, "upsert": upsert, "remove": remove}

    def advance_watermark(self, timestamp: datetime) -> None:
        """Advance (or keep) the watermark and finalize alerts up to the given time."""
        if not isinstance(timestamp, datetime) or timestamp.tzinfo is None:
            raise ValueError("watermark timestamp must be a timezone-aware datetime")
        if self._watermark is not None and timestamp < self._watermark:
            raise ValueError("watermark can only be advanced, not moved backwards")

        if self._watermark is None or timestamp > self._watermark:
            self._watermark = timestamp
            for key, match in list(self._open.items()):
                if match.timestamp <= timestamp:
                    self._finalized[key] = self._open.pop(key)

    def _validate_ingest(self, event: Event, event_id: str) -> None:
        """Check all ingest preconditions without mutating any state."""
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("event_id must be a non-empty string unique within this matcher")
        if event_id in self._events:
            raise ValueError(f"event_id {event_id!r} was already ingested into this matcher")
        if not isinstance(event, Event):
            raise ValueError("event must be an instance of sigma.matching.Event")
        timestamp = event.timestamp
        if not isinstance(timestamp, datetime) or timestamp.tzinfo is None:
            raise ValueError("event timestamp must be a timezone-aware datetime")
        if self._watermark is not None and timestamp <= self._watermark:
            raise ValueError(
                "event timestamp must be later than the current watermark "
                f"({self._watermark.isoformat()})"
            )

    def _replay(self) -> dict[RevisionKey, SigmaMatch]:
        """Replay all stored events in canonical order and return the resulting alert state."""
        ordered_ids = sorted(
            self._events, key=lambda event_id: (self._events[event_id].timestamp, event_id)
        )

        # Fresh matchers reproduce the regular streaming semantics exactly. Each reconstructed
        # matcher keeps the same max-state / per-match-event limits as the original matcher.
        replay_matchers: list[SigmaCorrelationRuleMatcher] = [
            SigmaCorrelationRuleMatcher(
                cm.rule,
                max_state=cm._state.max_entries,
                max_events_per_match=cm.max_events_per_match,
            )
            for cm in self._matcher._correlation_matchers
        ]
        rule_name_to_matchers: dict[str, list[SigmaCorrelationRuleMatcher]] = {}
        for cm in replay_matchers:
            for name in cm._rule_names:
                rule_name_to_matchers.setdefault(name, []).append(cm)

        result: dict[RevisionKey, SigmaMatch] = {}
        finalized_trigger_limit = self._watermark
        for event_id in ordered_ids:
            event = self._events[event_id]
            correlation_matches: list[SigmaMatch] = []
            for base_match in self._base_matches[event_id]:
                rule_name = getattr(base_match.rule, "name", None)
                if rule_name and rule_name in rule_name_to_matchers:
                    for cm in rule_name_to_matchers[rule_name]:
                        # Finalized events still feed the windows so that early hits remain
                        # evidence for later events.
                        correlation_matches.extend(cm.receive_match(base_match, rule_name))

            # Alerts triggered at an already finalized point in time are not reported again.
            if finalized_trigger_limit is not None and event.timestamp <= finalized_trigger_limit:
                continue

            per_rule_index: dict[str, int] = {}
            for correlation_match in correlation_matches:
                rule_name = correlation_match.rule.name
                if rule_name is None:
                    continue
                index = per_rule_index.get(rule_name, 0)
                per_rule_index[rule_name] = index + 1
                result[(event_id, rule_name, index)] = correlation_match
        return result

    def _reconcile(
        self, current: dict[RevisionKey, SigmaMatch]
    ) -> tuple[dict[RevisionKey, SigmaMatch], set[RevisionKey]]:
        """Diff replayed alerts against the reported state and update it.

        Finalized keys are immutable: they are never emitted as upserts or removes again.
        """
        upsert: dict[RevisionKey, SigmaMatch] = {}
        remove: set[RevisionKey] = set()

        for key, match in current.items():
            if key in self._finalized:
                continue
            previous = self._open.get(key)
            if previous is None or self._evidence_ids(match) != self._evidence_ids(previous):
                upsert[key] = match
            self._open[key] = match

        for key in list(self._open):
            if key not in current:
                remove.add(key)
                del self._open[key]

        return upsert, remove

    def _evidence_ids(self, match: SigmaMatch) -> tuple[str | None, ...]:
        """Return the ordered event ids of the events supporting an alert.

        Every alert is built from ingested event objects, so the identity map resolves all of
        them; ``None`` is only a defensive fallback that keeps comparisons well defined.
        """
        return tuple(self._event_ids.get(id(event)) for event in match.events)


def validate_revision_collection(matcher: SigmaMatcher) -> None:
    """Validate that the matcher's collection is supported in revision mode.

    Only ``event_count`` and plain-reference ``temporal_ordered`` correlation rules are
    accepted. Every rule must carry a unique name, and every correlation reference must point
    to a plain :class:`~sigma.rule.rule.SigmaRule` known by that unique name.
    """
    plain_rule_names: set[str] = set()
    all_names: set[str] = set()
    for rule_matcher in matcher._all_rule_matchers:
        name = rule_matcher.rule.name
        if not isinstance(name, str) or not name:
            raise ValueError(
                "revision mode requires every plain rule to have a unique non-empty name"
            )
        if name in all_names:
            raise ValueError(f"duplicate rule name {name!r}: rule names must be unique")
        all_names.add(name)
        plain_rule_names.add(name)

    for cm in matcher._correlation_matchers:
        rule: SigmaCorrelationRule = cm.rule
        name = rule.name
        if not isinstance(name, str) or not name:
            raise ValueError(
                "revision mode requires every correlation rule to have a unique non-empty name"
            )
        if name in all_names:
            raise ValueError(f"duplicate rule name {name!r}: rule names must be unique")
        all_names.add(name)

        if rule.type not in {
            SigmaCorrelationType.EVENT_COUNT,
            SigmaCorrelationType.TEMPORAL_ORDERED,
        }:
            raise ValueError(
                f"correlation rule {name!r} of type {rule.type.name.lower()} is not supported "
                "in revision mode; only event_count and temporal_ordered are allowed"
            )
        if isinstance(rule.condition, SigmaExtendedCorrelationCondition) or rule.rules is None:
            raise ValueError(
                f"correlation rule {name!r} must use a plain rules reference list in revision mode"
            )
        for reference in rule.rules:
            referenced_name = reference.reference
            if referenced_name not in plain_rule_names:
                raise ValueError(
                    f"correlation rule {name!r} references {referenced_name!r}, which is not a "
                    "uniquely named plain rule in the collection"
                )
