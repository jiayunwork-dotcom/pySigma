from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable, Self

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule, SigmaExtendedCorrelationCondition
from sigma.matching.compiler import MatchCompiler
from sigma.matching.correlation_matcher import SigmaCorrelationRuleMatcher
from sigma.matching.event import Event, EventLogSource
from sigma.matching.match import SigmaMatch
from sigma.matching.revision import (
    CorrelationRevisionEngine,
    IngestResult,
    validate_revision_collection,
)
from sigma.matching.rule_matcher import SigmaRuleMatcher
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.logsource import SigmaLogSource
from sigma.rule.rule import SigmaRule


class SigmaMatcher:
    """
    Orchestrator that matches events against a collection of Sigma rules.

    Manages logsource dispatch, threading, and correlation.
    """

    def __init__(
        self,
        collection: SigmaCollection,
        pipeline: ProcessingPipeline | None = None,
        max_workers: int | None = None,
        max_events_per_match: int | None = 100,
        max_correlation_state: int | None = None,
        policy: SigmaPolicy | None = None,
        revise_correlations: bool = False,
    ) -> None:
        # Policy resolution: explicit policy > pipeline policy > global default policy.
        if policy is None and pipeline is not None:
            policy = pipeline.policy
        self._compiler = MatchCompiler(policy=policy)

        # Pin one complete published version of the collection for the lifetime
        # of this matcher. ``pin_version`` returns a private deep copy of the
        # rule graph: this matcher keeps matching and reporting against the
        # conditions it was constructed with even if the collection publishes
        # another atomic batch or applies filters in place later, and matches
        # already returned keep referencing these stable rule objects. The copy
        # is self-contained, so correlation references point at the same
        # pinned plain rules.
        self._pinned_version: int
        self._pinned_rules: list[SigmaRule | SigmaCorrelationRule]
        self._pinned_version, self._pinned_rules = collection.pin_version()

        # Apply the pipeline only to this matcher's private copy. The collection
        # and matchers constructed from it (including other SigmaMatcher
        # instances with their own pipelines) are never mutated.
        if pipeline is not None:
            for rule in self._pinned_rules:
                pipeline.apply(rule)

        # Build dispatch table and correlation matchers
        self._dispatch: dict[tuple[str | None, str | None, str | None], list[SigmaRuleMatcher]] = (
            defaultdict(list)
        )
        self._all_rule_matchers: list[SigmaRuleMatcher] = []
        # Map rule name -> list of correlation matchers that reference it
        self._correlation_map: dict[str, list[SigmaCorrelationRuleMatcher]] = defaultdict(list)
        self._correlation_matchers: list[SigmaCorrelationRuleMatcher] = []

        for rule in self._pinned_rules:
            if isinstance(rule, SigmaRule):
                rm = SigmaRuleMatcher(rule, self._compiler)
                self._all_rule_matchers.append(rm)
                key = (
                    rule.logsource.category,
                    rule.logsource.product,
                    rule.logsource.service,
                )
                self._dispatch[key].append(rm)
            elif isinstance(rule, SigmaCorrelationRule):
                cm = SigmaCorrelationRuleMatcher(
                    rule,
                    max_state=max_correlation_state,
                    max_events_per_match=max_events_per_match,
                )
                self._correlation_matchers.append(cm)
                if rule.rules:
                    for ref in rule.rules:
                        self._correlation_map[ref.reference].append(cm)
                elif isinstance(rule.condition, SigmaExtendedCorrelationCondition):
                    for name in rule.condition.get_referenced_rules():
                        self._correlation_map[name].append(cm)

        # Revision mode: out-of-order ingest with revisable tentative correlation alerts.
        self._revise_correlations = revise_correlations
        self._revision_engine: CorrelationRevisionEngine | None = None
        if revise_correlations:
            validate_revision_collection(self)
            self._revision_engine = CorrelationRevisionEngine(self)

    @property
    def pinned_version(self) -> int:
        """
        Number of the collection version pinned at construction.

        The matcher evaluates and reports against this version for its whole
        lifetime; later filter batches published by the collection do not affect
        it.
        """
        return self._pinned_version

    @property
    def rule_matchers(self) -> list[SigmaRuleMatcher]:
        """Matchers of all (non-correlation) rules of the collection in collection order."""
        return list(self._all_rule_matchers)

    def match_base_rules(self, event: Event) -> list[SigmaMatch]:
        """Evaluate the plain (non-correlation) rules of the collection against one event."""
        matches: list[SigmaMatch] = []
        for rm in self.get_matchers(event.logsource):
            result = rm.matches(event)
            if result is not None:
                matches.append(result)
        return matches

    def match(self, event: Event) -> list[SigmaMatch]:
        """Match a single event against all relevant rules. Returns list of matches."""
        if self._revise_correlations:
            raise ValueError(
                "match() is not available in revision mode; use ingest(event, event_id) instead"
            )
        matches = self.match_base_rules(event)

        # Route matches to correlation matchers
        correlation_matches: list[SigmaMatch] = []
        for m in matches:
            rule_name = getattr(m.rule, "name", None)
            if rule_name and rule_name in self._correlation_map:
                for cm in self._correlation_map[rule_name]:
                    correlation_matches.extend(cm.receive_match(m, rule_name))

        matches.extend(correlation_matches)
        return matches

    def bulk_match(self, events: Iterable[Event]) -> list[SigmaMatch]:
        """Match multiple events, returning all matches. Processes sequentially for ordering."""
        if self._revise_correlations:
            raise ValueError(
                "bulk_match() is not available in revision mode; use ingest(event, event_id) "
                "for each event instead"
            )
        all_matches: list[SigmaMatch] = []
        for event in events:
            all_matches.extend(self.match(event))
        return all_matches

    def ingest(self, event: Event, event_id: str) -> IngestResult:
        """Ingest one event in revision mode and reconcile its correlation alerts.

        The event is stored under ``event_id``, which must be a non-empty string unique within
        this matcher. The event timestamp must be timezone-aware and later than the current
        watermark (there is no watermark initially). Any violation raises :class:`ValueError`
        and leaves the stored state unchanged.

        Each accepted event is evaluated against the plain rules exactly once. Afterwards all
        stored events are replayed in canonical order (timestamp, then event id) to recompute
        the correlation alerts, and the differences against the previously reported alerts are
        returned:

        * ``base``: list of plain-rule :class:`~sigma.matching.match.SigmaMatch` objects fired
          by this event.
        * ``upsert``: mapping of alert key to the new or evidence-changed
          :class:`~sigma.matching.match.SigmaMatch`. A key is a
          ``(triggering event id, correlation rule name, index)`` tuple, with indices numbered
          from zero per triggering event and correlation rule.
        * ``remove``: set of alert keys that no longer exist after the replay.

        Alerts whose triggering event is not later than the watermark are finalized and never
        appear in ``upsert`` or ``remove`` again.
        """
        if self._revision_engine is None:
            raise ValueError(
                "ingest() is only available in revision mode; construct the SigmaMatcher with "
                "revise_correlations=True"
            )
        return self._revision_engine.ingest(event, event_id)

    def advance_watermark(self, timestamp: datetime) -> None:
        """Advance the revision-mode watermark to ``timestamp`` and finalize alerts up to it.

        ``timestamp`` must be a timezone-aware :class:`~datetime.datetime`. Passing the current
        watermark again keeps it in place; moving it backwards raises :class:`ValueError`.
        Alerts whose triggering event is not later than the watermark are finalized and can no
        longer be updated or withdrawn. Always returns ``None``.
        """
        if self._revision_engine is None:
            raise ValueError(
                "advance_watermark() is only available in revision mode; construct the "
                "SigmaMatcher with revise_correlations=True"
            )
        self._revision_engine.advance_watermark(timestamp)

    def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
        """
        Return the matchers of all rules whose log source contains the given event log source.

        This is the log source routing used by :meth:`match`. It can be used to determine which
        rules are evaluated for events of a log source, and it can be overridden by subclasses to
        customize the routing, e.g. to assign events to multiple log sources or to evaluate all
        rules regardless of their log source. Correlation rules are not returned, they receive the
        matches of their referenced rules in :meth:`match`.

        An empty log source (no category, product and service) is contained by no rule log source,
        so no matchers are returned for it.
        """
        if logsource.as_tuple() == (None, None, None):
            return []
        result: list[SigmaRuleMatcher] = []
        event_ls = SigmaLogSource(
            category=logsource.category,
            product=logsource.product,
            service=logsource.service,
        )
        for key, matchers in self._dispatch.items():
            rule_ls = SigmaLogSource(
                category=key[0],
                product=key[1],
                service=key[2],
            )
            if event_ls in rule_ls:
                result.extend(matchers)
        return result

    def close(self) -> None:
        """Clean up resources."""
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
