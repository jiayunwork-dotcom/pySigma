Matching Events Against Rules
==============================

The ``sigma.matching`` module allows you to evaluate log events directly against Sigma rules in
Python, without converting rules to a query language first. It is useful for testing, rapid
prototyping, and offline analysis where query-language conversion is not required.

.. admonition:: Performance Note

   pySigma's matching engine is **not designed for high-throughput production workloads**. It is a
   pure-Python interpreter optimised for correctness and ease of use. If your use case demands
   performant, production-grade event matching, consider the Rust-based Sigma engine
   `rsigma <https://github.com/timescale/rsigma>`_, which is purpose-built for speed.

Overview
--------

The matching pipeline has three layers:

1. **Event** — wraps a raw log record with a timestamp and logsource descriptor.
2. **SigmaMatcher** — orchestrates matching: routes events to the right rules and handles
   correlation rule state.
3. **SigmaMatch** — the result returned when a rule fires.

Quick Start
-----------

Load a rule collection, construct a :class:`~sigma.matching.SigmaMatcher`, and call
:meth:`~sigma.matching.SigmaMatcher.match` for each incoming event:

.. code-block:: python

    from datetime import datetime, timezone
    from sigma.collection import SigmaCollection
    from sigma.matching import Event, EventLogSource, SigmaMatcher

    rules_yaml = """
    title: Suspicious PowerShell Encoded Command
    name: suspicious_powershell
    status: test
    logsource:
        category: process_creation
        product: windows
    detection:
        selection:
            CommandLine|contains: '-EncodedCommand'
        condition: selection
    """

    collection = SigmaCollection.from_yaml(rules_yaml)
    matcher = SigmaMatcher(collection)

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand dABlAHMAdAA=",
        },
    )

    matches = matcher.match(event)
    for m in matches:
        print(f"Rule fired: {m.rule.title}")

Creating Events
---------------

An :class:`~sigma.matching.Event` carries three required fields:

* ``timestamp`` — a timezone-aware :class:`datetime` indicating when the event occurred.
* ``logsource`` — an :class:`~sigma.matching.EventLogSource` with optional ``category``,
  ``product``, and ``service`` fields that mirror the Sigma rule ``logsource`` block.
* ``data`` — a flat ``dict[str, Any]`` containing the parsed event fields.

An optional ``raw`` string can be supplied when keyword (field-less) detection items need to
search the raw log text:

.. code-block:: python

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(product="windows", service="security"),
        data={"EventID": 4625, "TargetUserName": "Administrator"},
        raw="...original log line...",
    )

If ``raw`` is omitted, the matcher falls back to a JSON serialisation of ``data`` for keyword
searches.

Logsource Routing
-----------------

:class:`~sigma.matching.SigmaMatcher` dispatches each event only to rules whose ``logsource``
block is *contained by* the event's logsource. This mirrors how Sigma logsource matching works:
a rule with ``product: windows`` will fire for an event with both ``product: windows`` and
``service: security``, but not the other way around.

.. code-block:: python

    # This event matches rules that require only `product: windows`
    # as well as rules that require both `product: windows, service: security`.
    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(product="windows", service="security"),
        data={"EventID": 4624},
    )

:meth:`~sigma.matching.SigmaMatcher.get_matchers` returns the rule matchers that are evaluated
for events of a log source. An event with an empty log source is not routed to any rule. The
routing can be customized by overriding this method in a subclass, e.g. to evaluate all rules
(available as :attr:`~sigma.matching.SigmaMatcher.rule_matchers`) regardless of their log source:

.. code-block:: python

    from sigma.matching import EventLogSource, SigmaMatcher, SigmaRuleMatcher

    class AllRulesMatcher(SigmaMatcher):
        def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
            return self.rule_matchers

Applying a Processing Pipeline
-------------------------------

Pass a :class:`~sigma.processing.pipeline.ProcessingPipeline` to
:class:`~sigma.matching.SigmaMatcher` to apply field-name mappings or other transformations
before matching:

.. code-block:: python

    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation

    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                FieldMappingTransformation({"CommandLine": "process.command_line"})
            )
        ]
    )

    matcher = SigmaMatcher(collection, pipeline=pipeline)

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={"process.command_line": "powershell.exe -EncodedCommand dABlAHMAdAA="},
    )

    matches = matcher.match(event)

The pipeline is applied to a private copy of the rules pinned by this matcher, so it never
modifies the collection itself or the rules used by another ``SigmaMatcher``, even when that
matcher was constructed from the same collection with a different pipeline.

Rule Versions and Updating a Collection
----------------------------------------

A :class:`~sigma.matching.SigmaMatcher` fixes one *published version* of its collection at
construction time. It takes a private, self-contained snapshot of the rule graph, so for the
whole lifetime of the matcher:

* events are matched against the conditions of that version, and every
  :class:`~sigma.matching.SigmaMatch` reports the rule objects of that same version;
* the rule references of correlation rules in a match (``match.rule.rules[...].rule`` and the
  pinned base rules) point at the rules actually used for the evaluation;
* updating the collection afterwards — publishing an atomic filter batch or applying filters with
  the legacy in-place call — cannot change the matcher's behavior or mutate matches that were
  already returned.

The number of the pinned version is available as :attr:`SigmaMatcher.pinned_version
<sigma.matching.SigmaMatcher.pinned_version>`, and the current published version of a collection
as :attr:`SigmaCollection.version <sigma.collection.SigmaCollection.version>`.

Atomic filter batches (``collection.apply_filters(filters, atomic=True)``, see
:doc:`filters`) publish exactly one new version on success and nothing on failure:

* a matcher created before a successful update keeps matching the old conditions and reporting
  the old rules;
* a matcher created after the update returns uses the latest published version;
* a failed atomic batch is never visible to any matcher — existing matchers keep working and new
  matchers still receive the complete previous version;
* construction racing with a publication receives either the complete old or the complete new
  graph, because version pinning and publication are serialized by the collection lock.

The following example combines the pieces: an existing matcher keeps firing on an event that a
new filter excludes, while a matcher built after the atomic update no longer matches it.

.. code-block:: python

    from sigma.filters import SigmaFilter
    from sigma.matching import SigmaMatcher

    matcher_old = SigmaMatcher(collection)          # pins version 0

    exclude_admin = SigmaFilter.from_yaml("""
    title: Exclude administrator events
    logsource:
        category: process_creation
        product: windows
    filter:
      rules:
        - suspicious_powershell
      selection:
          User: admin
      condition: not selection
    """)

    # All filters in the batch succeed or the collection stays at version 0.
    collection.apply_filters([exclude_admin], atomic=True)
    assert collection.version == 1

    admin_event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={
            "CommandLine": "powershell.exe -EncodedCommand dABlAHMAdAA=",
            "User": "admin",
        },
    )

    matcher_old.match(admin_event)   # still matches the original rule
    matcher_new = SigmaMatcher(collection)  # pins version 1
    matcher_new.match(admin_event)   # []: the filter now excludes this event

    # A match returned by matcher_old before the update keeps its original
    # rule and conditions even though collection.rules now holds version 1.

Regular Expressions and Security Policy
---------------------------------------

All regular expressions used during matching (``|re`` values as well as wildcard strings) are
compiled with the regex engine of the active :class:`~sigma.policy.SigmaPolicy`. The policy is
resolved in this order: the ``policy`` argument of :class:`~sigma.matching.SigmaMatcher`, the
policy attached to the ``pipeline``, then the global default policy. By default this is
``SafePolicy``, which uses the linear-time RE2 engine. This protects matching workers against
catastrophic backtracking caused by untrusted rules.

RE2 does not support backreferences or lookaround assertions. Rules using these constructs
raise an error when the matcher is constructed under ``SafePolicy``. Only for trusted rule sets,
the Python ``re`` engine can be selected explicitly:

.. code-block:: python

    from sigma.policy.profiles import TrustedPolicy

    matcher = SigmaMatcher(collection, policy=TrustedPolicy)

See :doc:`sigma_policy` for details.

Bulk Matching
-------------

When processing a stream or batch of events, use
:meth:`~sigma.matching.SigmaMatcher.bulk_match` to iterate over all events and collect every
:class:`~sigma.matching.SigmaMatch` in one call:

.. code-block:: python

    events = [
        Event(
            timestamp=datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "cmd.exe /c whoami"},
        ),
        Event(
            timestamp=datetime(2024, 1, 1, 12, 0, 5, tzinfo=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "powershell.exe -EncodedCommand dABlAHMAdAA="},
        ),
    ]

    all_matches = matcher.bulk_match(events)
    print(f"{len(all_matches)} match(es) found")

Working with Matches
--------------------

Each :class:`~sigma.matching.SigmaMatch` exposes:

* ``rule`` — the :class:`~sigma.rule.rule.SigmaRule` (or correlation rule) that fired.
* ``events`` — the list of :class:`~sigma.matching.Event` objects that caused the match.
* ``timestamp`` — the timestamp of the triggering event.
* ``group_values`` — for correlation rules, the ``group-by`` field values that formed the
  matching group (``None`` for plain rules).

.. code-block:: python

    for m in matches:
        print(f"Rule   : {m.rule.title}")
        print(f"At     : {m.timestamp}")
        print(f"Events : {len(m.events)}")
        if m.group_values:
            print(f"Group  : {m.group_values}")

Using as a Context Manager
--------------------------

:class:`~sigma.matching.SigmaMatcher` implements the context manager protocol, which is useful
when integrating with resource-managed environments:

.. code-block:: python

    with SigmaMatcher(collection) as matcher:
        for event in event_stream:
            for m in matcher.match(event):
                handle_match(m)

Correlation Rules
-----------------

Correlation rules are handled transparently. When a base rule fires, the resulting
:class:`~sigma.matching.SigmaMatch` is forwarded internally to any
:class:`~sigma.matching.SigmaCorrelationRuleMatcher` that references that base rule by name.
The correlation matcher maintains a sliding time window and emits a new
:class:`~sigma.matching.SigmaMatch` whenever its condition is satisfied.

.. code-block:: python

    rules_yaml = """
    ---
    title: Failed Logon
    name: failed_logon
    status: test
    logsource:
        product: windows
        service: security
    detection:
        selection:
            EventID: 4625
        condition: selection
    ---
    title: Brute Force Detection
    name: brute_force
    status: test
    type: event_count
    rules:
        failed_logon: '*'
    group-by:
        - TargetUserName
    timespan: 5m
    condition:
        gte: 10
    """

    collection = SigmaCollection.from_yaml(rules_yaml)
    matcher = SigmaMatcher(collection)

    for event in event_stream:
        for m in matcher.match(event):
            if m.rule.name == "brute_force":
                print(f"Brute force against: {m.group_values}")

Two constructor parameters control memory use for correlation state:

* ``max_events_per_match`` (default ``100``) — caps the number of events stored per
  correlation match to avoid unbounded memory growth on high-cardinality rules.
* ``max_correlation_state`` (default ``None``, unlimited) — limits the total number of
  entries retained in the sliding window per group key.

Revision Mode for Out-of-Order Events
-------------------------------------

Security logs frequently arrive late, after events that actually happened later. The regular
:meth:`~sigma.matching.SigmaMatcher.match` API is purely streaming and cannot revise an alert
once it has been emitted. Revision mode (``revise_correlations=True``) instead accepts events in
any arrival order and keeps correlation alerts *tentative* until a watermark finalizes them.

.. code-block:: python

    matcher = SigmaMatcher(collection, revise_correlations=True)

    result = matcher.ingest(event, event_id="event-0001")

Construction restrictions
~~~~~~~~~~~~~~~~~~~~~~~~~~

Revision mode supports a deliberately bounded set of correlations so that replaying the event
history always reproduces the regular matching semantics:

* Only ``event_count`` and ``temporal_ordered`` correlation rules are allowed.
* Correlation rules must use a plain ``rules`` reference list (not an extended boolean
  ``condition`` expression).
* Every plain rule must have a unique non-empty ``name``, and every correlation reference must
  resolve to such a named plain rule.

Any violation raises :class:`ValueError` while constructing the matcher. In revision mode the
streaming :meth:`~sigma.matching.SigmaMatcher.match` and
:meth:`~sigma.matching.SigmaMatcher.bulk_match` methods also raise :class:`ValueError`; use
:meth:`~sigma.matching.SigmaMatcher.ingest` instead. When the flag is left at its default
(``False``) the matcher behaves exactly as before.

Ingesting events
~~~~~~~~~~~~~~~~

:meth:`~sigma.matching.SigmaMatcher.ingest` takes an :class:`~sigma.matching.Event` and an
``event_id``. The id must be a non-empty string that is unique within the matcher, and the event
timestamp must be timezone-aware and later than the current watermark (no watermark exists
before the first advance). Every invalid call raises :class:`ValueError` and leaves the stored
state untouched.

Each accepted event is evaluated against the plain rules exactly once. The method returns a
mapping with three entries:

* ``base`` — the list of plain-rule :class:`~sigma.matching.SigmaMatch` objects fired by this
  event (the immediate, authoritative base hits).
* ``upsert`` — a mapping of *alert key* to correlation
  :class:`~sigma.matching.SigmaMatch`, containing alerts that are new or whose supporting
  evidence changed. An alert key is a
  ``(triggering event id, correlation rule name, index)`` tuple; indices are numbered from zero
  per triggering event and correlation rule.
* ``remove`` — the set of alert keys that no longer exist after reconciliation.

Evidence is compared by the ordered sequence of event ids, so an alert is only reported in
``upsert`` when it is genuinely new or its evidence changed.

.. code-block:: python

    result = matcher.ingest(event, event_id="event-0002")

    for base_match in result["base"]:
        print(f"base hit: {base_match.rule.name}")
    for key, alert in result["upsert"].items():
        triggering_event_id, rule_name, index = key
        print(f"alert {key}: {len(alert.events)} evidence events")
    for key in result["remove"]:
        print(f"withdrawn alert: {key}")

How reconciliation works
~~~~~~~~~~~~~~~~~~~~~~~~~

After every ingest, all stored events are ordered canonically — by timestamp, and for equal
timestamps by event id in lexicographic order — and replayed through the regular matching
machinery. This makes the regular semantics the single source of truth: the same group-by
grouping, sliding windows that include both endpoints, and the ``max_events_per_match`` evidence
cap apply. An early base hit therefore stays valid evidence for a later event as long as it
remains inside the correlation window.

Watermarks and finalized alerts
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:meth:`~sigma.matching.SigmaMatcher.advance_watermark` advances the watermark to a
timezone-aware timestamp (passing the current value keeps it in place; moving backwards raises
:class:`ValueError`). Every alert whose triggering event is not later than the watermark is
*finalized*: it can no longer be updated or withdrawn, and it never appears in ``upsert`` or
``remove`` again. Finalized events still feed correlation windows, so early hits remain
evidence for alerts triggered after the watermark. No correlation decisions are made any more
for points in time that have been finalized.

.. code-block:: python

    matcher.advance_watermark(datetime(2025, 1, 1, 12, 5, tzinfo=timezone.utc))

