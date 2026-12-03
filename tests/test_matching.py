"""Tests for the sigma.matching module."""

import threading
from datetime import datetime, timedelta, timezone

import pytest

from sigma.collection import SigmaCollection
from sigma.filters import SigmaFilter
from sigma.matching import Event, EventLogSource, SigmaMatch, SigmaMatcher, SigmaRuleMatcher
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation


@pytest.fixture
def simple_rule_yaml():
    return """
title: Test Rule
name: test_rule
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "mimikatz"
    condition: selection
"""


@pytest.fixture
def simple_collection(simple_rule_yaml):
    return SigmaCollection.from_yaml(simple_rule_yaml)


class TestEvent:
    def test_event_creation(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "mimikatz.exe"},
        )
        assert event.data["CommandLine"] == "mimikatz.exe"

    def test_event_get_raw_with_raw(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(),
            data={"key": "val"},
            raw="raw log line",
        )
        assert event.get_raw() == "raw log line"

    def test_event_get_raw_without_raw(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(),
            data={"key": "val"},
        )
        assert '"key"' in event.get_raw()


class TestSigmaMatcher:
    def test_basic_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="process_creation", product="windows"),
                data={"CommandLine": "C:\\tools\\mimikatz.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 1
            assert matches[0].rule.name == "test_rule"

    def test_no_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="process_creation", product="windows"),
                data={"CommandLine": "notepad.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 0

    def test_logsource_mismatch(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="network_connection", product="windows"),
                data={"CommandLine": "mimikatz.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 0

    def test_bulk_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            events = [
                Event(
                    timestamp=datetime.now(tz=timezone.utc),
                    logsource=EventLogSource(category="process_creation", product="windows"),
                    data={"CommandLine": "mimikatz.exe"},
                ),
                Event(
                    timestamp=datetime.now(tz=timezone.utc),
                    logsource=EventLogSource(category="process_creation", product="windows"),
                    data={"CommandLine": "notepad.exe"},
                ),
            ]
            matches = matcher.bulk_match(events)
            assert len(matches) == 1

    def test_get_matchers(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        matchers = matcher.get_matchers(
            EventLogSource(category="process_creation", product="windows", service="sysmon")
        )
        assert [m.rule.name for m in matchers] == ["test_rule"]
        assert matcher.get_matchers(EventLogSource(product="windows")) == []
        assert (
            matcher.get_matchers(EventLogSource(category="network_connection", product="windows"))
            == []
        )

    def test_get_matchers_empty_logsource(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            assert matcher.get_matchers(EventLogSource()) == []
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(),
                data={"CommandLine": "mimikatz.exe"},
            )
            assert matcher.match(event) == []

    def test_rule_matchers(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        assert [m.rule.name for m in matcher.rule_matchers] == ["test_rule"]
        matcher.rule_matchers.clear()  # returns a copy
        assert len(matcher.rule_matchers) == 1

    def test_get_matchers_override(self, simple_collection):
        class AllRulesMatcher(SigmaMatcher):
            def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
                return self.rule_matchers

        with AllRulesMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(),
                data={"CommandLine": "mimikatz.exe"},
            )
            assert [m.rule.name for m in matcher.match(event)] == ["test_rule"]


class TestCompilerTypes:
    """Test various Sigma types compile correctly."""

    def _match(self, yaml_str: str, data: dict, logsource: EventLogSource | None = None):
        collection = SigmaCollection.from_yaml(yaml_str)
        ls = logsource or EventLogSource(category="test", product="test")
        with SigmaMatcher(collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=ls,
                data=data,
            )
            return matcher.match(event)

    def test_plain_string(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "value"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "value"})) == 1
        assert len(self._match(yaml_str, {"field": "VALUE"})) == 1  # case insensitive
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_wildcard(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|contains: "test"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "this is a test string"})) == 1
        assert len(self._match(yaml_str, {"field": "no match here"})) == 0

    def test_number(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: 42
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 42})) == 1
        assert len(self._match(yaml_str, {"field": 43})) == 0

    def test_null(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: null
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": None})) == 1
        assert len(self._match(yaml_str, {"other": "val"})) == 1  # field not present = None
        assert len(self._match(yaml_str, {"field": "something"})) == 0

    def test_boolean(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: true
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": True})) == 1
        assert len(self._match(yaml_str, {"field": False})) == 0

    def test_regex(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re: "^test\\\\d+"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "test123"})) == 1
        assert len(self._match(yaml_str, {"field": "notest"})) == 0

    def test_cidr(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|cidr: "192.168.1.0/24"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "192.168.1.50"})) == 1
        assert len(self._match(yaml_str, {"field": "10.0.0.1"})) == 0

    def test_compare_gt(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|gt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 15})) == 1
        assert len(self._match(yaml_str, {"field": 5})) == 0

    def test_condition_and(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel1:
        field1: "a"
    sel2:
        field2: "b"
    condition: sel1 and sel2
"""
        assert len(self._match(yaml_str, {"field1": "a", "field2": "b"})) == 1
        assert len(self._match(yaml_str, {"field1": "a", "field2": "c"})) == 0

    def test_condition_or(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel1:
        field1: "a"
    sel2:
        field2: "b"
    condition: sel1 or sel2
"""
        assert len(self._match(yaml_str, {"field1": "a"})) == 1
        assert len(self._match(yaml_str, {"field2": "b"})) == 1
        assert len(self._match(yaml_str, {"field3": "c"})) == 0

    def test_condition_not(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel:
        field: "a"
    condition: not sel
"""
        assert len(self._match(yaml_str, {"field": "b"})) == 1
        assert len(self._match(yaml_str, {"field": "a"})) == 0

    def test_keyword(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    keywords:
        - "suspicious"
    condition: keywords
"""
        assert len(self._match(yaml_str, {"msg": "this is suspicious activity"})) == 1
        assert len(self._match(yaml_str, {"msg": "normal activity"})) == 0


class TestCorrelation:
    def test_event_count(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
---
title: Correlation
name: correlation_rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # First two events - no correlation match yet
            for i in range(2):
                matches = matcher.match(
                    Event(
                        timestamp=now, logsource=ls, data={"field": "trigger", "src_ip": "1.2.3.4"}
                    )
                )
                # Should have base rule match but no correlation yet
                assert any(m.rule.name == "base_rule" for m in matches)
                assert not any(m.rule.name == "correlation_rule" for m in matches)

            # Third event triggers correlation
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"field": "trigger", "src_ip": "1.2.3.4"})
            )
            assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_value_count(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Value Count Correlation
name: vc_corr
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
        field: user
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # Two distinct users – no correlation yet
            for user in ("alice", "bob"):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "login", "src_ip": "1.2.3.4", "user": user},
                    )
                )
                assert any(m.rule.name == "base_rule" for m in matches)
                assert not any(m.rule.name == "vc_corr" for m in matches)

            # Duplicate user does not increase distinct count
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "login", "src_ip": "1.2.3.4", "user": "alice"},
                )
            )
            assert not any(m.rule.name == "vc_corr" for m in matches)

            # Third distinct user triggers correlation
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "login", "src_ip": "1.2.3.4", "user": "charlie"},
                )
            )
            assert any(m.rule.name == "vc_corr" for m in matches)

    def test_temporal(self):
        yaml_str = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Access Rule
name: access_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "access"
    condition: selection
---
title: Temporal Correlation
name: temporal_corr
status: test
correlation:
    type: temporal
    rules:
        - login_rule
        - access_rule
    group-by:
        - user
    timespan: 5m
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # Only login fires for bob – no temporal match
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "login", "user": "bob"})
            )
            assert any(m.rule.name == "login_rule" for m in matches)
            assert not any(m.rule.name == "temporal_corr" for m in matches)

            # Both rules fire for alice within the window – temporal match fires
            matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "login", "user": "alice"})
            )
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "access", "user": "alice"})
            )
            assert any(m.rule.name == "access_rule" for m in matches)
            assert any(m.rule.name == "temporal_corr" for m in matches)

    def test_temporal_ordered(self):
        yaml_str = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Access Rule
name: access_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "access"
    condition: selection
---
title: Ordered Temporal Correlation
name: ordered_corr
status: test
correlation:
    type: temporal_ordered
    rules:
        - login_rule
        - access_rule
    group-by:
        - user
    timespan: 5m
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        ls = EventLogSource(category="test", product="test")

        with SigmaMatcher(collection) as matcher:
            # Correct order for alice: login then access
            matcher.match(
                Event(timestamp=t1, logsource=ls, data={"event": "login", "user": "alice"})
            )
            matches = matcher.match(
                Event(timestamp=t2, logsource=ls, data={"event": "access", "user": "alice"})
            )
            assert any(m.rule.name == "ordered_corr" for m in matches)

        with SigmaMatcher(collection) as matcher:
            # Wrong order for bob: access then login – should not fire
            matcher.match(
                Event(timestamp=t1, logsource=ls, data={"event": "access", "user": "bob"})
            )
            matches = matcher.match(
                Event(timestamp=t2, logsource=ls, data={"event": "login", "user": "bob"})
            )
            assert not any(m.rule.name == "ordered_corr" for m in matches)

    def test_value_sum(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "transfer"
    condition: selection
---
title: Value Sum Correlation
name: vs_corr
status: test
correlation:
    type: value_sum
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 100
        field: bytes
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for bytes_val in (40, 40):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "transfer", "src_ip": "1.2.3.4", "bytes": bytes_val},
                    )
                )
                assert not any(m.rule.name == "vs_corr" for m in matches)

            # Sum reaches 110 >= 100
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "transfer", "src_ip": "1.2.3.4", "bytes": 30},
                )
            )
            assert any(m.rule.name == "vs_corr" for m in matches)

    def test_value_avg(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Avg Correlation
name: avg_corr
status: test
correlation:
    type: value_avg
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 20
        field: value
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (5, 5):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "avg_corr" for m in matches)

            # Average becomes (5+5+50)/3 = 20 >= 20
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 50},
                )
            )
            assert any(m.rule.name == "avg_corr" for m in matches)

    def test_value_median(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Median Correlation
name: med_corr
status: test
correlation:
    type: value_median
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 30
        field: value
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (10, 40):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "med_corr" for m in matches)

            # Median of [10, 30, 40] = 30 >= 30
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 30},
                )
            )
            assert any(m.rule.name == "med_corr" for m in matches)

    def test_value_percentile(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Percentile Correlation
name: pct_corr
status: test
correlation:
    type: value_percentile
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 40
        field: value
        percentile: 90
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (10, 20, 30):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "pct_corr" for m in matches)

            # 90th percentile of [10,20,30,40]: idx=int(4*0.9)=3, val=40 >= 40
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 40},
                )
            )
            assert any(m.rule.name == "pct_corr" for m in matches)


class TestExtendedCorrelation:
    """Test extended correlation conditions with boolean expressions."""

    _BASE_RULES = """
title: Failed Logon
name: failed_logon
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "failed_logon"
    condition: selection
---
title: Successful Logon
name: successful_logon
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "successful_logon"
    condition: selection
---
title: Suspicious Activity
name: suspicious_activity
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "suspicious"
    condition: selection
"""

    def _make_collection(self, correlation_yaml: str) -> SigmaCollection:
        return SigmaCollection.from_yaml(self._BASE_RULES + "---\n" + correlation_yaml)

    def _fire(
        self,
        matcher: SigmaMatcher,
        event_type: str,
        user: str = "alice",
        ts: datetime | None = None,
    ) -> list[SigmaMatch]:
        return matcher.match(
            Event(
                timestamp=ts or datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test", product="test"),
                data={"event": event_type, "user": user},
            )
        )

    def test_and_both_fire(self):
        """Extended AND: both rules must fire to produce a correlation match."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            self._fire(matcher, "failed_logon", ts=now)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert any(m.rule.name == "ext_and_corr" for m in matches)

    def test_and_only_one_fires(self):
        """Extended AND: only one rule fires — no correlation match."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert not any(m.rule.name == "ext_and_corr" for m in matches)

    def test_or_first_fires(self):
        """Extended OR: firing any referenced rule triggers a correlation match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert any(m.rule.name == "ext_or_corr" for m in matches)

    def test_or_second_fires(self):
        """Extended OR: the second alternative also triggers a match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "suspicious", ts=now)
            assert any(m.rule.name == "ext_or_corr" for m in matches)

    def test_or_neither_fires(self):
        """Extended OR: no matching event → no correlation match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert not any(m.rule.name == "ext_or_corr" for m in matches)

    def test_not_excluded_rule_absent(self):
        """Extended NOT: trigger rule fires without the excluded rule → match."""
        yaml = """
title: Extended NOT Correlation
name: ext_not_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and not successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert any(m.rule.name == "ext_not_corr" for m in matches)

    def test_not_excluded_rule_present(self):
        """Extended NOT: excluded rule fires within window → no match."""
        yaml = """
title: Extended NOT Correlation
name: ext_not_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and not successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            self._fire(matcher, "failed_logon", ts=now)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert not any(m.rule.name == "ext_not_corr" for m in matches)

    def test_ordered_correct_order(self):
        """Extended temporal_ordered AND: rules in correct order → match."""
        yaml = """
title: Extended Ordered Correlation
name: ext_ordered_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            matches = self._fire(matcher, "successful_logon", ts=t2)
            assert any(m.rule.name == "ext_ordered_corr" for m in matches)

    def test_ordered_wrong_order(self):
        """Extended temporal_ordered AND: rules in wrong order → no match."""
        yaml = """
title: Extended Ordered Correlation
name: ext_ordered_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "successful_logon", ts=t1)
            matches = self._fire(matcher, "failed_logon", ts=t2)
            assert not any(m.rule.name == "ext_ordered_corr" for m in matches)

    def test_ordered_three_rules_correct_order(self):
        """Extended temporal_ordered: three rules all fire in correct sequence."""
        yaml = """
title: Extended Ordered 3 Correlation
name: ext_ordered3_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon and suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=10)
        t3 = t2 + timedelta(seconds=10)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            self._fire(matcher, "successful_logon", ts=t2)
            matches = self._fire(matcher, "suspicious", ts=t3)
            assert any(m.rule.name == "ext_ordered3_corr" for m in matches)

    def test_ordered_three_rules_wrong_order(self):
        """Extended temporal_ordered: middle rule fires last → no match."""
        yaml = """
title: Extended Ordered 3 Correlation
name: ext_ordered3_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon and suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=10)
        t3 = t2 + timedelta(seconds=10)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            self._fire(matcher, "suspicious", ts=t2)
            matches = self._fire(matcher, "successful_logon", ts=t3)
            assert not any(m.rule.name == "ext_ordered3_corr" for m in matches)

    def test_group_by_isolation(self):
        """Extended AND: group-by keeps user windows separate."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            # failed_logon for alice, successful_logon for bob — different groups
            self._fire(matcher, "failed_logon", user="alice", ts=now)
            matches = self._fire(matcher, "successful_logon", user="bob", ts=now)
            assert not any(m.rule.name == "ext_and_corr" for m in matches)


class TestModifiers:
    """Test that all Sigma modifiers produce correct matching behavior end-to-end."""

    def _match(self, yaml_str: str, data: dict, logsource: EventLogSource | None = None):
        collection = SigmaCollection.from_yaml(yaml_str)
        ls = logsource or EventLogSource(category="test", product="test")
        with SigmaMatcher(collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=ls,
                data=data,
            )
            return matcher.match(event)

    def test_startswith(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|startswith: "cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "cmd.exe /c dir"})) == 1
        assert len(self._match(yaml_str, {"field": "CMD.exe"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "not cmd"})) == 0

    def test_endswith(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|endswith: ".exe"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "cmd.exe"})) == 1
        assert len(self._match(yaml_str, {"field": "CMD.EXE"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "cmd.bat"})) == 0

    def test_base64(self):
        # base64("foobar") == "Zm9vYmFy"
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|base64: "foobar"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "Zm9vYmFy"})) == 1
        assert len(self._match(yaml_str, {"field": "zm9vymfy"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "foobar"})) == 0  # raw value does not match
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_base64offset(self):
        # base64offset("foobar") == ["Zm9vYmFy", "Zvb2Jhc", "mb29iYX"]
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|base64offset: "foobar"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "Zm9vYmFy"})) == 1  # offset 0
        assert len(self._match(yaml_str, {"field": "Zvb2Jhc"})) == 1  # offset 1
        assert len(self._match(yaml_str, {"field": "mb29iYX"})) == 1  # offset 2
        assert len(self._match(yaml_str, {"field": "foobar"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_wide(self):
        # wide("cmd") encodes each ASCII char as two bytes (UTF-16LE), resulting in "c\x00m\x00d\x00"
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|wide: "cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "c\x00m\x00d\x00"})) == 1
        assert len(self._match(yaml_str, {"field": "cmd"})) == 0  # not wide-encoded
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_utf16be(self):
        # utf16be("ab") == "\x00a\x00b" (big-endian null-prefixed pairs)
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|utf16be: "ab"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "\x00a\x00b"})) == 1
        assert len(self._match(yaml_str, {"field": "ab"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_utf16(self):
        # utf16("ab") == "\ufeffa\x00b\x00" (BOM + UTF-16LE pairs)
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|utf16: "ab"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "\ufeffa\x00b\x00"})) == 1
        assert len(self._match(yaml_str, {"field": "ab"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_windash(self):
        # windash expands the leading "-" to "-", "/", en-dash, em-dash, horizontal bar
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|windash: "-cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "-cmd"})) == 1
        assert len(self._match(yaml_str, {"field": "/cmd"})) == 1  # slash variant
        assert len(self._match(yaml_str, {"field": "\u2013cmd"})) == 1  # en-dash variant
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_all_modifier(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|contains|all:
            - "word1"
            - "word2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "word1 and word2 here"})) == 1
        assert len(self._match(yaml_str, {"field": "only word1"})) == 0
        assert len(self._match(yaml_str, {"field": "only word2"})) == 0
        assert len(self._match(yaml_str, {"field": "neither"})) == 0

    def test_negate_modifier(self):
        # |neq wraps the detection item in NOT
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|neq: "blocked"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "allowed"})) == 1
        assert len(self._match(yaml_str, {"field": "blocked"})) == 0

    def test_compare_lt(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|lt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 5})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 0
        assert len(self._match(yaml_str, {"field": 15})) == 0

    def test_compare_lte(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|lte: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 5})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 1
        assert len(self._match(yaml_str, {"field": 15})) == 0

    def test_compare_gte(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|gte: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 15})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 1
        assert len(self._match(yaml_str, {"field": 5})) == 0

    def test_cased(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|cased: "CasedValue"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "CasedValue"})) == 1
        assert len(self._match(yaml_str, {"field": "casedvalue"})) == 0  # case-sensitive mismatch
        assert len(self._match(yaml_str, {"field": "CASEDVALUE"})) == 0

    def test_exists_true(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|exists: true
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "anything"})) == 1
        assert len(self._match(yaml_str, {"field": None})) == 1  # key present, value null
        assert len(self._match(yaml_str, {"other": "val"})) == 0  # key absent

    def test_exists_false(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|exists: false
    condition: selection
"""
        assert len(self._match(yaml_str, {"other": "val"})) == 1  # field absent
        assert len(self._match(yaml_str, {"field": "anything"})) == 0  # field present

    def test_fieldref(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref: "field2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "abc"})) == 1
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "def"})) == 0

    def test_fieldref_contains(self):
        # field1 must contain the value of field2
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref|contains: "field2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field1": "abcdef", "field2": "abc"})) == 1
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "abcdef"})) == 0

    def test_re_ignorecase(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|i: "^pattern$"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "pattern"})) == 1
        assert len(self._match(yaml_str, {"field": "PATTERN"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_re_multiline(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|m: "^test$"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "prefix\ntest\nsuffix"})) == 1
        assert len(self._match(yaml_str, {"field": "prefix\nsuffix"})) == 0

    def test_re_dotall(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|s: "test.data"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "test\ndata"})) == 1  # dot matches newline
        assert len(self._match(yaml_str, {"field": "testXdata"})) == 1
        assert len(self._match(yaml_str, {"field": "no match"})) == 0


def _make_event(data: dict, raw: str | None = None) -> Event:
    return Event(
        timestamp=datetime.now(tz=timezone.utc),
        logsource=EventLogSource(category="test", product="test"),
        data=data,
        raw=raw,
    )


class TestMatchingPolicy:
    """The matcher must compile rule regexes with the active SigmaPolicy's regex engine."""

    REDOS_RULE = """
title: ReDoS via untrusted rule
name: redos
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|re: '(a+)+$'
    condition: selection
"""

    WILDCARD_RULE = """
title: Wildcards
name: wildcards
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine: '*foo?bar*'
    keywords:
        - '*baz*'
        - '|re': 'q+x'
    condition: selection or keywords
"""

    def test_default_policy_uses_re2(self):
        from sigma.matching.compiler import MatchCompiler
        from sigma.policy import default_policy
        from sigma.policy.profiles import SafePolicy

        assert MatchCompiler().policy is default_policy is SafePolicy
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE))
        assert matcher._compiler.policy is SafePolicy

    def test_redos_bounded_with_default_policy(self):
        import time

        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE))
        start = time.perf_counter()
        result = matcher.match(_make_event({"CommandLine": "a" * 64 + "!"}))
        assert time.perf_counter() - start < 1.0
        assert result == []
        assert len(matcher.match(_make_event({"CommandLine": "aaaa"}))) == 1

    def test_wildcards_and_keywords_with_re2(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.WILDCARD_RULE))
        assert len(matcher.match(_make_event({"CommandLine": "xxFOO-BARyy"}))) == 1
        assert len(matcher.match(_make_event({"CommandLine": "foobar"}))) == 0
        assert len(matcher.match(_make_event({"x": "1"}, raw="some BAZ line"))) == 1
        assert len(matcher.match(_make_event({"x": "1"}, raw="aqqqx"))) == 1
        assert len(matcher.match(_make_event({"x": "1"}, raw="nothing"))) == 0

    def test_explicit_policy_is_used(self):
        from sigma.policy.profiles import TrustedPolicy

        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE), policy=TrustedPolicy)
        assert matcher._compiler.policy is TrustedPolicy

    def test_pipeline_policy_is_used(self):
        from sigma.policy.profiles import TrustedPolicy
        from sigma.processing.pipeline import ProcessingPipeline

        pipeline = ProcessingPipeline(policy=TrustedPolicy)
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE), pipeline=pipeline)
        assert matcher._compiler.policy is TrustedPolicy

    def test_explicit_policy_overrides_pipeline_policy(self):
        from sigma.policy.profiles import SafePolicy, TrustedPolicy
        from sigma.processing.pipeline import ProcessingPipeline

        pipeline = ProcessingPipeline(policy=TrustedPolicy)
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(self.REDOS_RULE), pipeline=pipeline, policy=SafePolicy
        )
        assert matcher._compiler.policy is SafePolicy

    def test_custom_engine_receives_all_patterns(self):
        from sigma.matching.compiler import MatchCompiler
        from sigma.policy import SigmaPolicy
        from sigma.policy.regex_engine import PythonRegexEngine

        class RecordingEngine(PythonRegexEngine):
            def __init__(self):
                self.patterns = []

            def compile(self, pattern, flags=0):
                self.patterns.append(pattern)
                return super().compile(pattern, flags)

        engine = RecordingEngine()
        compiler = MatchCompiler(policy=SigmaPolicy(regex_engine=engine))
        compiler.compile_rule(SigmaCollection.from_yaml(self.WILDCARD_RULE).rules[0])
        compiler.compile_rule(SigmaCollection.from_yaml(self.REDOS_RULE).rules[0])
        assert len(engine.patterns) == 4
        assert "(a+)+$" in engine.patterns


class TestRevisionMode:
    """Out-of-order ingest with revisable tentative correlation alerts.

    Revision mode (``revise_correlations=True``) only accepts ``event_count`` and plain-reference
    ``temporal_ordered`` correlation rules. Correlation results are reconciled against a replay of
    all ingested events in canonical order (timestamp, then event id), mirroring regular matching.
    """

    EVENT_COUNT_YAML = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
---
title: Correlation
name: correlation_rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
"""

    TEMPORAL_ORDERED_YAML = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Access Rule
name: access_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "access"
    condition: selection
---
title: Ordered Temporal Correlation
name: ordered_corr
status: test
correlation:
    type: temporal_ordered
    rules:
        - login_rule
        - access_rule
    group-by:
        - user
    timespan: 5m
"""

    @staticmethod
    def _event(timestamp: datetime, data: dict) -> Event:
        return Event(
            timestamp=timestamp,
            logsource=EventLogSource(category="test", product="test"),
            data=data,
        )

    @staticmethod
    def _matcher(yaml_str: str) -> SigmaMatcher:
        return SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    # -- construction validation ---------------------------------------------

    def test_default_mode_does_not_enable_revision(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.EVENT_COUNT_YAML))
        assert matcher._revision_engine is None

    def test_unsupported_correlation_type_rejected(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Value Count Correlation
name: vc_corr
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
        field: user
"""
        with pytest.raises(ValueError, match="not supported"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    def test_plain_temporal_rejected(self):
        # temporal (unordered) is not among the two supported correlation types.
        yaml_str = self.TEMPORAL_ORDERED_YAML.replace("temporal_ordered", "temporal")
        with pytest.raises(ValueError, match="not supported"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    def test_extended_condition_rejected(self):
        # temporal_ordered with an extended condition instead of a plain rules reference list.
        yaml_str = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Ordered Correlation
name: ordered_corr
status: test
correlation:
    type: temporal_ordered
    condition: login_rule
    timespan: 5m
"""
        with pytest.raises(ValueError, match="plain rules reference list"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    def test_plain_rule_without_name_rejected(self):
        yaml_str = """
title: Unnamed Rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
"""
        with pytest.raises(ValueError, match="unique non-empty name"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    def test_unknown_reference_rejected(self):
        yaml_str = self.EVENT_COUNT_YAML.replace("- base_rule", "- ghost_rule")
        with pytest.raises(ValueError):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)

    def test_supported_combination_accepted(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
        event: "login"
    condition: selection
---
title: Event Count Correlation
name: count_corr
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
---
title: Ordered Temporal Correlation
name: ordered_corr
status: test
correlation:
    type: temporal_ordered
    rules:
        - base_rule
    timespan: 5m
"""
        matcher = SigmaMatcher(SigmaCollection.from_yaml(yaml_str), revise_correlations=True)
        assert len(matcher._correlation_matchers) == 2

    # -- direct match APIs are blocked in revision mode ----------------------

    def test_match_blocked_in_revision_mode(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        event = self._event(datetime.now(tz=timezone.utc), {"field": "trigger"})
        with pytest.raises(ValueError, match="ingest"):
            matcher.match(event)

    def test_bulk_match_blocked_in_revision_mode(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        event = self._event(datetime.now(tz=timezone.utc), {"field": "trigger"})
        with pytest.raises(ValueError, match="ingest"):
            matcher.bulk_match([event])

    def test_ingest_blocked_in_default_mode(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.EVENT_COUNT_YAML))
        event = self._event(datetime.now(tz=timezone.utc), {"field": "trigger"})
        with pytest.raises(ValueError, match="revise_correlations"):
            matcher.ingest(event, "e1")

    def test_advance_watermark_blocked_in_default_mode(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.EVENT_COUNT_YAML))
        with pytest.raises(ValueError, match="revise_correlations"):
            matcher.advance_watermark(datetime.now(tz=timezone.utc))

    # -- ingest validation ----------------------------------------------------

    def test_ingest_rejects_empty_or_non_string_id(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        for bad_id in ("", 123, None):
            with pytest.raises(ValueError, match="event_id"):
                matcher.ingest(self._event(t, {"field": "trigger"}), bad_id)  # type: ignore[arg-type]
        assert matcher._revision_engine._events == {}

    def test_ingest_rejects_duplicate_id(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.ingest(self._event(t, {"field": "trigger"}), "e1")
        with pytest.raises(ValueError, match="already ingested"):
            matcher.ingest(self._event(t + timedelta(seconds=1), {"field": "trigger"}), "e1")

    def test_ingest_rejects_naive_timestamp(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        with pytest.raises(ValueError, match="timezone-aware"):
            matcher.ingest(self._event(datetime(2025, 1, 1), {"field": "trigger"}), "e1")
        assert matcher._revision_engine._events == {}

    def test_ingest_rejects_non_event(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        with pytest.raises(ValueError, match="Event"):
            matcher.ingest({"field": "trigger"}, "e1")  # type: ignore[arg-type]

    def test_failed_ingest_leaves_state_unchanged(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.ingest(self._event(t, {"field": "trigger"}), "e1")
        with pytest.raises(ValueError):
            matcher.ingest(self._event(t + timedelta(seconds=1), {"field": "trigger"}), "e1")
        assert sorted(matcher._revision_engine._events) == ["e1"]

    # -- base hits ------------------------------------------------------------

    def test_ingest_returns_base_hits_only_below_threshold(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        result = matcher.ingest(self._event(t, {"field": "trigger", "src_ip": "1.2.3.4"}), "e1")
        assert set(result) == {"base", "upsert", "remove"}
        assert [m.rule.name for m in result["base"]] == ["base_rule"]
        assert result["upsert"] == {}
        assert result["remove"] == set()

    def test_ingest_base_empty_when_no_plain_rule_matches(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        result = matcher.ingest(
            self._event(t, {"field": "something else", "src_ip": "1.2.3.4"}), "e1"
        )
        assert result["base"] == []
        assert result["upsert"] == {}

    def test_each_event_runs_plain_rules_only_once(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        event = self._event(t, {"field": "trigger", "src_ip": "1.2.3.4"})
        matcher.ingest(event, "e1")
        matcher.ingest(self._event(t + timedelta(seconds=1), {"field": "trigger"}), "e2")
        # The stored base matches are evaluated once and reused by every replay.
        assert len(matcher._revision_engine._base_matches["e1"]) == 1
        assert len(matcher._revision_engine._base_matches["e2"]) == 1

    # -- event_count tentative alerts and late evidence -----------------------

    def test_event_count_alert_after_threshold(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        for i in range(2):
            result = matcher.ingest(
                self._event(t + timedelta(seconds=i), {"field": "trigger", "src_ip": "ip"}),
                f"e{i}",
            )
            assert result["upsert"] == {}
        result = matcher.ingest(
            self._event(t + timedelta(seconds=2), {"field": "trigger", "src_ip": "ip"}), "e2"
        )
        assert list(result["upsert"]) == [("e2", "correlation_rule", 0)]

    def test_late_event_revises_existing_alert_evidence(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        data = {"field": "trigger", "src_ip": "ip"}
        matcher.ingest(self._event(t, data), "e1")
        matcher.ingest(self._event(t + timedelta(seconds=30), data), "e2")
        third = matcher.ingest(self._event(t + timedelta(seconds=60), data), "e3")
        key = ("e3", "correlation_rule", 0)
        assert key in third["upsert"]
        assert matcher._revision_engine._evidence_ids(third["upsert"][key]) == (
            "e1",
            "e2",
            "e3",
        )

        # A late event with an intermediate timestamp joins the window and revises the evidence.
        revised = matcher.ingest(self._event(t + timedelta(seconds=45), data), "e-late")
        # The late event itself reaches the threshold and the earlier alert's evidence changed.
        assert ("e-late", "correlation_rule", 0) in revised["upsert"]
        assert key in revised["upsert"]
        assert matcher._revision_engine._evidence_ids(revised["upsert"][key]) == (
            "e1",
            "e2",
            "e-late",
            "e3",
        )
        assert revised["remove"] == set()

    def test_groups_remain_isolated(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        # Group "b" only receives two events, below the threshold of three.
        b1 = matcher.ingest(
            self._event(t + timedelta(seconds=10), {"field": "trigger", "src_ip": "b"}), "b1"
        )
        b2 = matcher.ingest(
            self._event(t + timedelta(seconds=20), {"field": "trigger", "src_ip": "b"}), "b2"
        )
        assert b1["upsert"] == {} and b2["upsert"] == {}
        # Three events for group "a" fire the correlation for that group only.
        matcher.ingest(self._event(t, {"field": "trigger", "src_ip": "a"}), "a1")
        matcher.ingest(
            self._event(t + timedelta(seconds=1), {"field": "trigger", "src_ip": "a"}), "a2"
        )
        result = matcher.ingest(
            self._event(t + timedelta(seconds=2), {"field": "trigger", "src_ip": "a"}), "a3"
        )
        assert list(result["upsert"]) == [("a3", "correlation_rule", 0)]
        match = result["upsert"][("a3", "correlation_rule", 0)]
        assert match.group_values == {"src_ip": "a"}

    # -- temporal_ordered out-of-order behavior -------------------------------

    def test_temporal_ordered_fires_on_late_predecessor(self):
        matcher = self._matcher(self.TEMPORAL_ORDERED_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        # The access event arrives first; no ordered chain exists yet.
        first = matcher.ingest(
            self._event(t + timedelta(minutes=2), {"event": "access", "user": "alice"}),
            "access1",
        )
        assert [m.rule.name for m in first["base"]] == ["access_rule"]
        assert first["upsert"] == {}

        # The login arrives late with an earlier timestamp: the chain is now complete.
        revised = matcher.ingest(
            self._event(t + timedelta(minutes=1), {"event": "login", "user": "alice"}),
            "login-late",
        )
        key = ("access1", "ordered_corr", 0)
        assert list(revised["upsert"]) == [key]
        assert matcher._revision_engine._evidence_ids(revised["upsert"][key]) == (
            "login-late",
            "access1",
        )

    def test_temporal_ordered_wrong_order_does_not_fire(self):
        matcher = self._matcher(self.TEMPORAL_ORDERED_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.ingest(
            self._event(t + timedelta(minutes=1), {"event": "access", "user": "bob"}), "b-access"
        )
        result = matcher.ingest(
            self._event(t + timedelta(minutes=2), {"event": "login", "user": "bob"}), "b-login"
        )
        assert result["upsert"] == {}

    def test_same_timestamp_sorted_by_event_id(self):
        # Events sharing a timestamp are replayed in lexicographic event-id order.
        matcher = self._matcher(self.TEMPORAL_ORDERED_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        # Ingest the access (id "a") before the login (id "b") at the same timestamp.
        matcher.ingest(self._event(t, {"event": "access", "user": "u"}), "a")
        result = matcher.ingest(self._event(t, {"event": "login", "user": "u"}), "b")
        # Canonical order puts "a" (access) before "b" (login): the ordered rule cannot fire.
        assert result["upsert"] == {}

    # -- watermark ------------------------------------------------------------

    def test_initial_watermark_is_none(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        assert matcher._revision_engine.watermark is None

    def test_advance_watermark_returns_none_and_finalizes(self):
        matcher = self._matcher(self.TEMPORAL_ORDERED_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.ingest(self._event(t, {"event": "login", "user": "alice"}), "login1")
        result = matcher.ingest(
            self._event(t + timedelta(minutes=1), {"event": "access", "user": "alice"}),
            "access1",
        )
        key = ("access1", "ordered_corr", 0)
        assert key in result["upsert"]

        assert matcher.advance_watermark(t + timedelta(minutes=2)) is None
        assert list(matcher._revision_engine._finalized) == [key]
        assert matcher._revision_engine.watermark == t + timedelta(minutes=2)

    def test_watermark_can_stay_in_place(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.advance_watermark(t)
        # Equal timestamp is accepted and leaves the watermark unchanged.
        matcher.advance_watermark(t)
        assert matcher._revision_engine.watermark == t

    def test_watermark_rejects_naive_and_backwards(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.advance_watermark(t)
        with pytest.raises(ValueError, match="timezone-aware"):
            matcher.advance_watermark(datetime(2025, 1, 1))
        with pytest.raises(ValueError, match="backwards"):
            matcher.advance_watermark(t - timedelta(seconds=1))

    def test_ingest_after_watermark_must_be_later(self):
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.advance_watermark(t)
        with pytest.raises(ValueError, match="later than the current watermark"):
            matcher.ingest(self._event(t, {"field": "trigger", "src_ip": "ip"}), "at-watermark")
        # Exactly one second later is accepted.
        result = matcher.ingest(
            self._event(t + timedelta(seconds=1), {"field": "trigger", "src_ip": "ip"}),
            "after",
        )
        assert [m.rule.name for m in result["base"]] == ["base_rule"]

    def test_finalized_alert_is_never_revised_or_removed(self):
        matcher = self._matcher(self.TEMPORAL_ORDERED_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        matcher.ingest(self._event(t, {"event": "login", "user": "alice"}), "login1")
        result = matcher.ingest(
            self._event(t + timedelta(minutes=1), {"event": "access", "user": "alice"}),
            "access1",
        )
        key = ("access1", "ordered_corr", 0)
        assert key in result["upsert"]
        matcher.advance_watermark(t + timedelta(minutes=2))

        # More in-order activity produces a new tentative alert but cannot touch the finalized one.
        matcher.ingest(
            self._event(t + timedelta(minutes=3), {"event": "login", "user": "alice"}), "login2"
        )
        later = matcher.ingest(
            self._event(t + timedelta(minutes=4), {"event": "access", "user": "alice"}),
            "access2",
        )
        assert key not in later["upsert"]
        assert key not in later["remove"]
        assert key in matcher._revision_engine._finalized
        assert ("access2", "ordered_corr", 0) in later["upsert"]

    def test_early_finalized_hit_remains_evidence_for_later_alert(self):
        # A base hit at/before the watermark stays in the correlation window for later events.
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        data = {"field": "trigger", "src_ip": "ip"}
        matcher.ingest(self._event(t, data), "e1")
        matcher.ingest(self._event(t + timedelta(seconds=30), data), "e2")
        matcher.advance_watermark(t + timedelta(seconds=30))
        # The third event after the watermark still counts the two finalized early hits.
        result = matcher.ingest(self._event(t + timedelta(minutes=1), data), "e3")
        key = ("e3", "correlation_rule", 0)
        assert key in result["upsert"]
        assert matcher._revision_engine._evidence_ids(result["upsert"][key]) == (
            "e1",
            "e2",
            "e3",
        )

    # -- reconciliation against regular matching ------------------------------

    def test_replay_matches_regular_streaming_matching(self):
        # The canonical-order replay must produce exactly the alerts that regular match() emits
        # when the same events are fed in canonical (timestamp, id) order.
        yaml_str = self.TEMPORAL_ORDERED_YAML
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        # Deliberately out-of-order ingest sequence.
        ingested = [
            ("access1", t + timedelta(minutes=2), {"event": "access", "user": "alice"}),
            ("login-late", t + timedelta(minutes=1), {"event": "login", "user": "alice"}),
            ("login2", t + timedelta(minutes=3), {"event": "login", "user": "alice"}),
            ("access2", t + timedelta(minutes=4), {"event": "access", "user": "alice"}),
        ]
        revision_matcher = self._matcher(yaml_str)
        for event_id, timestamp, data in ingested:
            revision_matcher.ingest(self._event(timestamp, data), event_id)
        replayed = set(revision_matcher._revision_engine._replay())

        regular = SigmaMatcher(SigmaCollection.from_yaml(yaml_str))
        expected: set[tuple[str, str, int]] = set()
        for event_id, timestamp, data in sorted(ingested, key=lambda item: (item[1], item[0])):
            outputs = regular.match(self._event(timestamp, data))
            for output in outputs:
                if output.rule.name == "ordered_corr":
                    expected.add((event_id, output.rule.name, 0))
        assert replayed == expected
        assert ("access1", "ordered_corr", 0) in expected
        assert ("access2", "ordered_corr", 0) in expected

    def test_replay_uses_inclusive_window_both_ends(self):
        # An event exactly one timespan before the triggering event is still inside the window.
        matcher = self._matcher(self.EVENT_COUNT_YAML)
        t = datetime(2025, 1, 1, tzinfo=timezone.utc)
        data = {"field": "trigger", "src_ip": "ip"}
        matcher.ingest(self._event(t, data), "e1")
        matcher.ingest(self._event(t + timedelta(minutes=2, seconds=30), data), "e2")
        result = matcher.ingest(self._event(t + timedelta(minutes=5), data), "e3")
        # t and t+5m are exactly 5 minutes apart: the inclusive window retains all three events.
        assert ("e3", "correlation_rule", 0) in result["upsert"]


class TestMatcherVersioning:
    """SigmaMatcher pins one published collection version at construction.

    The matcher matches and reports against that version for its whole
    lifetime: later atomic filter batches publish new versions that existing
    matchers never see, failed batches are invisible everywhere, and a
    pipeline passed to a matcher only transforms its private rule snapshot.
    """

    ADMIN_FILTER_YAML = """
title: Exclude administrator accounts
logsource:
    category: process_creation
    product: windows
filter:
  rules:
    - test_rule
  selection:
      User: admin
  condition: not selection
"""

    CORRELATION_YAML = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
---
title: Event Count Correlation
name: correlation_rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 2
"""

    @staticmethod
    def _correlation_filter_yaml(marker_user: str, detection_name: str) -> str:
        return f"""
title: Exclude {marker_user} accounts
logsource:
    category: test
    product: test
filter:
  rules:
    - base_rule
  {detection_name}:
      User: {marker_user}
  condition: not {detection_name}
"""

    @staticmethod
    def _event(data: dict, logsource: EventLogSource | None = None) -> Event:
        return Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=logsource or EventLogSource(category="process_creation", product="windows"),
            data=data,
        )

    @classmethod
    def _correlation_event(cls, data: dict, timestamp: datetime | None = None) -> Event:
        return Event(
            timestamp=timestamp or datetime.now(tz=timezone.utc),
            logsource=EventLogSource(category="test", product="test"),
            data=data,
        )

    def test_matcher_keeps_pinned_version_and_reports_its_rules(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        assert matcher.pinned_version == 0

        user_event = self._event({"CommandLine": "C:\\tools\\mimikatz.exe", "User": "alice"})
        first_matches = matcher.match(user_event)
        assert len(first_matches) == 1
        captured_match = first_matches[0]
        assert captured_match.rule.name == "test_rule"
        # The reported rule reflects the conditions actually used (original).
        assert captured_match.rule.detection.condition[0] == "selection"
        assert captured_match.rule is matcher.rule_matchers[0].rule

        admin_event = self._event({"CommandLine": "C:\\tools\\mimikatz.exe", "User": "admin"})
        assert len(matcher.match(admin_event)) == 1

        # Publish an atomic filter batch that excludes admin events.
        admin_filter = SigmaFilter.from_yaml(self.ADMIN_FILTER_YAML)
        assert simple_collection.apply_filters([admin_filter], atomic=True) is None
        assert simple_collection.version == 1

        # The existing matcher still matches and reports the OLD version:
        # the admin event fires under the old condition...
        assert len(matcher.match(admin_event)) == 1
        # ...and the already returned SigmaMatch keeps its original rule.
        assert captured_match.rule.detection.condition[0] == "selection"
        assert captured_match.rule is matcher.rule_matchers[0].rule
        # New matches from the same old matcher reference the same pinned rule.
        again = matcher.match(user_event)
        assert len(again) == 1
        assert again[0].rule is captured_match.rule

        # A matcher constructed after the update uses the latest published version.
        new_matcher = SigmaMatcher(simple_collection)
        assert new_matcher.pinned_version == 1
        assert new_matcher.match(admin_event) == []
        new_user_matches = new_matcher.match(user_event)
        assert len(new_user_matches) == 1
        new_rule = new_matcher.rule_matchers[0].rule
        assert new_rule is new_user_matches[0].rule
        assert new_rule.detection.condition[0] != "selection"
        assert "_filt_" in new_rule.detection.condition[0]
        # The collection itself queries the new published version too.
        assert simple_collection["test_rule"].detection.condition[0] == (
            new_rule.detection.condition[0]
        )

    def test_failed_atomic_batch_is_invisible_to_existing_and_new_matchers(self, simple_collection):
        existing = SigmaMatcher(simple_collection)
        admin_event = self._event({"CommandLine": "C:\\tools\\mimikatz.exe", "User": "admin"})
        assert len(existing.match(admin_event)) == 1

        class _BoomFilter(SigmaFilter):
            def apply_on_rule(self, rule):  # type: ignore[override]
                raise RuntimeError("batch boom")

        good_filter = SigmaFilter.from_yaml(self.ADMIN_FILTER_YAML)
        bad_filter = _BoomFilter.from_yaml(self.ADMIN_FILTER_YAML)

        with pytest.raises(RuntimeError, match="batch boom"):
            simple_collection.apply_filters([good_filter, bad_filter], atomic=True)

        assert simple_collection.version == 0
        # Existing matcher keeps matching the complete old version.
        assert len(existing.match(admin_event)) == 1
        assert existing.rule_matchers[0].rule.detection.condition[0] == "selection"
        # A matcher constructed after the failed batch also sees the old version.
        fresh = SigmaMatcher(simple_collection)
        assert fresh.pinned_version == 0
        assert len(fresh.match(admin_event)) == 1
        assert fresh.rule_matchers[0].rule.detection.condition[0] == "selection"
        assert not [
            name
            for name in fresh.rule_matchers[0].rule.detection.detections
            if name.startswith("_filt_")
        ]

    def test_pipeline_passed_to_matcher_only_transforms_its_snapshot(self, simple_collection):
        pipeline = ProcessingPipeline(
            [ProcessingItem(FieldMappingTransformation({"CommandLine": "process.command_line"}))]
        )
        piped_matcher = SigmaMatcher(simple_collection, pipeline=pipeline)

        mapped_event = self._event(
            {"process.command_line": "C:\\tools\\mimikatz.exe", "User": "alice"}
        )
        assert len(piped_matcher.match(mapped_event)) == 1
        # The piped matcher evaluates the mapped field name, not the original.
        assert (
            piped_matcher.match(
                self._event({"CommandLine": "C:\\tools\\mimikatz.exe", "User": "alice"})
            )
            == []
        )
        # Its rules are private copies, not the collection's rule objects.
        assert piped_matcher.rule_matchers[0].rule is not simple_collection.rules[0]

        # The collection query and a matcher without pipeline are unaffected.
        detection_item = (
            simple_collection.rules[0].detection.detections["selection"].detection_items[0]
        )
        assert detection_item.field == "CommandLine"
        plain_matcher = SigmaMatcher(simple_collection)
        assert len(plain_matcher.match(self._event({"CommandLine": "mimikatz.exe"}))) == 1
        assert plain_matcher.match(self._event({"process.command_line": "mimikatz.exe"})) == []

    def test_pipelines_of_two_matchers_do_not_interfere(self, simple_collection):
        pipeline_cmd = ProcessingPipeline(
            [ProcessingItem(FieldMappingTransformation({"CommandLine": "process.command_line"}))]
        )
        pipeline_short = ProcessingPipeline(
            [ProcessingItem(FieldMappingTransformation({"CommandLine": "cmdline"}))]
        )
        matcher_cmd = SigmaMatcher(simple_collection, pipeline=pipeline_cmd)
        matcher_short = SigmaMatcher(simple_collection, pipeline=pipeline_short)

        assert len(matcher_cmd.match(self._event({"process.command_line": "mimikatz"}))) == 1
        assert matcher_cmd.match(self._event({"cmdline": "mimikatz"})) == []
        assert len(matcher_short.match(self._event({"cmdline": "mimikatz"}))) == 1
        assert matcher_short.match(self._event({"process.command_line": "mimikatz"})) == []

        # The shared collection rule still carries the original field name.
        detection_item = (
            simple_collection.rules[0].detection.detections["selection"].detection_items[0]
        )
        assert detection_item.field == "CommandLine"

    def test_correlation_match_reports_pinned_references_after_update(self):
        collection = SigmaCollection.from_yaml(self.CORRELATION_YAML)
        matcher = SigmaMatcher(collection)
        now = datetime(2025, 1, 1, tzinfo=timezone.utc)
        admin_data = {"field": "trigger", "src_ip": "1.2.3.4", "User": "admin"}

        matcher.match(self._correlation_event(admin_data, now))
        second = matcher.match(self._correlation_event(admin_data, now))
        base_match = next(m for m in second if m.rule.name == "base_rule")
        correlation_match = next(m for m in second if m.rule.name == "correlation_rule")

        pinned_base = matcher.rule_matchers[0].rule
        assert base_match.rule is pinned_base
        # The correlation alert's rule and its resolved references belong to the
        # pinned version and reflect the conditions in use.
        assert correlation_match.rule is matcher._correlation_matchers[0].rule
        assert correlation_match.rule.rules[0].rule is pinned_base
        assert pinned_base.detection.condition[0] == "selection"

        # Publish two atomic filter batches excluding admin and service users.
        collection.apply_filters(
            [SigmaFilter.from_yaml(self._correlation_filter_yaml("admin", "selection_admin"))],
            atomic=True,
        )
        collection.apply_filters(
            [SigmaFilter.from_yaml(self._correlation_filter_yaml("svc", "selection_service"))],
            atomic=True,
        )
        assert collection.version == 2

        # The already returned correlation alert still reports the old version's
        # rule graph; later publications cannot mutate it.
        assert correlation_match.rule.rules[0].rule.detection.condition[0] == "selection"
        assert base_match.rule.detection.condition[0] == "selection"
        assert correlation_match.rule.rules[0].rule is pinned_base

        # A new matcher uses version 2: admin and svc events are both excluded,
        # while ordinary users still drive the correlation.
        new_matcher = SigmaMatcher(collection)
        assert new_matcher.pinned_version == 2
        for user in ("admin", "svc"):
            blocked = new_matcher.match(
                self._correlation_event(
                    {"field": "trigger", "src_ip": "1.2.3.4", "User": user}, now
                )
            )
            assert not [m for m in blocked if m.rule.name == "base_rule"]

        user_data = {"field": "trigger", "src_ip": "1.2.3.4", "User": "alice"}
        new_matcher.match(self._correlation_event(user_data, now))
        triggered = new_matcher.match(self._correlation_event(user_data, now))
        new_correlation = next(m for m in triggered if m.rule.name == "correlation_rule")
        new_pinned_base = new_matcher.rule_matchers[0].rule
        assert new_correlation.rule.rules[0].rule is new_pinned_base
        assert new_pinned_base.detection.condition[0] != "selection"
        # Two filter clauses were published in two batches.
        assert (
            len(
                [name for name in new_pinned_base.detection.detections if name.startswith("_filt_")]
            )
            == 2
        )

    def test_construction_racing_publication_gets_complete_version(self, simple_collection):
        gate_started = threading.Event()
        gate_release = threading.Event()
        errors: list[BaseException] = []

        class _GatedFilter(SigmaFilter):
            def apply_on_rule(self, rule):  # type: ignore[override]
                gate_started.set()
                assert gate_release.wait(timeout=10)
                return super().apply_on_rule(rule)

        gated_filter = _GatedFilter.from_yaml(self.ADMIN_FILTER_YAML)

        def update() -> None:
            try:
                simple_collection.apply_filters([gated_filter], atomic=True)
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        updater = threading.Thread(target=update)
        updater.start()
        assert gate_started.wait(timeout=10)

        # The batch is mid-flight while holding the collection lock. A matcher
        # constructor starting now must wait for publication and then receive
        # the complete new version (never a torn graph).
        constructed: dict[str, SigmaMatcher] = {}

        def construct() -> None:
            constructed["matcher"] = SigmaMatcher(simple_collection)

        constructor = threading.Thread(target=construct)
        constructor.start()
        constructor.join(timeout=0.5)
        assert constructor.is_alive()  # blocked on the version lock

        gate_release.set()
        updater.join(timeout=10)
        constructor.join(timeout=10)
        assert not updater.is_alive() and not constructor.is_alive()
        assert errors == []

        matcher = constructed["matcher"]
        assert matcher.pinned_version == 1
        assert simple_collection.version == 1
        # The constructor linearized after the publication: it uses the new rules.
        assert matcher.match(self._event({"CommandLine": "mimikatz.exe", "User": "admin"})) == []

    def test_concurrent_construction_during_updates_stays_version_consistent(self):
        simple = SigmaCollection.from_yaml("""
title: Test Rule
name: test_rule
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "mimikatz"
    condition: selection
""")

        def marker_filter(index: int) -> SigmaFilter:
            return SigmaFilter.from_yaml(f"""
title: Marker {index}
logsource:
    category: process_creation
    product: windows
filter:
  rules:
    - test_rule
  marker_{index}:
      User: excl{index}
  condition: not marker_{index}
""")

        filters = [marker_filter(i) for i in range(1, 6)]
        errors: list[BaseException] = []
        stop = threading.Event()

        def construct() -> None:
            try:
                while not stop.is_set():
                    matcher = SigmaMatcher(simple)
                    version = matcher.pinned_version
                    rule = matcher.rule_matchers[0].rule
                    filter_count = len(
                        [name for name in rule.detection.detections if name.startswith("_filt_")]
                    )
                    assert filter_count == version
                    for index in range(1, 6):
                        hits = matcher.match(
                            self._event({"CommandLine": "mimikatz", "User": f"excl{index}"})
                        )
                        if version >= index:
                            assert hits == []
                        else:
                            assert len(hits) == 1
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=construct) for _ in range(3)]
        for thread in threads:
            thread.start()
        for filter_ in filters:
            simple.apply_filters([filter_], atomic=True)
        stop.set()
        for thread in threads:
            thread.join(timeout=30)
            assert not thread.is_alive()
        assert errors == []
        assert simple.version == 5
