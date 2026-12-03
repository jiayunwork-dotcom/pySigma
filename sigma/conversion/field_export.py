"""
Reusable field export plans.

A field export plan is prepared once from a :class:`sigma.collection.SigmaCollection` and a
backend's effective processing pipeline. Preparation applies the pipeline exactly once per
rule and records the origin (source name) of every field-name occurrence in the three
channels that carry field names:

* the left-hand side of detection items,
* the right-hand side of :class:`sigma.types.SigmaFieldReference` values,
* the ``fields`` projection list of the rule.

Each occurrence is tracked individually: a mapping that splits one field into several
branches lets every branch inherit the source of the original occurrence, and distinct
occurrences that are later renamed to the same final name keep their own source. Occurrences
removed by a transformation (dropped detection items, removed or replaced fields, empty
mapping results) do not contribute.

:meth:`FieldExportPlan.render` converts the prepared rules repeatedly with different
blocked source field sets without running the processing pipeline again.
"""

from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Callable, Iterator, Set as AbstractSet
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sigma.conditions import (
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError, SigmaFieldExportError
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.tracking import FieldMappingTracking
from sigma.processing.transformations import (
    AddFieldTransformation,
    AddFieldnamePrefixTransformation,
    AddFieldnameSuffixTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    FieldPrefixMappingTransformation,
    RemoveFieldTransformation,
    SetFieldTransformation,
    SetStateTransformation,
)
from sigma.processing.transformations.base import FieldMappingTransformationBase
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaFieldReference

if TYPE_CHECKING:
    from sigma.collection import SigmaCollection
    from sigma.conversion.base import Backend

# Processing transformations that are allowed while preparing a field export plan.
# The set is exact on concrete classes: arbitrary field-name functions and all other
# transformation types are rejected at preparation time.
ALLOWED_FIELD_EXPORT_TRANSFORMATIONS: frozenset[type[Any]] = frozenset(
    {
        FieldMappingTransformation,
        FieldPrefixMappingTransformation,
        AddFieldnamePrefixTransformation,
        AddFieldnameSuffixTransformation,
        DropDetectionItemTransformation,
        AddFieldTransformation,
        RemoveFieldTransformation,
        SetFieldTransformation,
        SetStateTransformation,
    }
)

FieldExportCallback = Callable[
    [SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any],
    Any,
]
"""Signature of the conversion callback, identical to ``Backend.convert``."""

BlockedSourceFields = AbstractSet[str] | set[str] | frozenset[str] | None


@dataclass(frozen=True)
class FieldProjection:
    """A single entry of a rule's ``fields`` projection after pipeline processing."""

    final_name: str
    """The field name as it exists after all processing steps."""

    source: str
    """The name of the occurrence before processing, or the name it was added with."""


@dataclass
class PreparedFieldRule:
    """A pipeline-processed rule snapshot together with its export provenance."""

    rule: SigmaRule
    """Frozen processed rule used as template for every render."""

    processing_state: dict[str, Any]
    """Copy of the pipeline state captured immediately after the single pipeline run."""

    condition_sources: tuple[str | None, ...]
    """
    Source names of all field operands of the conditions actually converted, in traversal
    order. Left-hand sides and field-reference right-hand sides are both included.
    """

    fields_provenance: tuple[FieldProjection, ...]
    """Provenance of every entry of the processed ``fields`` list, in order."""


@dataclass
class _LinName:
    """Lineage of a single name-bearing object (a detection item field or a fieldref)."""

    source: str | None
    obj: Any


@dataclass
class _LinLeaf:
    """Parallel lineage node for a leaf :class:`SigmaDetectionItem`."""

    source: str | None
    obj: SigmaDetectionItem
    refs: list[_LinName] = field(default_factory=list)


@dataclass
class _LinDet:
    """Parallel lineage node for a :class:`SigmaDetection`."""

    obj: SigmaDetection
    children: list[_LinLeaf | _LinDet] = field(default_factory=list)


def validate_blocked_source_fields(
    blocked_source_fields: BlockedSourceFields,
) -> frozenset[str]:
    """
    Validate a blocked source field list and return it as an immutable set.

    The parameter must be a set-like collection of non-empty strings. An empty collection
    (or ``None``) means that no source field is restricted. Comparison is case sensitive.

    :raises SigmaFieldExportError: if the parameter has an invalid type or contains an
        empty string or a non-string element.
    """
    if blocked_source_fields is None:
        return frozenset()
    if not isinstance(blocked_source_fields, AbstractSet):
        raise SigmaFieldExportError(
            "blocked_source_fields must be a set of non-empty strings; "
            f"got {type(blocked_source_fields).__name__}"
        )
    for name in blocked_source_fields:
        if not isinstance(name, str) or name == "":
            raise SigmaFieldExportError(
                "blocked_source_fields must consist only of non-empty strings"
            )
    return frozenset(blocked_source_fields)


def _iter_leaf_items(detection: SigmaDetection) -> Iterator[SigmaDetectionItem]:
    """Yield all leaf detection items contained in a detection tree."""
    for child in detection.detection_items:
        if isinstance(child, SigmaDetection):
            yield from _iter_leaf_items(child)
        else:
            yield child


def _walk_condition_tree(
    cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
) -> Iterator[ConditionFieldEqualsValueExpression | ConditionValueExpression]:
    """Yield all leaf operand expressions of a parsed condition tree."""
    if isinstance(cond, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        yield cond
    elif isinstance(cond, ConditionItem):
        for arg in cond.args:
            yield from _walk_condition_tree(arg)


class _RuleLineage:
    """
    Track per-occurrence source names through one pipeline pass on a single rule.

    The detection tree is reconciled against a parallel lineage tree after every processing
    item, so object identity and branch replacement preserve occurrence identity even when
    mappings split fields or later steps rename distinct occurrences to the same name. The
    ``fields`` list is tracked as parallel ``(current name, source)`` tokens using the same
    name mapping gates as the transformations themselves.
    """

    def __init__(self, rule: SigmaRule) -> None:
        self.rule = rule
        self.forest: dict[str, _LinDet] = {
            name: self._build_det(detection)
            for name, detection in rule.detection.detections.items()
        }
        # Parallel to rule.fields: (current final name, source name at birth).
        self.field_tokens: list[tuple[str, str]] = [
            (field_name, field_name) for field_name in rule.fields
        ]

    def _build_refs(self, item: SigmaDetectionItem) -> list[_LinName]:
        return [
            _LinName(source=value.field, obj=value)
            for value in item.value
            if isinstance(value, SigmaFieldReference)
        ]

    def _build_leaf(self, item: SigmaDetectionItem) -> _LinLeaf:
        return _LinLeaf(source=item.field, obj=item, refs=self._build_refs(item))

    def _build_det(self, detection: SigmaDetection) -> _LinDet:
        children: list[_LinLeaf | _LinDet] = []
        for child in detection.detection_items:
            if isinstance(child, SigmaDetection):
                children.append(self._build_det(child))
            else:
                children.append(self._build_leaf(child))
        return _LinDet(obj=detection, children=children)

    def _map_name_gated(self, item: ProcessingItem, name: str) -> list[str]:
        """
        Mirror ``FieldMappingTransformationBase._apply_field_name`` for one name occurrence
        without invoking the transformation or its pipeline tracking side effects.
        """
        transformation = item.transformation
        if not isinstance(transformation, FieldMappingTransformationBase):
            return [name]
        result = transformation.apply_field_name(name)
        if result is not None and item.match_field_name(name):
            if isinstance(result, str):
                return [result]
            return list(result)
        return [name]

    def _map_ref_targets(self, item: ProcessingItem, name: str) -> list[str]:
        """Mirror the field-reference handling of ``apply_detection_item``."""
        if not item.match_field_in_value(SigmaFieldReference(name)):
            return [name]
        return self._map_name_gated(item, name)

    def _reconcile_refs(
        self,
        live_refs: list[SigmaFieldReference],
        old_refs: list[_LinName],
        item: ProcessingItem,
    ) -> list[_LinName]:
        """Attribute sources to the current field reference objects of one leaf item."""
        transformation = item.transformation
        if isinstance(transformation, FieldMappingTransformationBase):
            expected: list[tuple[str | None, str]] = []
            for old_ref in old_refs:
                old_name = (
                    old_ref.obj.field
                    if isinstance(old_ref.obj, SigmaFieldReference)
                    else old_ref.source
                )
                if old_name is None:
                    continue
                for target in self._map_ref_targets(item, old_name):
                    expected.append((old_ref.source, target))
            if len(expected) == len(live_refs) and all(
                expected_entry[1] == live_ref.field
                for expected_entry, live_ref in zip(expected, live_refs)
            ):
                return [
                    _LinName(source=source, obj=live_ref)
                    for (source, _), live_ref in zip(expected, live_refs)
                ]

        # Defensive fallback: keep object identity where the reference object survived,
        # otherwise treat the current name as the birth name.
        old_by_id = {id(old_ref.obj): old_ref for old_ref in old_refs}
        result: list[_LinName] = []
        for live_ref in live_refs:
            matched_old_ref = old_by_id.get(id(live_ref))
            result.append(
                _LinName(
                    source=(
                        matched_old_ref.source if matched_old_ref is not None else live_ref.field
                    ),
                    obj=live_ref,
                )
            )
        return result

    def _reconcile_leaf(
        self,
        live_item: SigmaDetectionItem,
        old_leaf: _LinLeaf | None,
        item: ProcessingItem,
        inherited_source: str | None = None,
    ) -> _LinLeaf:
        if inherited_source is not None:
            source: str | None = inherited_source
        elif old_leaf is not None:
            source = old_leaf.source
        else:
            source = live_item.field
        live_refs = [value for value in live_item.value if isinstance(value, SigmaFieldReference)]
        old_refs = old_leaf.refs if old_leaf is not None else []
        return _LinLeaf(
            source=source,
            obj=live_item,
            refs=self._reconcile_refs(live_refs, old_refs, item),
        )

    def _reconcile_det(
        self,
        live_det: SigmaDetection,
        old_det: _LinDet | None,
        item: ProcessingItem,
    ) -> _LinDet:
        old_children = old_det.children if old_det is not None else []
        old_by_id: dict[int, _LinLeaf | _LinDet] = {id(child.obj): child for child in old_children}
        new_children: list[_LinLeaf | _LinDet] = []
        for index, live_child in enumerate(live_det.detection_items):
            old_child = old_by_id.get(id(live_child))
            if old_child is None and index < len(old_children):
                # Same slot replacement (e.g. a field mapping split replaces one leaf with
                # a new branch detection) or index shift after deletion.
                old_child = old_children[index]
            if isinstance(live_child, SigmaDetection):
                if isinstance(old_child, _LinDet):
                    new_children.append(self._reconcile_det(live_child, old_child, item))
                elif isinstance(old_child, _LinLeaf):
                    # A single mapped occurrence was split into the branches of this det.
                    new_children.append(
                        _LinDet(
                            obj=live_child,
                            children=[
                                self._reconcile_leaf(
                                    leaf,
                                    old_leaf=old_child,
                                    item=item,
                                    inherited_source=old_child.source,
                                )
                                for leaf in _iter_leaf_items(live_child)
                            ],
                        )
                    )
                else:
                    new_children.append(self._reconcile_det(live_child, None, item))
            else:
                new_children.append(
                    self._reconcile_leaf(
                        live_child,
                        old_child if isinstance(old_child, _LinLeaf) else None,
                        item,
                    )
                )
        return _LinDet(obj=live_det, children=new_children)

    def _reconcile_fields(self, item: ProcessingItem, applied: bool) -> None:
        if not applied:
            # The item's rule conditions prevented the transformation from running.
            return
        transformation = item.transformation
        if isinstance(transformation, FieldMappingTransformationBase):
            new_tokens: list[tuple[str, str]] = []
            for name, source in self.field_tokens:
                for target in self._map_name_gated(item, name):
                    new_tokens.append((target, source))
            self.field_tokens = new_tokens
        elif isinstance(transformation, AddFieldTransformation):
            added = transformation.field
            added_list = added if isinstance(added, list) else [added]
            self.field_tokens.extend((field_name, field_name) for field_name in added_list)
        elif isinstance(transformation, RemoveFieldTransformation):
            removed = transformation.field
            removed_list = removed if isinstance(removed, list) else [removed]
            for field_name in removed_list:
                for index, (current_name, _source) in enumerate(self.field_tokens):
                    if current_name == field_name:
                        del self.field_tokens[index]
                        break
        elif isinstance(transformation, SetFieldTransformation):
            self.field_tokens = [(field_name, field_name) for field_name in transformation.fields]
        # DropDetectionItemTransformation and SetStateTransformation do not touch rule.fields.

    def reconcile(self, item: ProcessingItem, applied: bool) -> None:
        """Reconcile all lineage channels after one processing item was applied."""
        live_detections = self.rule.detection.detections
        old_forest = self.forest
        self.forest = {
            name: self._reconcile_det(live_detection, old_forest.get(name), item)
            for name, live_detection in live_detections.items()
        }
        self._reconcile_fields(item, applied)

    def final_maps(
        self,
    ) -> tuple[dict[int, str | None], dict[int, str | None], dict[int, str | None]]:
        """
        Return ``(left_source_by_item_id, ref_source_by_object_id, value_left_source_by_id)``
        for the final processed rule tree.
        """
        left_source: dict[int, str | None] = {}
        ref_source: dict[int, str | None] = {}
        value_left_source: dict[int, str | None] = {}

        def visit_det(lineage_det: _LinDet) -> None:
            for child in lineage_det.children:
                if isinstance(child, _LinDet):
                    visit_det(child)
                else:
                    left_source[id(child.obj)] = child.source
                    for value in child.obj.value:
                        value_left_source[id(value)] = child.source
                    for ref in child.refs:
                        ref_source[id(ref.obj)] = ref.source

        for lineage_det in self.forest.values():
            visit_det(lineage_det)
        return left_source, ref_source, value_left_source

    def fields_provenance(self) -> tuple[FieldProjection, ...]:
        return tuple(
            FieldProjection(final_name=current_name, source=source)
            for current_name, source in self.field_tokens
        )


def validate_export_pipeline(pipeline: ProcessingPipeline) -> None:
    """
    Ensure that a pipeline only contains processing steps supported by field export plans.

    :raises SigmaFieldExportError: if an item uses a transformation outside the allowlist.
    """
    for item in pipeline.items:
        transformation_type = type(item.transformation)
        if transformation_type not in ALLOWED_FIELD_EXPORT_TRANSFORMATIONS:
            raise SigmaFieldExportError(
                "Field export preparation only supports built-in field mapping, field name "
                "prefix/suffix, detection item deletion, fields add/remove/replace and "
                f"set_state transformations; found unsupported step "
                f"'{transformation_type.__name__}' "
                f"(item id={item.identifier or '<none>'})"
            )


def _build_prepared_rule(
    rule: SigmaRule,
    lineage: _RuleLineage,
    processing_state: dict[str, Any],
) -> PreparedFieldRule:
    _left_source, ref_source, value_left_source = lineage.final_maps()

    condition_sources: list[str | None] = []
    for condition in rule.detection.parsed_condition:
        for operand in _walk_condition_tree(condition.parsed):
            if isinstance(operand, ConditionFieldEqualsValueExpression):
                condition_sources.append(value_left_source.get(id(operand.value), operand.field))
                if isinstance(operand.value, SigmaFieldReference):
                    condition_sources.append(ref_source.get(id(operand.value), operand.value.field))
            elif isinstance(operand, ConditionValueExpression) and isinstance(
                operand.value, SigmaFieldReference
            ):
                condition_sources.append(ref_source.get(id(operand.value), operand.value.field))

    return PreparedFieldRule(
        rule=rule,
        processing_state=processing_state,
        condition_sources=tuple(condition_sources),
        fields_provenance=lineage.fields_provenance(),
    )


def build_field_export_plan(
    backend: Backend,
    collection: SigmaCollection,
    output_format: str,
) -> FieldExportPlan:
    """
    Apply the effective pipeline once per rule and build the reusable export plan.

    The collection must contain only :class:`SigmaRule` instances (no correlation rules).
    The pipeline must pass :func:`validate_export_pipeline`.
    """
    pipeline = backend.last_processing_pipeline
    validate_export_pipeline(pipeline)

    for rule in collection.rules:
        if not isinstance(rule, SigmaRule):
            raise SigmaFieldExportError(
                "Field export plans support Sigma rules only; correlation rules and other "
                "rule types are not supported",
                rule=None,
            )

    entries: list[PreparedFieldRule] = []
    for source_rule in collection.rules:
        assert isinstance(source_rule, SigmaRule)
        # Work on an isolated snapshot so later changes to the input collection and
        # per-render callback mutations can never affect the plan or other renders.
        template = copy.deepcopy(source_rule)
        lineage = _RuleLineage(template)

        # Mirror ProcessingPipeline.apply() bookkeeping for this single rule while driving
        # the items one by one to record occurrence lineage. Each item is applied exactly
        # once, i.e. the rule's processing pipeline runs exactly once.
        pipeline.applied = []
        pipeline.applied_ids = set()
        pipeline.field_name_applied_ids = defaultdict(set)
        pipeline.field_mappings = FieldMappingTracking()
        pipeline.state = {}
        for item in pipeline.items:
            applied = item.apply(template)
            pipeline.applied.append(applied)
            if applied and (item_id := item.identifier):
                pipeline.applied_ids.add(item_id)
            lineage.reconcile(item, applied)

        entries.append(
            _build_prepared_rule(
                template,
                lineage,
                dict(pipeline.state),
            )
        )

    return FieldExportPlan(
        backend=backend,
        output_format=output_format,
        entries=entries,
        pipeline=pipeline,
    )


class FieldExportPlan:
    """
    Immutable, repeatedly renderable field export plan.

    Instances are created by :meth:`sigma.conversion.base.Backend.prepare_field_export`.
    Each call to :meth:`render` converts the prepared rules with the given blocked source
    field set and returns ``(output, errors)``. The plan can be rendered repeatedly with
    alternating lists and re-entrantly (including from inside a conversion callback); every
    render keeps its own projections and error list.
    """

    def __init__(
        self,
        backend: Backend,
        output_format: str,
        entries: list[PreparedFieldRule],
        pipeline: ProcessingPipeline,
    ) -> None:
        self._backend = backend
        self.output_format: str = output_format
        self._entries: list[PreparedFieldRule] = entries
        self._pipeline: ProcessingPipeline = pipeline

    @property
    def pipeline(self) -> ProcessingPipeline:
        """The effective processing pipeline used while preparing this plan."""
        return self._pipeline

    @property
    def rules(self) -> tuple[SigmaRule, ...]:
        """Frozen processed rule templates contained in this plan."""
        return tuple(entry.rule for entry in self._entries)

    def render(
        self,
        blocked_source_fields: BlockedSourceFields = None,
        callback: FieldExportCallback | None = None,
    ) -> tuple[Any, list[tuple[SigmaRule, SigmaError]]]:
        """
        Render the plan for one environment's blocked source field list.

        Args:
            blocked_source_fields: Set of source field names (the names before processing
                or the names new occurrences were added with) that must not appear in
                converted condition operands. Must be a set of non-empty strings, case
                sensitive. An empty set or ``None`` disables restriction.
            callback: Optional callback with the same signature and semantics as the
                ``callback`` parameter of :meth:`sigma.conversion.base.Backend.convert`.

        Returns:
            A tuple ``(output, errors)`` where ``output`` has the same format as
            ``Backend.convert(collection, output_format)`` and ``errors`` is a list of
            ``(rule, exception)`` tuples for rules that failed. When the backend was
            created with ``collect_errors=True``, blocked or failing rules are recorded in
            ``errors`` and rendering continues with the other rules; otherwise the first
            :class:`SigmaFieldExportError` is raised.

        Raises:
            SigmaFieldExportError: if ``blocked_source_fields`` has an invalid shape, or if
                a rule has a converted condition operand originating from a blocked source
                and error collection is disabled.
        """
        blocked = validate_blocked_source_fields(blocked_source_fields)
        errors: list[tuple[SigmaRule, SigmaError]] = []
        queries: list[Any] = []

        for entry in self._entries:
            # A fresh working copy per render isolates field projection filtering and
            # callback mutations from the frozen template and from other renders.
            working_rule = copy.deepcopy(entry.rule)
            try:
                blocked_operand_sources = {
                    source
                    for source in entry.condition_sources
                    if source is not None and source in blocked
                }
                if blocked_operand_sources:
                    raise SigmaFieldExportError(
                        "Rule contains a condition operand originating from blocked source "
                        "field(s): " + ", ".join(sorted(blocked_operand_sources)),
                        rule=working_rule,
                    )

                # A blocked source that occurs only in the fields projection causes removal
                # of every projection entry whose final name equals the blocked occurrence's
                # final name. Order and duplicate multiplicity of the remaining entries are
                # preserved.
                blocked_final_names = {
                    projection.final_name
                    for projection in entry.fields_provenance
                    if projection.source in blocked
                }
                if blocked_final_names:
                    working_rule.fields = [
                        projection.final_name
                        for projection in entry.fields_provenance
                        if projection.final_name not in blocked_final_names
                    ]

                rule_queries = self._backend.convert_processed_rule(
                    working_rule,
                    self.output_format,
                    callback,
                    entry.processing_state,
                )
                queries.extend(rule_queries)
            except SigmaError as error:
                if self._backend.collect_errors:
                    errors.append((working_rule, error))
                    continue
                raise
            except Exception as error:  # enrich unexpected errors like Backend.convert_rule
                message = f" (while converting rule {str(working_rule.source)})"
                if len(error.args) > 1:
                    error.args = (error.args[0] + message,) + error.args[1:]
                else:
                    error.args = (error.args[0] + message,)
                raise

        output = self._backend.finalize(queries, self.output_format)
        return output, errors
