import re
from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.rule import SigmaRule
from sigma.processing.conditions import IncludeFieldCondition, LogsourceCondition
from sigma.processing.finalization import ConcatenateQueriesFinalizer
from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem, QueryPostprocessingItem
from sigma.processing.postprocessing import EmbedQueryTransformation, QueryTemplateTransformation
from sigma.processing.transformations import (
    AddFieldTransformation,
    AddFieldnamePrefixTransformation,
    AddFieldnameSuffixTransformation,
    AddConditionTransformation,
    DropDetectionItemTransformation,
    FieldFunctionTransformation,
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    RemoveFieldTransformation,
    ReplaceStringTransformation,
    SetFieldTransformation,
    SetStateTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConditionError,
    SigmaFieldExportError,
    SigmaPlaceholderError,
    SigmaTypeError,
    SigmaValueError,
)
import pytest

from sigma.processing.transformations.failure import StrictFieldMappingFailure
from sigma.types import SigmaRegularExpression, SigmaRegularExpressionFlag, TimestampPart


@pytest.fixture
def test_backend() -> TextQueryTestBackend:
    return TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": "mappedB",
                        }
                    ),
                    identifier="mappingB",
                ),
                ProcessingItem(
                    AddFieldnameSuffixTransformation(".test"),
                    field_name_conditions=[IncludeFieldCondition(["suffix"])],
                ),
                ProcessingItem(
                    AddFieldnamePrefixTransformation("test."),
                    field_name_conditions=[IncludeFieldCondition(["prefix"])],
                ),
                ProcessingItem(SetStateTransformation("index", "test")),
                ProcessingItem(SetStateTransformation("data_source", "state_source")),
                ProcessingItem(SetStateTransformation("output", "state_output")),
            ]
        ),
    )


def test_backend_pipeline_with_postprocessing():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            postprocessing_items=[
                QueryPostprocessingItem(EmbedQueryTransformation(prefix="[ ", suffix=" ]"))
            ]
        )
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['[ mappedA="valueA" and fieldB="valueB" and fieldC="valueC" ]']


def test_backend_options_passing_to_pipeline():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            postprocessing_items=[
                QueryPostprocessingItem(
                    QueryTemplateTransformation(
                        "query='{{query}}', state={{pipeline.vars.backend_test}}"
                    )
                )
            ]
        ),
        test="testvalue",
    )
    result = test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field: value
                condition: sel
            """))
    vars = test_backend.last_processing_pipeline.vars
    assert vars["backend"] == "Test backend"
    assert vars["output_format"] == "default"
    assert vars["backend_test"] == "testvalue"
    assert result == ["query='field=\"value\"', state=testvalue"]


def test_backend_and_custom_pipeline(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']
    assert "mappingB" in test_backend.last_processing_pipeline.applied_ids


def test_backend_custom_format_pipeline(test_backend):
    assert (
        test_backend.convert(
            SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """),
            output_format="test",
        )
        == ['[ mappedA="valueA" and mappedB="valueB" and mappedC="valueC" ]']
    )


def test_convert_value_str(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                            field A: value
                        condition: sel
                """)) == ['mappedA="value" and \'field A\'="value"']


@pytest.mark.parametrize("modifier", ["utf16le", "wide"])
@pytest.mark.parametrize("encoding", ["base64", "base64offset"])
def test_convert_utf16le_modifier(test_backend, modifier, encoding):
    rule = """
        title: UTF-16LE command
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|{modifier}|{encoding}|contains: ping
            condition: sel
    """
    converted = test_backend.convert(
        SigmaCollection.from_yaml(rule.format(modifier=modifier, encoding=encoding))
    )
    assert converted == test_backend.convert(
        SigmaCollection.from_yaml(rule.format(modifier="wide", encoding=encoding))
    )
    assert converted


def test_convert_value_str_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cased: value
                            field A|cased: value
                        condition: sel
                """)) == ['mappedA casematch "value" and \'field A\' casematch "value"']


def test_convert_value_str_empty(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                            fieldB: ''
                        condition: sel
                """)) == ['mappedA="value" and mappedB=""']


def test_convert_value_str_invalid_re(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field: (value
                        condition: sel
                    """)) == ['field="(value"']


def test_convert_value_str_quote_pattern_match(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^.*\\s"))
    monkeypatch.setattr(test_backend, "str_quote_pattern_negation", False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: test value
                        condition: sel
                """)) == ['mappedA="test value"']


def test_convert_value_str_quote_pattern_nomatch(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^.*\\s"))
    monkeypatch.setattr(test_backend, "str_quote_pattern_negation", False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ["mappedA=value"]


def test_convert_value_str_quote_pattern_negated(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^\\w+$"))
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ["mappedA=value"]


def test_convert_value_str_startswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "value"
                            field A|startswith: "value"
                        condition: sel
                """)) == ['mappedA startswith "value" and \'field A\' startswith "value"']


def test_convert_value_str_startswith_cased(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith|cased: "value"
                            field A|startswith|cased: "value"
                        condition: sel
                """))
        == ['mappedA startswith_cased "value" and \'field A\' startswith_cased "value"']
    )


def test_convert_value_str_startswith_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "va*lue"
                            field A|startswith: "va*lue"
                        condition: sel
                """)) == ['mappedA match "va*lue*" and \'field A\' match "va*lue*"']


def test_convert_value_str_startswith_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "startswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "va*lue"
                            field A|startswith: "va*lue"
                        condition: sel
                """)) == ['mappedA startswith "va*lue" and \'field A\' startswith "va*lue"']


def test_convert_value_str_startswith_trailing_backslash(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "foobar\\\\"
                        condition: sel
                """)) == ['mappedA startswith "foobar\\"']


def test_convert_value_str_startswith_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|startswith|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "va*lue*"']


def test_convert_value_str_startswith_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_startswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|startswith|cased": "va*lue"
                        condition: sel
                """)) == ['field startswith_cased "va*lue"']


def test_convert_value_str_startswith_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "startswith_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "value"
                        condition: sel
                """)) == ['mappedA match "value*"']


def test_convert_value_str_endswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "value"
                            field A|endswith: "value"
                        condition: sel
                """)) == ['mappedA endswith "value" and \'field A\' endswith "value"']


def test_convert_value_str_endswith_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith|cased: "value"
                            field A|endswith|cased: "value"
                        condition: sel
                """)) == ['mappedA endswith_cased "value" and \'field A\' endswith_cased "value"']


def test_convert_value_str_endswith_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "va*lue"
                            field A|endswith: "va*lue"
                        condition: sel
                """)) == ['mappedA match "*va*lue" and \'field A\' match "*va*lue"']


def test_convert_value_str_endswith_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "endswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "va*lue"
                            field A|endswith: "va*lue"
                        condition: sel
                """)) == ['mappedA endswith "va*lue" and \'field A\' endswith "va*lue"']


def test_convert_value_str_endswith_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|endswith|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "*va*lue"']


def test_convert_value_str_endswith_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_endswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|endswith|cased": "va*lue"
                        condition: sel
                """)) == ['field endswith_cased "va*lue"']


def test_convert_value_str_endswith_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "endswith_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "value"
                        condition: sel
                """)) == ['mappedA match "*value"']


def test_convert_value_str_contains(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "value"
                            field A|contains: "value"
                        condition: sel
                """)) == ['mappedA contains "value" and \'field A\' contains "value"']


def test_convert_value_str_contains_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains|cased: "value"
                            field A|contains|cased: "value"
                        condition: sel
                """)) == ['mappedA contains_cased "value" and \'field A\' contains_cased "value"']


def test_convert_value_str_contains_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA match "*va*lue*"']


def test_convert_value_str_contains_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "contains_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA contains "va*lue"']


def test_convert_value_str_contains_trailing_backslash(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "foobar\\\\"
                        condition: sel
                """)) == ['mappedA contains "foobar\\"']


def test_convert_value_str_contains_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|contains|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "*va*lue*"']


def test_convert_value_str_contains_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_contains_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|contains|cased": "va*lue"
                        condition: sel
                """)) == ['field contains_cased "va*lue"']


def test_convert_value_str_wildcard_to_regex(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "wildcard_match_expression", '{field} match "{regex}"')
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA match ".*va.*lue.*"']


def test_convert_value_str_wildcard_to_regex_cased(test_backend, monkeypatch):
    monkeypatch.setattr(
        test_backend, "case_sensitive_match_expression", '{field} casematch "{regex}"'
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains|cased: "va*lue"
                        condition: sel
                """)) == ['mappedA casematch ".*va.*lue.*"']


def test_convert_value_str_contains_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "contains_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "value"
                        condition: sel
                """)) == ['mappedA match "*value*"']


def test_convert_value_str_wildcard_no_match_expr(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "wildcard_match_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: val*ue
                        condition: sel
                """)) == ['mappedA="val*ue"']


def test_convert_value_str_placeholder():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["foo", "bar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    backend.convert(SigmaCollection.from_yaml("""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA|expand: "%test%"
            condition: sel
    """)) == ['mappedA="foo" or mappedA="bar"']


def test_convert_value_str_unhandled_placeholder(test_backend):
    with pytest.raises(SigmaPlaceholderError, match="unhandled placeholder 'test'"):
        test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|expand: "%test%"
                condition: sel
        """))


def test_convert_value_expansion_with_all(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        CommandLine|windash|contains|all:
                            - -foo
                            - -bar
                    condition: selection
                """))
        == [
            '(CommandLine contains "-foo" or CommandLine contains "/foo" or CommandLine contains "–foo" or CommandLine contains "—foo" or CommandLine contains "―foo") and (CommandLine contains "-bar" or CommandLine contains "/bar" or CommandLine contains "–bar" or CommandLine contains "—bar" or CommandLine contains "―bar")'
        ]
    )


def test_convert_value_num(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: 123
                            field A: 123
                        condition: sel
                """)) == ["mappedA=123 and 'field A'=123"]


def test_convert_value_bool(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: true
                            fieldB: false
                            field B: false
                        condition: sel
                """)) == ["mappedA=1 and mappedB=0 and 'field B'=0"]


def test_convert_value_null(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: null
                            field A: null
                        condition: sel
                """)) == ["mappedA is null and 'field A' is null"]


def test_convert_field_existence(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: yes
                            field A|exists: yes
                        condition: sel
                """)) == ["exists(mappedA) and exists('field A')"]


def test_convert_field_nonexistence_explicit(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: no
                            field A|exists: no
                        condition: sel
                """)) == ["notexists(mappedA) and notexists('field A')"]


def test_convert_field_nonexistence_implicit(monkeypatch):
    monkeypatch.setattr(TextQueryTestBackend, "field_not_exists_expression", None)
    test_backend = TextQueryTestBackend()
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: no
                            field A|exists: no
                        condition: sel
                """)) == ["not exists(mappedA) and not exists('field A')"]


def test_convert_query_expr():
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                QueryExpressionPlaceholderTransformation(expression="{field} in list({id})")
            )
        ]
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|expand: "%test%"
                            field A|expand: "%test%"
                        condition: sel
                """)) == ["mappedA in list(test) and 'field A' in list(test)"]


def test_convert_query_expr_unbound():
    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="_ in list({id})"))]
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|expand": "%test%"
                        condition: sel
                """)) == ["_ in list(test)"]


def test_convert_value_regex(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: pat.*tern/foobar
                            field A|re: 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["mappedA=/pat.*tern\\/foo\\bar/ and 'field A'=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_flag_prefix(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i|m|s: pat.*tern/foobar
                            field A|re|i|m|s: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/(?ims)pat.*tern\\/foo\\bar/ and 'field A'=/(?ims)pat.*te\\\\rn\\/foo\\bar/"]
    )


def test_convert_value_regex_flag_explicit(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = SigmaRegularExpression.sigma_to_re_flag
    test_backend.re_expression += "{flag_i}{flag_m}{flag_s}"
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i|m|s: pat.*tern/foobar
                            field A|re|i|m|s: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/pat.*tern\\/foo\\bar/ims and 'field A'=/pat.*te\\\\rn\\/foo\\bar/ims"]
    )


def test_convert_value_regex_flag_explicit_partial_support(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = {SigmaRegularExpressionFlag.IGNORECASE: "i"}
    test_backend.re_expression += "{flag_i}"
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i: pat.*tern/foobar
                            field A|re|i: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/pat.*tern\\/foo\\bar/i and 'field A'=/pat.*te\\\\rn\\/foo\\bar/i"]
    )


def test_convert_value_regex_flag_explicit_unsupported(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = {SigmaRegularExpressionFlag.IGNORECASE: "i"}
    test_backend.re_expression += "{flag_i}"
    with pytest.raises(NotImplementedError, match="flag MULTILINE not supported"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|re|i|m: pat.*tern/foobar
                    condition: sel
            """))


def test_convert_value_regex_not_escaped_escape(test_backend):
    test_backend.re_escape_escape_char = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: pat.*tern/foobar
                            field A|re: 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["mappedA=/pat.*tern\\/foo\\bar/ and 'field A'=/pat.*te\\rn\\/foo\\bar/"]


def test_convert_value_regex_multi_mapping():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": ["mappedB1", "mappedB2"],
                        }
                    )
                ),
            ]
        ),
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB|re: pat.*tern/foobar
                        condition: sel
                """)) == ["mappedB1=/pat.*tern\\/foo\\bar/ or mappedB2=/pat.*tern\\/foo\\bar/"]


def test_convert_value_regex_unbound(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_unbound_flag_prefix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re|i|m|s": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/(?ims)pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_unbound_flag_explicit(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = SigmaRegularExpression.sigma_to_re_flag
    test_backend.unbound_value_re_expression += "{flag_i}{flag_m}{flag_s}"
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re|i|m|s": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\\\rn\\/foo\\bar/ims"]


def test_convert_value_regex_unbound_not_escaped_escape(test_backend):
    test_backend.re_escape_escape_char = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\rn\\/foo\\bar/"]


def test_convert_value_regex_placeholder_value_list():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["pat.*tern/foobar", "pat.*te\\rn/foobar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|re|expand: "%test%"
                        condition: sel
                    """)) == ["field=/pat.*tern\\/foo\\bar/ or field=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_placeholder_value_list_endswith():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["pat.*tern/foobar", "pat.*te\\rn/foobar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    assert (
        backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|re|expand|endswith: "%test%"
                        condition: sel
                    """))
        == ["field=/.*pat.*tern\\/foo\\bar/ or field=/.*pat.*te\\\\rn\\/foo\\bar/"]
    )


def test_convert_value_cidr_wildcard_native_ipv4(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                            field A|cidr: 192.168.0.0/14
                        condition: sel
                """))
        == ["cidrmatch('mappedA', \"192.168.0.0/14\") and cidrmatch('field A', \"192.168.0.0/14\")"]
    )


def test_convert_value_cidr_wildcard_native_ipv6(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                            field A|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """))
        == [
            "cidrmatch('mappedA', \"1234:5678:0:ab00::/56\") and cidrmatch('field A', \"1234:5678:0:ab00::/56\")"
        ]
    )


def test_convert_value_cidr_wildcard_native_template_network_prefixlen_ipv4(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', {prefixlen})",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                        condition: sel
                """)) == ["cidrmatch('mappedA', '192.168.0.0', 14)"]


def test_convert_value_cidr_wildcard_native_template_network_prefixlen_ipv6(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', {prefixlen})",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """)) == ["cidrmatch('mappedA', '1234:5678:0:ab00::', 56)"]


def test_convert_value_cidr_wildcard_native_template_network_netmask_ipv4(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', '{netmask}')",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                        condition: sel
                """)) == ["cidrmatch('mappedA', '192.168.0.0', '255.252.0.0')"]


def test_convert_value_cidr_wildcard_native_template_network_netmask_ipv6(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', '{netmask}')",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """)) == ["cidrmatch('mappedA', '1234:5678:0:ab00::', 'ffff:ffff:ffff:ff00::')"]


def test_convert_value_cidr_wildcard_expression_ipv4(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                            field A|cidr: 192.168.0.0/14
                        condition: sel
                """))
        == [
            'mappedA in ("192.168.*", "192.169.*", "192.170.*", "192.171.*") and \'field A\' in ("192.168.*", "192.169.*", "192.170.*", "192.171.*")'
        ]
    )


def test_convert_value_cidr_wildcard_expression_other(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "wildcard_multi", "%")
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/15
                            field A|cidr: 192.168.0.0/15
                        condition: sel
                """))
        == ['mappedA in ("192.168.%", "192.169.%") and \'field A\' in ("192.168.%", "192.169.%")']
    )


def test_convert_value_cidr_wildcard_expression_ipv6(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "add_escaped", "")
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/58
                        condition: sel
                """))
        == [
            'mappedA in ("1234:5678:0:ab0?:*", "1234:5678:0:ab1?:*", "1234:5678:0:ab2?:*", "1234:5678:0:ab3?:*")'
        ]
    )


def test_convert_compare(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|lt: 123
                            field A|lt: 123
                            fieldB|lte: 123
                            field B|lte: 123
                            fieldC|gt: 123
                            field C|gt: 123
                            fieldD|gte: 123
                            field D|gte: 123
                        condition: sel
                """))
        == [
            "mappedA<123 and 'field A'<123 and mappedB<=123 and 'field B'<=123 and fieldC>123 and 'field C'>123 and fieldD>=123 and 'field D'>=123"
        ]
    )


def test_convert_compare_fields(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref: "field B"
                            field A|fieldref: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref('field B') and 'field A'=fieldref(mappedB)"]


def test_convert_compare_fields_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref: "field B"
                        field A|fieldref: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_noquote(test_backend: TextQueryTestBackend):
    test_backend.field_equals_field_expression = "`{field1}`=`{field2}`"
    test_backend.field_equals_field_escaping_quoting = (False, False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref: "field B"
                            field A|fieldref: fieldB
                        condition: sel
                """)) == ["`mappedA`=`field B` and `field A`=`mappedB`"]


def test_convert_compare_fields_differentiation_suffix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: suffix
                            suffix|fieldref: field
                        condition: sel
                """)) == ["field=fieldref('suffix.test') and 'suffix.test'=fieldref(field)"]


def test_convert_compare_fields_differentiation_prefix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: prefix
                            prefix|fieldref: field
                        condition: sel
                """)) == ["field=fieldref('test.prefix') and 'test.prefix'=fieldref(field)"]


def test_convert_compare_fields_startswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|startswith: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_startswith(mappedB)"]


def test_convert_compare_fields_startswith_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_startswith_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|startswith: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_endswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|endswith: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_endswith(mappedB)"]


def test_convert_compare_fields_endswith_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_endswith_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|endswith: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_contains(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|contains: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_contains(mappedB)"]


def test_convert_compare_fields_contains_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_contains_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|contains: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_wrong_type(test_backend):
    with pytest.raises(SigmaTypeError):
        assert test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|re|fieldref: "field B"
                    condition: sel
            """))


def test_convert_compare_str(test_backend):
    with pytest.raises(SigmaTypeError, match="incompatible to value type"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|lt: test
                    condition: sel
            """))


def test_convert_or_in_list(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                            field A:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """))
        == [
            '(mappedA in ("value1", "value2", "value3")) and (\'field A\' in ("value1", "value2", "value3"))'
        ]
    )


def test_convert_or_in_list_empty_string(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - ''
                        condition: sel
                """)) == ['mappedA in ("value1", "value2", "")']


def test_convert_or_in_list_with_wildcards(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2*
                                - val*ue3
                        condition: sel
                """)) == ['mappedA in ("value1", "value2*", "val*ue3")']


def test_convert_or_in_list_with_wildcards_disabled(test_backend):
    test_backend.in_expressions_allow_wildcards = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - val*ue3
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA match "val*ue3"']


def test_convert_or_in_separate(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldA: value2
                        sel3:
                            fieldA: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA in ("value1", "value2", "value3")']


def test_convert_or_in_mixed_keyword_field(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA="value1" or mappedB="value2" or _="value3"']


def test_convert_or_in_mixed_fields(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldA: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA="value1" or mappedB="value2" or mappedA="value3"']


def test_convert_or_in_unallowed_value_type(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - null
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA is null']


def test_convert_and_in_list(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                            field A|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """))
        == [
            'mappedA contains-all ("value1", "value2", "value3") and \'field A\' contains-all ("value1", "value2", "value3")'
        ]
    )


def test_convert_and_in_list_single_item(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all: value1
                        condition: sel
                """)) == ['mappedA="value1"']


def test_convert_and_in_list_or_disabled(test_backend):
    test_backend.convert_or_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA contains-all ("value1", "value2", "value3")']


def test_convert_or_in_list_and_disabled(test_backend):
    test_backend.convert_and_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA in ("value1", "value2", "value3")']


def test_convert_or_in_list_disabled(test_backend):
    test_backend.convert_or_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA="value3"']


def test_convert_and_in_list_disabled(test_backend):
    test_backend.convert_and_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA="value1" and mappedA="value2" and mappedA="value3"']


def test_convert_or_in_list_numbers(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - 1
                                - 2
                                - 3
                        condition: sel
                """)) == ["mappedA in (1, 2, 3)"]


def test_convert_unbound_values(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            - value1
                            - value2
                            - 123
                        condition: sel
                """)) == ['_="value1" or _="value2" or _=123']


def test_convert_unbound_values_regex(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "unbound_value_str_expression", '_=~"{regex}"')
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            - value*1
                            - value?2
                        condition: sel
                """)) == ['_=~"value.*1" or _=~"value.2"']


def test_convert_invalid_unbound_bool(test_backend):
    with pytest.raises(SigmaValueError, match="Boolean values can't appear as standalone"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel: true
                    condition: sel
            """))


def test_convert_collect_error(test_backend):
    test_backend.collect_errors = True
    collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel: true
                condition: sel
        """)
    rule = collection.rules[0]

    res = test_backend.convert(collection)
    error = test_backend.errors[0]
    assert res == [] and error[0] == rule and isinstance(error[1], SigmaValueError)


def test_convert_errors_class_variable_issue(test_backend):
    test_backend.collect_errors = True

    collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel: true
                condition: sel
        """)
    rule = collection.rules[0]

    res = test_backend.convert(collection)
    error = test_backend.errors[0]
    assert res == [] and error[0] == rule and isinstance(error[1], SigmaValueError)

    test_backend_duplicate = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": "mappedB",
                        }
                    ),
                    identifier="mappingB",
                ),
                ProcessingItem(
                    AddFieldnameSuffixTransformation(".test"),
                    field_name_conditions=[IncludeFieldCondition(["suffix"])],
                ),
                ProcessingItem(
                    AddFieldnamePrefixTransformation("test."),
                    field_name_conditions=[IncludeFieldCondition(["prefix"])],
                ),
                ProcessingItem(SetStateTransformation("index", "test")),
            ]
        ),
    )
    test_backend_duplicate.collect_errors = True

    assert test_backend_duplicate.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']
    assert "mappingB" in test_backend_duplicate.last_processing_pipeline.applied_ids
    # The following assertion succeeds, because the errors list is now
    # an instance variable, not a class variable anymore, so it is not
    # shared between the two instances of the backend.
    assert test_backend_duplicate.errors == []


def test_convert_invalid_unbound_cidr(test_backend):
    with pytest.raises(SigmaValueError, match="CIDR values can't appear as standalone"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       "|cidr": 192.168.0.0/16
                    condition: sel
            """))


def test_convert_and(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 and sel3
                """)) == ['mappedA="value1" and fieldC="value3"']


class TextQueryTestBackendEmptyAND(TextQueryTestBackend):
    and_token = " "


def test_convert_and_emptytoken():
    assert TextQueryTestBackendEmptyAND().convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 and sel3
                """)) == ['mappedA="value1" fieldC="value3"']


class TextQueryTestBackendEmptyOR(TextQueryTestBackend):
    or_token = " "


def test_convert_or_emptytoken():
    assert TextQueryTestBackendEmptyOR().convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 or sel3
                """)) == ['mappedA="value1" fieldC="value3"']


def test_convert_or(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 or sel3
                """)) == ['mappedA="value1" or fieldC="value3"']


def test_convert_not(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value1
                        condition: not sel
                """)) == ['not mappedA="value1"']


def test_convert_precedence(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldC: value3
                        sel4:
                            fieldD: value4
                        condition: (sel1 or sel2) and not (sel3 and sel4)
                """))
        == ['(mappedA="value1" or mappedB="value2") and not (fieldC="value3" and fieldD="value4")']
    )


def test_convert_parenthesize(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "parenthesize", True)
    monkeypatch.setattr(test_backend, "convert_or_as_in", False)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                            fieldB:
                               - value2
                               - value3
                               - value4
                        sel2:
                            fieldC:
                               - value4
                               - value5
                               - value6
                            fieldD: value7
                        condition: sel1 or not sel2
                """))
        == [
            '(mappedA="value1" and (mappedB="value2" or mappedB="value3" or mappedB="value4")) or (not ((fieldC="value4" or fieldC="value5" or fieldC="value6") and fieldD="value7"))'
        ]
    )


def test_convert_multi_conditions(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition:
                            - sel1
                            - sel3
                """)) == ['mappedA="value1"', 'fieldC="value3"']


def test_convert_list_cidr_wildcard_none(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr:
                                - 192.168.0.0/14
                                - 10.10.10.0/24
                        condition: sel
                """))
        == ["cidrmatch('mappedA', \"192.168.0.0/14\") or cidrmatch('mappedA', \"10.10.10.0/24\")"]
    )


def test_convert_list_cidr_wildcard_asterisk(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr:
                                - 192.168.0.0/14
                                - 10.10.10.0/24
                        condition: sel
                """))
        == [
            'mappedA in ("192.168.*", "192.169.*", "192.170.*", "192.171.*") or mappedA in ("10.10.10.*")'
        ]
    )


def test_convert_state(test_backend):
    rules = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value
                condition: sel
        """)

    assert test_backend.convert(
        rules,
        "state",
    ) == ['index=test (mappedA="value")']
    assert rules[0].get_conversion_states() == [
        ConversionState(
            processing_state={
                "index": "test",
                "data_source": "state_source",
                "output": "state_output",
            }
        )
    ]


def test_convert_query_expression(monkeypatch, test_backend: TextQueryTestBackend):
    monkeypatch.setattr(
        test_backend,
        "query_expression",
        "| from {state[data_source]} | where {query} | output {state[output]}",
    )
    monkeypatch.setattr(
        test_backend,
        "state_defaults",
        {"data_source": "default_source", "output": "default_output"},
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ['| from state_source | where mappedA="value" | output state_output']


def test_convert_query_expression_defaults(
    monkeypatch,
    test_backend: TextQueryTestBackend,
):
    monkeypatch.setattr(
        test_backend,
        "query_expression",
        "| from {state[other_data_source]} | where {query} | output {state[other_output]}",
    )
    monkeypatch.setattr(
        test_backend,
        "state_defaults",
        {"other_data_source": "default_source", "other_output": "default_output"},
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ['| from default_source | where mappedA="value" | output default_output']


def test_convert_dropped_detection_item_and_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            EventID: 123
                        sel2:
                            fieldB: value
                        condition: sel1 and sel2
                """)) == ['fieldB="value"']


def test_convert_dropped_detection_item_and_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 and sel2
        """)) == []


def test_convert_dropped_detection_item_and_complete_with_custom_expression():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                ),
            ]
        ),
    )
    backend.empty_and_expression = "TRUE"
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 and sel2
        """)) == ["TRUE"]


def test_convert_dropped_detection_item_and_in_list():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID|all:
                        - 123
                        - 456
                        - 789
                condition: sel
        """)) == []


@pytest.mark.parametrize("quantifier", ["1", "all"])
def test_convert_selector_no_matching_detection(test_backend, quantifier):
    # The selector must not be dropped silently, this would widen the query to 'fieldA="value"'.
    with pytest.raises(SigmaConditionError, match="doesn't match any detection"):
        test_backend.convert(SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: value
                    condition: sel and {quantifier} of filter_*
            """))


def test_convert_dropped_detection_item_or_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            EventID: 123
                        sel2:
                            fieldB: value
                        condition: sel1 or sel2
                """)) == ['fieldB="value"']


def test_convert_dropped_detection_item_or_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 or sel2
        """)) == []


def test_convert_dropped_detection_item_or_complete_with_custom_expression():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                ),
            ]
        ),
    )
    backend.empty_or_expression = "FALSE"
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 or sel2
        """)) == ["FALSE"]


def test_convert_dropped_detection_item_or_in_list():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID:
                        - 123
                        - 456
                        - 789
                condition: sel
        """)) == []


def test_convert_dropped_detection_item_not():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID: 123
                condition: not sel
        """)) == []


def test_convert_dropped_detection_item_group_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: (sel1 or sel2) and not sel1
        """)) == ['(fieldB="value")']


def test_convert_dropped_detection_item_group_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["field", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    field: value
                sel2:
                    fieldB: value2
                sel3:
                    fieldC: value3
                condition: (sel1 or sel2) and sel3
        """)) == ['fieldC="value3"']


# Quoting & Escaping Tests
quote_escape_config = (
    "'",
    re.compile("^[\\w.;\\\\]+$"),
    True,
    "\\",
    True,
    re.compile(";"),
)
quote_always_escape_quote_config = ("'", None, True, "\\", True, None)
quote_only_config = ("'", re.compile(r"^.*\s"), False, None, False, None)
escape_only_config = (None, None, True, "\\", False, re.compile(r"[\s]"))
quoting_escaping_testcases = (
    {  # test name -> quoting/escaping parameters (see test below), test field name, expected result
        "escape_quote_nothing": (quote_escape_config, "foo.bar", "foo.bar"),
        "escape_quote_quoteonly": (quote_escape_config, "foo bar", "'foo bar'"),
        "escape_quote_quote_and_escape": (
            quote_escape_config,
            "foo bar;foo;bar",
            "'foo bar\\;foo\\;bar'",
        ),
        "escape_quote_escapeonly": (
            quote_escape_config,
            "foobar;foo;bar",
            "foobar\\;foo\\;bar",
        ),
        "escape_quote_escapeonly_start_end": (
            quote_escape_config,
            ";foo;bar;",
            "\\;foo\\;bar\\;",
        ),
        "escape_quote_quote_and_escape_quotechar": (
            quote_escape_config,
            "foo bar';foo;bar",
            "'foo bar\\'\\;foo\\;bar'",
        ),
        "quote_always_escape_quote_only": (
            quote_always_escape_quote_config,
            "foo 'bar'",
            "'foo \\'bar\\''",
        ),
        "quote_only": (quote_only_config, "foo bar", "'foo bar'"),
        "escape_only": (escape_only_config, "foo bar", "foo\\ bar"),
        "escape_only_start_end": (escape_only_config, " foo bar ", "\\ foo\\ bar\\ "),
    }
)


@pytest.mark.parametrize(
    "backend_parameters,input,expected_result",
    list(quoting_escaping_testcases.values()),
    ids=list(quoting_escaping_testcases.keys()),
)
def test_quote_escape(backend_parameters, input, expected_result, test_backend):
    for param, value in zip(
        (
            "field_quote",
            "field_quote_pattern",
            "field_quote_pattern_negation",
            "field_escape",
            "field_escape_quote",
            "field_escape_pattern",
        ),
        backend_parameters,
    ):
        setattr(test_backend, param, value)

    assert test_backend.escape_and_quote_field(input) == expected_result


def test_multi_field_mapping_conversion():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": ["mappedB", "mappedC"],
                        }
                    )
                ),
            ]
        ),
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB: value1
                        condition: sel
                """)) == ['mappedB="value1" or mappedC="value1"']


def test_convert_without_output(test_backend):
    sigma_collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value
                    field A: value
                condition: sel
        """)
    rule = sigma_collection.rules[0]
    rule.disable_output()

    result = test_backend.convert(sigma_collection)

    assert rule._conversion_result == ['mappedA="value" and \'field A\'="value"']
    assert result == []


def test_convert_not_as_not_eq(test_backend, monkeypatch):
    """Test that NOT conditions are converted using not_eq expressions when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value1
                        condition: not sel
                """)) == ['mappedA!="value1"']


def test_convert_not_startswith(test_backend, monkeypatch):
    """Test negated startswith expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_startswith_expression", "{field} not_startswith {value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "val"
                        condition: not sel
                """)) == ['mappedA not_startswith "val"']


def test_convert_not_contains(test_backend, monkeypatch):
    """Test negated contains expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_contains_expression", "{field} not_contains {value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "val"
                        condition: not sel
                """)) == ['mappedA not_contains "val"']


def test_convert_not_re(test_backend, monkeypatch):
    """Test negated regular expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_re_expression", "{field}!=/{regex}/")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: "val.*"
                        condition: not sel
                """)) == ["mappedA!=/val.*/"]


def test_convert_not_cidr(test_backend, monkeypatch):
    """Test negated CIDR expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_cidr_expression", "cidrnotmatch('{field}', \"{value}\")")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: "192.168.1.0/24"
                        condition: not sel
                """)) == ["cidrnotmatch('mappedA', \"192.168.1.0/24\")"]


def test_convert_not_and_group(test_backend, monkeypatch):
    """Test that NOT with AND group is handled correctly when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        condition: not (sel1 and sel2)
                """)) == ['(mappedA!="value1" and mappedB!="value2")']


def test_convert_not_or_group(test_backend, monkeypatch):
    """Test that NOT with OR group is handled correctly when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        condition: not (sel1 or sel2)
                """)) == ['(mappedA!="value1" or mappedB!="value2")']


def test_convert_timestamp_part_modifiers(test_backend, monkeypatch):
    """Test the |minute, |day, etc modifiers"""
    monkeypatch.setattr(
        test_backend, "field_timestamp_part_expression", 'strftime({field}, "{timestamp_part}")'
    )
    monkeypatch.setattr(
        test_backend,
        "timestamp_part_mapping",
        {
            TimestampPart.MINUTE: "%M",
            TimestampPart.HOUR: "%H",
            TimestampPart.DAY: "%d",
            TimestampPart.WEEK: "%V",
            TimestampPart.MONTH: "%m",
            TimestampPart.YEAR: "%Y",
        },
    )
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            timestamp|minute: 1
                            timestamp|hour: 2
                            timestamp|day: 3
                            timestamp|week: 4
                            timestamp|month: 5
                            timestamp|year: 6
                            timestamp|minute|gt: 7
                            timestamp|hour|gte: 8
                            timestamp|day|lt: 9
                            timestamp|week|lte: 10
                            timestamp|month|gt: 11
                            timestamp|year|gte: 12
                        condition: sel
                """))
        == [
            'strftime(timestamp, "%M")=1 and strftime(timestamp, "%H")=2 and strftime(timestamp, "%d")=3 and strftime(timestamp, "%V")=4 and strftime(timestamp, "%m")=5 and strftime(timestamp, "%Y")=6 and strftime(timestamp, "%M")>7 and strftime(timestamp, "%H")>=8 and strftime(timestamp, "%d")<9 and strftime(timestamp, "%V")<=10 and strftime(timestamp, "%m")>11 and strftime(timestamp, "%Y")>=12'
        ]
    )


def test_finish_query_regular_rule():
    """Test that finish_query can wrap regular rule queries in search() expression."""

    class SearchWrapperBackend(TextQueryTestBackend):
        def finish_query(self, rule, query, state):
            return f"search({query})"

    backend = SearchWrapperBackend()
    rule = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field1: value1
                    field2: value2
                condition: sel
        """)
    assert backend.convert(rule) == ['search(field1="value1" and field2="value2")']


def test_finish_query_regular_rule_with_multiple_conditions():
    """Test that finish_query wraps each query from multi-condition rules."""

    class SearchWrapperBackend(TextQueryTestBackend):
        def finish_query(self, rule, query, state):
            return f"search({query})"

    backend = SearchWrapperBackend()
    rule = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    field1: value1
                sel2:
                    field2: value2
                condition:
                    - sel1
                    - sel2
        """)
    assert backend.convert(rule) == ['search(field1="value1")', 'search(field2="value2")']


def test_backend_output_format_list_of_dict(test_backend):
    """Test list_of_dict output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="list_of_dict",
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert isinstance(result[0], dict)
    assert "query" in result[0]


def test_backend_output_format_list_of_dict_with_testparam():
    """Test list_of_dict output format with testparam."""
    backend = TextQueryTestBackend(testparam="test_value")
    result = backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="list_of_dict",
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["test"] == "test_value"


def test_backend_output_format_bytes(test_backend):
    """Test bytes output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="bytes",
    )
    assert isinstance(result, bytes)
    assert b"mappedA" in result


def test_backend_output_format_str(test_backend):
    """Test str output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="str",
    )
    assert isinstance(result, str)
    assert "mappedA" in result


def test_backend_unknown_output_format(test_backend):
    """Test that an unknown output format raises SigmaBackendError."""
    with pytest.raises(SigmaBackendError, match="Unknown output format"):
        test_backend.convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
            output_format="nonexistent_format",
        )


# ---------------------------------------------------------------------------
# Field export plans (Backend.prepare_field_export / FieldExportPlan.render)
# ---------------------------------------------------------------------------

FIELD_EXPORT_RULE_YAML = """
                    title: Field Export Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """

FIELDREF_RULE_YAML = """
                    title: Fieldref Export Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref: "field B"
                            field A|fieldref: fieldB
                        condition: sel
                """

FIELDREF_SUFFIX_YAML = """
                    title: Fieldref Suffix Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: suffix
                            suffix|fieldref: field
                        condition: sel
                """

FIELDREF_PREFIX_YAML = """
                    title: Fieldref Prefix Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: prefix
                            prefix|fieldref: field
                        condition: sel
                """

CORRELATION_RULE_YAML = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test_category
    product: test_product
detection:
    selection:
        CommandLine: x
    condition: selection
---
title: Correlation Rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    timespan: 5m
    condition:
        gte: 1
"""


def _field_export_backend(items, collect_errors: bool = False) -> TextQueryTestBackend:
    return TextQueryTestBackend(
        ProcessingPipeline(items),
        collect_errors=collect_errors,
    )


def _mapping_backend(mapping: dict, collect_errors: bool = False) -> TextQueryTestBackend:
    return _field_export_backend(
        [ProcessingItem(FieldMappingTransformation(mapping), identifier="field_mapping")],
        collect_errors=collect_errors,
    )


def test_prepare_field_export_entry_points_and_default_render(test_backend):
    """prepare_field_export returns a plan with render(); empty lists and None are unrestricted."""
    collection = SigmaCollection.from_yaml(FIELD_EXPORT_RULE_YAML)
    plan = test_backend.prepare_field_export(collection)

    assert callable(plan.render)
    assert plan.pipeline is test_backend.last_processing_pipeline
    assert [rule.title for rule in plan.rules] == ["Field Export Test"]
    output, errors = plan.render()
    assert errors == []
    assert output == ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']
    assert plan.render(set()) == (output, [])
    assert plan.render(frozenset()) == (output, [])

    # Output is identical to a regular convert of the same collection.
    expected = test_backend.convert(SigmaCollection.from_yaml(FIELD_EXPORT_RULE_YAML))
    assert output == expected


@pytest.mark.parametrize(
    "output_format,expected",
    [
        ("default", ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']),
        ("test", ['[ mappedA="valueA" and mappedB="valueB" and mappedC="valueC" ]']),
        ("state", ['index=test (mappedA="valueA" and mappedB="valueB" and fieldC="valueC")']),
    ],
)
def test_field_export_render_output_formats_match_convert(test_backend, output_format, expected):
    """Rendering a plan in a format produces exactly the convert output for that format."""
    plan = test_backend.prepare_field_export(
        SigmaCollection.from_yaml(FIELD_EXPORT_RULE_YAML),
        output_format=output_format,
    )
    output, errors = plan.render(set())
    assert errors == []
    assert output == expected
    assert (
        test_backend.convert(
            SigmaCollection.from_yaml(FIELD_EXPORT_RULE_YAML),
            output_format=output_format,
        )
        == expected
    )


def test_field_export_callback_keeps_existing_signature_and_semantics(test_backend):
    """The callback receives (rule, output_format, index, cond, result) and can alter/skip."""
    plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(FIELD_EXPORT_RULE_YAML))
    received = []

    def callback(rule, output_format, index, cond, result):
        received.append((rule, output_format, index, cond.condition, result))
        return result

    output, errors = plan.render(set(), callback=callback)
    assert errors == []
    assert len(received) == 1
    rule, fmt, index, condition_str, result = received[0]
    assert isinstance(rule, SigmaRule)
    assert fmt == "default"
    assert index == 0
    assert condition_str == "sel"
    assert result == 'mappedA="valueA" and mappedB="valueB" and fieldC="valueC"'
    assert output == [result]

    # Returning None skips the query just like in Backend.convert.
    skip_output, skip_errors = plan.render(set(), callback=lambda *args: None)
    assert skip_output == [] and skip_errors == []


def test_field_export_fieldref_fixture_blocked_sources(test_backend):
    """Fieldref right-hand sides are attributed per occurrence with their original source."""
    plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(FIELDREF_RULE_YAML))
    baseline, errors = plan.render(set())
    assert errors == []
    assert baseline == ["mappedA=fieldref('field B') and 'field A'=fieldref(mappedB)"]

    # The fieldref on the second item references fieldB, mapped to mappedB by the fixture.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldB"})
    # The left-hand side fieldA of the first item is mapped by the backend pipeline.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldA"})
    # The spaced field reference "field B" keeps its original (pre-processing) source name.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"field B"})
    # A source that does not occur renders the rule normally.
    output, render_errors = plan.render({"noSuchField"})
    assert render_errors == []
    assert output == baseline


def test_field_export_fieldref_suffix_and_prefix_sources(test_backend):
    """The suffix/prefix field-name-condition fixtures trace sources through renames."""
    suffix_plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(FIELDREF_SUFFIX_YAML))
    assert suffix_plan.render(set())[0] == [
        "field=fieldref('suffix.test') and 'suffix.test'=fieldref(field)"
    ]
    with pytest.raises(SigmaFieldExportError):
        suffix_plan.render({"suffix"})
    # The bare 'field' name occurs as the first item's left side and as the second item's
    # field-reference right side, so it is a blocked source too.
    with pytest.raises(SigmaFieldExportError):
        suffix_plan.render({"field"})
    # A source name that does not occur leaves the rendered query unchanged.
    assert suffix_plan.render({"plainField"})[0] == [
        "field=fieldref('suffix.test') and 'suffix.test'=fieldref(field)"
    ]

    prefix_plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(FIELDREF_PREFIX_YAML))
    assert prefix_plan.render(set())[0] == [
        "field=fieldref('test.prefix') and 'test.prefix'=fieldref(field)"
    ]
    with pytest.raises(SigmaFieldExportError):
        prefix_plan.render({"prefix"})
    with pytest.raises(SigmaFieldExportError):
        prefix_plan.render({"field"})


def test_field_export_split_mapping_condition_inherits_source():
    """A field mapped to multiple fields creates OR branches that share the source."""
    yaml_str = """
                    title: Split Mapping Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB: value1
                        condition: sel
                """
    backend = _mapping_backend({"fieldB": ["mappedB", "mappedC"]})
    collection = SigmaCollection.from_yaml(yaml_str)
    plan = backend.prepare_field_export(collection)

    expected = backend.convert(SigmaCollection.from_yaml(yaml_str))
    assert expected == ['mappedB="value1" or mappedC="value1"']
    assert plan.render(set())[0] == expected

    # Both branches inherit the original source fieldB: blocking it fails the whole rule.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldB"})
    # Final mapped names are not source names and therefore do not restrict by themselves.
    output, errors = plan.render({"mappedB"})
    assert errors == []
    assert output == expected


def test_field_export_split_mapping_fields_scrubs_all_branches():
    """A split fields occurrence removes every projection with a blocked branch final name."""
    yaml_str = """
                    title: Split Fields Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - SplitSrc
                        - Keep
                    detection:
                        sel:
                            Keep: value
                        condition: sel
                """
    plan = _mapping_backend({"SplitSrc": ["A", "B"]}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )
    assert plan.rules[0].fields == ["A", "B", "Keep"]

    seen = {}

    def callback(rule, output_format, index, cond, result):
        seen["fields"] = list(rule.fields)
        return result

    output, errors = plan.render({"SplitSrc"}, callback=callback)
    assert errors == []
    assert output == ['Keep="value"']
    # Both split projections (A and B) share the blocked source and are removed.
    assert seen["fields"] == ["Keep"]
    # The frozen template is untouched by the render.
    assert plan.rules[0].fields == ["A", "B", "Keep"]


def test_field_export_fields_only_scrub_preserves_order_and_duplicates():
    """Blocked sources only in fields: delete same-final-name projections, keep rest order/count."""
    yaml_str = """
                    title: Fields Scrub Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - PrivateId
                        - Other
                        - PrivateId
                        - PublicId
                    detection:
                        sel:
                            Other: value
                        condition: sel
                """
    plan = _mapping_backend({"PrivateId": "PID", "PublicId": "Pub"}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )
    assert plan.rules[0].fields == ["PID", "Other", "PID", "Pub"]

    seen = {}
    output, errors = plan.render(
        {"PrivateId"},
        callback=lambda rule, fmt, index, cond, result: (
            seen.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    assert errors == []
    assert output == ['Other="value"']
    # Both duplicate PID projections are removed; Other and Pub keep order and multiplicity.
    assert seen["fields"] == ["Other", "Pub"]

    # An empty list changes nothing.
    assert plan.render(set())[0] == ['Other="value"']


def test_field_export_fixture_fields_projection_duplicates(test_backend):
    """The test_backend fixture mapping applies to the fields projection as well."""
    yaml_str = """
                    title: Fixture Fields Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - fieldB
                        - fieldC
                        - fieldB
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """
    plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(yaml_str))
    assert plan.rules[0].fields == ["mappedB", "fieldC", "mappedB"]

    seen = {}
    output, errors = plan.render(
        {"fieldB"},
        callback=lambda rule, fmt, index, cond, result: (
            seen.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    assert errors == []
    assert output == ['mappedA="value"']
    assert seen["fields"] == ["fieldC"]


def test_field_export_converged_condition_names_keep_occurrence_sources():
    """Distinct occurrences renamed to the same final name must not share provenance."""
    yaml_str = """
                    title: Convergence Condition Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            PrivateId: secret
                            PublicId: open
                        condition: sel
                """
    plan = _mapping_backend({"PrivateId": "ID", "PublicId": "ID"}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )

    baseline = plan.render(set())[0]
    assert baseline == ['ID contains-all ("secret", "open")']
    # Each occurrence is attributed to its own source despite the converged final name.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"PrivateId"})
    with pytest.raises(SigmaFieldExportError):
        plan.render({"PublicId"})
    # The converged final name itself is not a source name.
    output, errors = plan.render({"ID"})
    assert errors == [] and output == baseline


def test_field_export_converged_fields_scrub_all_same_final_projections():
    """When blocked and other sources converge on one final fields name, all such projections go."""
    yaml_str = """
                    title: Convergence Fields Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - PrivateId
                        - Shared
                        - Other
                    detection:
                        sel:
                            Keep: value
                        condition: sel
                """
    plan = _mapping_backend({"PrivateId": "ID", "Shared": "ID", "Other": "X"}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )

    seen = {}
    plan.render(
        {"PrivateId"},
        callback=lambda rule, fmt, index, cond, result: (
            seen.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    # Both projections ending in ID (from PrivateId and Shared) are deleted by final name.
    assert seen["fields"] == ["X"]


def test_field_export_dropped_detection_item_occurrence_is_ignored():
    """Detection items deleted by DropDetectionItemTransformation do not count as sources."""
    backend = _field_export_backend(
        [
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields=["Secret"])],
            ),
        ]
    )
    yaml_str = """
                    title: Drop Export Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            Secret: s
                            Visible: v
                        condition: sel
                """
    plan = backend.prepare_field_export(SigmaCollection.from_yaml(yaml_str))
    assert plan.render(set())[0] == ['Visible="v"']
    # The dropped Secret occurrence no longer exists in any converted condition.
    output, errors = plan.render({"Secret"})
    assert errors == []
    assert output == ['Visible="v"']


def test_field_export_fields_add_remove_set_lineage():
    """Added fields use their new name as source; SetField replaces the provenance chain."""
    yaml_str = """
                    title: Fields Transform Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - OldDrop
                        - Keep
                    detection:
                        sel:
                            Keep: value
                        condition: sel
                """
    backend = _field_export_backend(
        [
            ProcessingItem(AddFieldTransformation(["AddedOne", "AddedTwo"])),
            ProcessingItem(RemoveFieldTransformation("OldDrop")),
            ProcessingItem(SetFieldTransformation(["SetA", "SetB"])),
        ]
    )
    plan = backend.prepare_field_export(SigmaCollection.from_yaml(yaml_str))
    # SetField is the last step and replaces the whole projection list.
    assert plan.rules[0].fields == ["SetA", "SetB"]

    seen = {}
    output, errors = plan.render(
        {"SetA"},
        callback=lambda rule, fmt, index, cond, result: (
            seen.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    assert errors == [] and output == ['Keep="value"']
    assert seen["fields"] == ["SetB"]

    # AddField-only lineage: newly added names are their own sources.
    add_plan = _field_export_backend(
        [
            ProcessingItem(AddFieldTransformation("SecretField")),
        ]
    ).prepare_field_export(
        SigmaCollection.from_yaml("""
                    title: Add Fields Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields: [Keep]
                    detection:
                        sel:
                            Keep: value
                        condition: sel
                """)
    )
    seen_add = {}
    add_plan.render(
        {"SecretField"},
        callback=lambda rule, fmt, index, cond, result: (
            seen_add.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    assert seen_add["fields"] == ["Keep"]


def test_field_export_collect_errors_records_rule_exception_and_continues():
    """With collect_errors=True render returns (output, errors) and keeps converting others."""
    yaml_str = """
title: Blocked Rule
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        PrivateId: secret
    condition: sel
---
title: Allowed Rule
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        PublicField: open
    condition: sel
"""
    backend = _mapping_backend({"PrivateId": "PID"}, collect_errors=True)
    plan = backend.prepare_field_export(SigmaCollection.from_yaml(yaml_str))

    callback_rules = []

    def callback(rule, output_format, index, cond, result):
        callback_rules.append(rule.title)
        return result

    output, errors = plan.render({"PrivateId"}, callback=callback)

    assert output == ['PublicField="open"']
    assert len(errors) == 1
    failed_rule, error = errors[0]
    assert isinstance(error, SigmaFieldExportError)
    assert failed_rule.title == "Blocked Rule"
    # The blocked rule's query never reaches the callback; only the allowed rule does.
    assert callback_rules == ["Allowed Rule"]

    # Error lists belong to each render call: a later unrestricted render has no errors.
    unrestricted_output, unrestricted_errors = plan.render(set(), callback=callback)
    assert unrestricted_errors == []
    assert unrestricted_output == ['PID="secret"', 'PublicField="open"']
    assert callback_rules == ["Allowed Rule", "Blocked Rule", "Allowed Rule"]


def test_field_export_strict_backend_raises_blocked_rule():
    """Without collect_errors the first blocked rule raises SigmaFieldExportError directly."""
    yaml_str = """
                    title: Strict Block Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            PrivateId: secret
                        condition: sel
                """
    plan = _mapping_backend({"PrivateId": "PID"}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )
    with pytest.raises(SigmaFieldExportError, match="blocked source"):
        plan.render({"PrivateId"})


def test_field_export_blocked_set_is_case_sensitive():
    """Source name matching is case sensitive; the exact prompt-style keyword call works."""
    yaml_str = """
                    title: Case Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            PrivateId: secret
                        condition: sel
                """
    plan = _mapping_backend({"PrivateId": "PID"}).prepare_field_export(
        SigmaCollection.from_yaml(yaml_str)
    )
    # A different case is a different source name and does not block.
    output, errors = plan.render(blocked_source_fields={"privateid"}, callback=None)
    assert errors == []
    assert output == ['PID="secret"']
    # Exact case blocks the rule.
    with pytest.raises(SigmaFieldExportError):
        plan.render(blocked_source_fields={"PrivateId"})


@pytest.mark.parametrize(
    "bad_blocked",
    [
        ["PrivateId"],  # list instead of set
        "PrivateId",  # string instead of set
        {"PrivateId", ""},  # empty string element
        {1},  # non-string element
        {None},  # non-string element
        {"a", 1.0},  # mixed element types
        123,  # completely wrong type
    ],
)
def test_field_export_invalid_blocked_set_raises(bad_blocked):
    plan = _mapping_backend({}).prepare_field_export(SigmaCollection.from_yaml("""
                    title: Param Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            a: 1
                        condition: sel
                """))
    with pytest.raises(SigmaFieldExportError):
        plan.render(bad_blocked)


def test_field_export_alternating_lists_and_callback_field_mutation_isolation():
    """The same plan serves different lists; callback mutations of rule.fields do not leak."""
    yaml_str = """
                    title: Isolation Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - PrivateId
                        - PublicId
                        - Other
                    detection:
                        sel:
                            Other: value
                        condition: sel
                """
    plan = _mapping_backend(
        {"PrivateId": "PID", "PublicId": "Pub", "Other": "Oth"}
    ).prepare_field_export(SigmaCollection.from_yaml(yaml_str))
    assert plan.rules[0].fields == ["PID", "Pub", "Oth"]

    seen_by_render = []

    def mutating_callback(rule, output_format, index, cond, result):
        rule.fields.append("callback-mutation")
        seen_by_render.append(list(rule.fields))
        return result

    out_a, errors_a = plan.render({"PrivateId"}, callback=mutating_callback)
    assert errors_a == []
    assert out_a == ['Oth="value"']
    assert seen_by_render[-1] == ["Pub", "Oth", "callback-mutation"]

    out_b, errors_b = plan.render({"PublicId"})
    assert errors_b == []
    assert out_b == ['Oth="value"']

    # A fresh render sees the pristine projection despite the earlier callback mutation.
    seen_clean = {}
    out_c, errors_c = plan.render(
        set(),
        callback=lambda rule, fmt, index, cond, result: (
            seen_clean.__setitem__("fields", list(rule.fields)),
            result,
        )[1],
    )
    assert errors_c == [] and out_c == ['Oth="value"']
    assert seen_clean["fields"] == ["PID", "Pub", "Oth"]
    assert plan.rules[0].fields == ["PID", "Pub", "Oth"]


def test_field_export_nested_render_inside_callback():
    """A callback may render the same plan re-entrantly with another list."""
    yaml_str = """
                    title: Nested Render Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields:
                        - PrivateId
                        - PublicId
                        - Other
                    detection:
                        sel:
                            Other: value
                        condition: sel
                """
    plan = _mapping_backend(
        {"PrivateId": "PID", "PublicId": "Pub", "Other": "Oth"}
    ).prepare_field_export(SigmaCollection.from_yaml(yaml_str))

    nested_results = []

    def callback(rule, output_format, index, cond, result):
        nested_output, nested_errors = plan.render({"PublicId"})
        nested_results.append((nested_output, nested_errors))
        return result

    outer_output, outer_errors = plan.render({"PrivateId"}, callback=callback)
    assert outer_errors == []
    assert outer_output == ['Oth="value"']
    assert nested_results == [(['Oth="value"'], [])]


@pytest.mark.parametrize(
    "unsupported_transformation",
    [
        ReplaceStringTransformation("a", "b"),
        AddConditionTransformation({"EventID": 1}),
        FieldFunctionTransformation({}, lambda field: field),
    ],
)
def test_prepare_field_export_rejects_unsupported_steps(unsupported_transformation):
    """Any processing step outside the allowed field-only set fails at preparation."""
    backend = _field_export_backend(
        [
            ProcessingItem(unsupported_transformation, identifier="unsupported"),
        ]
    )
    with pytest.raises(SigmaFieldExportError, match="Field export preparation"):
        backend.prepare_field_export(SigmaCollection.from_yaml("""
                    title: Unsupported Step Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field: value
                        condition: sel
                """))


def test_prepare_field_export_rejects_correlation_rules():
    """Correlation rules in the prepared collection raise SigmaFieldExportError."""
    backend = _field_export_backend([])
    with pytest.raises(SigmaFieldExportError, match="Sigma rules only"):
        backend.prepare_field_export(SigmaCollection.from_yaml(CORRELATION_RULE_YAML))


def test_field_export_pipeline_items_run_exactly_once(monkeypatch):
    """Preparation applies each pipeline item once; renders never apply pipeline items."""
    user_item = ProcessingItem(
        FieldMappingTransformation({"PrivateId": "PID"}),
        identifier="user_mapping",
    )
    backend = _field_export_backend([user_item], collect_errors=True)
    collection = SigmaCollection.from_yaml("""
                    title: Once Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields: [PrivateId]
                    detection:
                        sel:
                            PrivateId: value
                        condition: sel
                """)

    apply_calls = 0
    original_apply = ProcessingItem.apply

    def counting_apply(self, rule):  # type: ignore[no-untyped-def]
        nonlocal apply_calls
        apply_calls += 1
        return original_apply(self, rule)

    monkeypatch.setattr(ProcessingItem, "apply", counting_apply)

    plan = backend.prepare_field_export(collection)
    # Merged pipeline contains the backend mapping item plus the user item for one rule.
    assert apply_calls == len(backend.last_processing_pipeline.items)
    calls_after_prepare = apply_calls

    plan.render(set())
    # Blocked render is collected because the backend has collect_errors enabled.
    blocked_output, blocked_errors = plan.render({"PrivateId"})
    assert blocked_output == [] and len(blocked_errors) == 1
    plan.render(set(), callback=lambda *args: args[-1])
    assert apply_calls == calls_after_prepare


def test_field_export_plan_is_independent_of_later_collection_and_pipeline_changes():
    """Mutating the input collection or pipeline after prepare does not change the plan."""
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(FieldMappingTransformation({"PrivateId": "PID"}), identifier="mapping"),
        ]
    )
    backend = TextQueryTestBackend(pipeline)
    yaml_str = """
                    title: Snapshot Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields: [PrivateId]
                    detection:
                        sel:
                            PrivateId: value
                        condition: sel
                """
    collection = SigmaCollection.from_yaml(yaml_str)
    plan = backend.prepare_field_export(collection)

    # Mutate the pipeline mapping and the input rule after preparation.
    pipeline.items[0].transformation.mapping["PrivateId"] = "CHANGED_FINAL"
    collection.rules[0].fields.append("later-added")
    collection.rules[0].detection.detections["sel"].detection_items[0].field = "MutatedField"

    output, errors = plan.render(set())
    assert errors == []
    assert output == ['PID="value"']
    assert plan.rules[0].fields == ["PID"]
    # PrivateId is a condition operand, so the default (strict) backend raises on this list.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"PrivateId"})


def test_field_export_nested_detection_tree_provenance():
    """Occurrences inside nested SigmaDetection trees are traced recursively."""
    yaml_str = """
                    title: Nested Detection Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            - fieldA: value1
                            - - fieldB: value2
                              - fieldC: value3
                        condition: sel
                """
    backend = _field_export_backend([])
    collection = SigmaCollection.from_yaml(yaml_str)
    plan = backend.prepare_field_export(collection)

    expected = backend.convert(SigmaCollection.from_yaml(yaml_str))
    assert plan.render(set())[0] == expected
    # Sources of leaves nested two levels deep are still recognized.
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldA"})
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldB"})
    with pytest.raises(SigmaFieldExportError):
        plan.render({"fieldC"})
    assert plan.render({"noSuchField"})[0] == expected


def test_field_export_item_skipped_by_rule_condition_keeps_source_names():
    """A processing item whose rule condition does not match is not applied and not tracked."""
    yaml_str = """
                    title: Conditional Skip Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    fields: [PrivateId]
                    detection:
                        sel:
                            PrivateId: value
                        condition: sel
                """
    backend = _field_export_backend(
        [
            ProcessingItem(
                FieldMappingTransformation({"PrivateId": "PID"}),
                rule_conditions=[LogsourceCondition(category="some_other_category")],
            )
        ],
        collect_errors=True,
    )
    plan = backend.prepare_field_export(SigmaCollection.from_yaml(yaml_str))
    # The item never fired, so the processed rule still uses the original name.
    assert plan.rules[0].fields == ["PrivateId"]
    assert plan.render(set())[0] == ['PrivateId="value"']
    output, errors = plan.render({"PrivateId"})
    assert output == [] and len(errors) == 1
    assert isinstance(errors[0][1], SigmaFieldExportError)


def test_field_export_non_sigma_conversion_error_propagates(test_backend, monkeypatch):
    """Unexpected conversion errors are enriched and propagate like in Backend.convert_rule."""
    monkeypatch.setattr(test_backend, "field_equals_field_expression", None)
    plan = test_backend.prepare_field_export(SigmaCollection.from_yaml(FIELDREF_RULE_YAML))
    with pytest.raises(NotImplementedError):
        plan.render(set())
