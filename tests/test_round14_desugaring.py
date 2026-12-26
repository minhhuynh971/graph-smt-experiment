"""Independent syntax controls for the declared source-language conversion."""
from xml.etree import ElementTree as ET

import pytest

from abac_filter_verify.normalize import NormalizationError, desugar_scalar_conditions

NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
F = "urn:oasis:names:tc:xacml:1.0:function:"
X = "http://www.w3.org/2001/XMLSchema#"


@pytest.mark.parametrize("datatype", ["string", "anyURI", "integer", "double", "boolean", "time"])
@pytest.mark.parametrize("attribute_first", [False, True])
def test_bare_comparison_requires_explicit_typed_extraction(datatype, attribute_first):
    root = ET.Element(f"{{{NS}}}Policy")
    condition = ET.SubElement(root, f"{{{NS}}}Condition")
    comparison = ET.SubElement(condition, f"{{{NS}}}Apply", FunctionId=F + datatype + "-equal")
    attribute = ET.Element(f"{{{NS}}}AttributeDesignator", DataType=X + datatype, AttributeId="x")
    literal = ET.Element(f"{{{NS}}}AttributeValue", DataType=X + datatype)
    comparison.extend([attribute, literal] if attribute_first else [literal, attribute])
    assert list(comparison)[int(not attribute_first)] is attribute  # original operand is a bag
    desugar_scalar_conditions(root)
    extracted = list(comparison)[int(not attribute_first)]
    assert extracted.tag == f"{{{NS}}}Apply"
    assert extracted.attrib == {"FunctionId": F + datatype + "-one-and-only"}
    assert list(extracted) == [attribute]
    assert list(comparison)[int(attribute_first)] is literal
    once = ET.tostring(root)
    desugar_scalar_conditions(root)
    assert ET.tostring(root) == once


def test_target_bag_and_already_extracted_condition_are_unchanged():
    root = ET.fromstring(f'''<Policy xmlns="{NS}">
      <Target><AnyOf><AllOf><Match MatchId="{F}integer-equal">
        <AttributeValue DataType="{X}integer">0</AttributeValue>
        <AttributeDesignator DataType="{X}integer" AttributeId="x"/>
      </Match></AllOf></AnyOf></Target>
      <Condition><Apply FunctionId="{F}integer-equal">
        <Apply FunctionId="{F}integer-one-and-only">
          <AttributeDesignator DataType="{X}integer" AttributeId="x"/>
        </Apply><AttributeValue DataType="{X}integer">0</AttributeValue>
      </Apply></Condition></Policy>''')
    before = ET.tostring(root)
    desugar_scalar_conditions(root)
    assert ET.tostring(root) == before


def test_unknown_shorthand_datatype_cannot_gain_an_extraction():
    root = ET.fromstring(f'''<Policy xmlns="{NS}"><Condition>
      <Apply FunctionId="{F}integer-equal">
        <AttributeDesignator DataType="urn:unknown" AttributeId="x"/>
        <AttributeValue DataType="{X}integer">0</AttributeValue>
      </Apply></Condition></Policy>''')
    with pytest.raises(NormalizationError, match="unsupported shorthand datatype"):
        desugar_scalar_conditions(root)
