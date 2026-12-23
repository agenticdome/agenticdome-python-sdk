import copy
import time
from itertools import count
from types import SimpleNamespace

import pytest

from agenticdome_sdk.mcp_schema import McpSchemaCache, McpSchemaError, McpSchemaUnavailable

TOOL={"name":"refund","inputSchema":{"type":"object","properties":{"customer":{"type":"string"},"amount":{"type":"number","minimum":0}},"required":["customer","amount"],"additionalProperties":False}}


@pytest.mark.parametrize("arguments",[{"customer":"42"},{"customer":"42","amount":-1},{"customer":"42","amount":"5"},{"customer":"42","amount":5,"extra":True}])
def test_rejects_invalid_tool_inputs(arguments):
    cache=McpSchemaCache();cache.install("tenant/server/caller",[TOOL])
    with pytest.raises(McpSchemaError):cache.validate("tenant/server/caller","refund",arguments)


def test_schema_scope_leases_and_approved_pins():
    cache=McpSchemaCache();tool=copy.deepcopy(TOOL);cache.install("tenant/server/caller",[tool])
    expected=cache.validate("tenant/server/caller","refund",{"customer":"42","amount":5})
    with pytest.raises(McpSchemaUnavailable):cache.validate("other/server/caller","refund",{})
    tool["inputSchema"]["properties"]["amount"]["maximum"]=10;cache.install("tenant/server/caller",[tool])
    with pytest.raises(McpSchemaError):cache.validate("tenant/server/caller","refund",{"customer":"42","amount":5},expected_digest=expected)
    expired=McpSchemaCache(ttl=-1);expired.install("scope",[TOOL])
    with pytest.raises(McpSchemaUnavailable):expired.validate("scope","refund",{})


def test_warm_validation_never_recompiles_or_fetches(monkeypatch):
    from agenticdome_sdk import mcp_schema
    cache = McpSchemaCache()
    cache.install("scope", [TOOL])
    # Measure cache reuse independently of scheduler pauses on shared CI runners.
    # Only the schema module sees this clock. Lease expiry still uses real time.
    clock = count(step=0.000001)
    monkeypatch.setattr(mcp_schema, "time", SimpleNamespace(monotonic=time.monotonic, perf_counter=clock.__next__))
    monkeypatch.setattr(mcp_schema, "_compile", lambda schema: pytest.fail("Warm validation recompiled the schema"))
    for _ in range(100):
        cache.validate("scope", "refund", {"customer": "42", "amount": 5})


def test_warm_validation_rejects_work_over_the_25ms_deadline(monkeypatch):
    from agenticdome_sdk import mcp_schema

    cache = McpSchemaCache()
    cache.install("scope", [TOOL])
    clock = count(step=0.026)
    monkeypatch.setattr(mcp_schema, "time", SimpleNamespace(monotonic=time.monotonic, perf_counter=clock.__next__))
    with pytest.raises(McpSchemaError, match="validation budget exceeded"):
        cache.validate("scope", "refund", {"customer": "42", "amount": 5})


@pytest.mark.parametrize("schema",[{"type":"object","$ref":"https://untrusted.invalid/schema"},
    {"type":"object","$ref":"#/$defs/a","$defs":{"a":{"$ref":"#/$defs/a"}}},
    {"type":"object","$dynamicRef":"#node"},
    {"type":"object","properties":{"value":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string","pattern":"(a|aa)+$"}}}])
def test_no_external_resolution_or_reference_cycles(schema):
    with pytest.raises(McpSchemaError):McpSchemaCache().install("scope",[{"name":"tool","inputSchema":schema}])


def test_cache_size_and_removed_tools_remain_bounded():
    cache=McpSchemaCache(max_entries=2)
    for scope in ("a","b","c"):cache.install(scope,[TOOL])
    assert len(cache.entries)==2
    assert not cache.available("a","refund")
    cache.retain_names("c",set());assert not cache.available("c","refund")


def test_expensive_schema_patterns_have_a_deadline():
    cache=McpSchemaCache();cache.install("scope",[{"name":"tool","inputSchema":{"type":"object","properties":{"value":{"type":"string","pattern":"(a|aa)+$"}}}}])
    started=time.monotonic()
    with pytest.raises(McpSchemaError):cache.validate("scope","tool",{"value":"a"*2000+"!"})
    assert time.monotonic()-started<0.5


def test_output_contract_is_independent_and_bound_to_the_admitted_call():
    cache = McpSchemaCache()
    cache.install("one", [dict(TOOL, outputSchema={"type":"object","required":["count"],
        "properties":{"count":{"type":"integer"}}})])
    contract = cache.output_contract("one", "refund")
    assert contract
    cache.install("one", [TOOL])
    assert cache.output_contract("one", "refund") is None
    assert cache.validate_output(contract, {"result":{"structuredContent":{"count":1}}})
    assert not cache.validate_output(contract, {"result":{"isError":True,"content":[]}})
    for invalid in ({"result":{}}, {"result":{"structuredContent":{"count":"1"}}},
                    {"result":{"isError":1}}, {"error":{},"result":{}}):
        with pytest.raises(McpSchemaError):
            cache.validate_output(contract, invalid)
    with pytest.raises(McpSchemaUnavailable):
        cache.output_contract("other", "refund")
