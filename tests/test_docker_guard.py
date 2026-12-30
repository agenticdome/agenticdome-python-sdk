import hashlib
import json
from types import SimpleNamespace

import pytest

from agenticdome_sdk import AgenticDomeClient
from agenticdome_sdk.client import AgenticDomeHTTPError
from agenticdome_sdk.docker_guard import check_tool, configured_client, event_payload

EVENT={"hook_event_name":"tool_guard","agent_name":"root","tool_name":"shell","tool_input":{"cmd":"git status"},"session_id":"s1","tool_use_id":"t1","cwd":"/work","tool_category":"shell"}


@pytest.mark.parametrize("decision",["allow","deny"])
def test_bridge_uses_the_published_sdk_and_exact_request_binding(decision):
    client=AgenticDomeClient(api_base="https://fixture.invalid",api_key="fixture",tenant_id="2")
    calls=[]
    def request(method,path,**kwargs):
        calls.append((method,path,kwargs));raw=json.dumps(kwargs["json_body"],sort_keys=True,separators=(",",":"),ensure_ascii=False)
        return {"schema":"agenticdome.native-tool-decision.v1","request_sha256":hashlib.sha256(raw.encode()).hexdigest(),"decision_id":"decision-fixture","decision":decision}
    client._request=request
    try:
        response=check_tool(EVENT,client)
        assert response["hook_specific_output"]["permission_decision"]==decision
        assert calls[0][1]=="/gateway/v1/guard" and calls[0][2]["allow_redirects"] is False
    finally:client.close()


@pytest.mark.parametrize("response",[{}, {"schema":"wrong"}, {"schema":"agenticdome.native-tool-decision.v1","decision":"allow","request_sha256":"wrong","decision_id":"d"}])
def test_unbound_or_missing_decisions_never_allow(response):
    with pytest.raises(ValueError):check_tool(EVENT,SimpleNamespace(guard_native_tool=lambda event:response))


def test_arguments_are_not_modified_and_event_cannot_claim_verified_roles():
    event={**EVENT,"user_id":"admin","roles":["admin"],"verified":True}
    payload=event_payload(event)
    assert payload["tool_input"]==EVENT["tool_input"]
    assert "user_id" not in payload and "roles" not in payload and "verified" not in payload
    payload['tool_input']['cmd']='changed'
    assert event['tool_input']['cmd']=='git status'


@pytest.fixture
def managed_guard(monkeypatch):
    monkeypatch.setenv("AGENTICDOME_GATEWAY_URL", "https://fixture.invalid/gateway/v1")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "2")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", "deployment-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_CREDENTIAL", "fixture-credential")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "guard-caller")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "docker")
    monkeypatch.delenv("AGENTICDOME_API_KEY", raising=False)


@pytest.mark.parametrize("exchange", ["/identity/v1/enrol", "/identity/v1/sdk"])
def test_guard_exchanges_proof_and_reuses_only_unexpired_agent_tokens(monkeypatch, managed_guard, exchange):
    import time

    use_key = exchange == "/identity/v1/enrol"
    if use_key:
        monkeypatch.setenv("AGENTICDOME_API_KEY", "fixture")
    client = configured_client()
    calls = []
    tokens = iter(["first-token", "renewed-token"])

    def request(**kwargs):
        path = kwargs["url"].removeprefix("https://fixture.invalid")
        headers = kwargs["headers"]
        calls.append(path)
        assert kwargs["allow_redirects"] is False
        assert headers["X-Tenant-Id"] == "2"
        assert ("X-API-Key" in headers) == use_key
        if path == exchange:
            assert kwargs["method"] == "POST"
            assert kwargs["json"] == {"agent_id": "guard-caller", "framework": "docker"}
            assert headers["X-AgenticDome-Agent-Credential"] == "fixture-credential"
            assert "X-AgenticDome-Agent-Token" not in headers
            body = dict(access_token=next(tokens), token_type="Bearer", expires_in=300,
                        deployment_id="deployment-fixture")
        else:
            assert "X-AgenticDome-Agent-Credential" not in headers
            assert "X-AgenticDome-Workload-Token" not in headers
            assert headers["X-AgenticDome-Agent-Token"] == expected_token
            if path == "/gateway/v1/guard":
                assert kwargs["json"] == event_payload(EVENT)
            body = {}
        return SimpleNamespace(ok=True, status_code=200, text=json.dumps(body), json=lambda: body)

    monkeypatch.setattr(client.session, "request", request)
    try:
        expected_token = "first-token"
        client.native_guard_ready()
        client.guard_native_tool(EVENT)
        client.guard_native_tool(EVENT)
        expected_token = "renewed-token"
        later = time.time() + 301
        with monkeypatch.context() as clock:
            clock.setattr(time, "time", lambda: later)
            client.guard_native_tool(EVENT)
        assert calls == [exchange, "/gateway/v1/guard/ready", "/gateway/v1/guard",
                         "/gateway/v1/guard", exchange, "/gateway/v1/guard"]
    finally:
        client.close()


@pytest.mark.parametrize("status", [403, 307])
def test_guard_never_retries_with_api_key_or_direct_proof_after_refusal(monkeypatch, managed_guard, status):
    monkeypatch.setenv("AGENTICDOME_API_KEY", "fixture")
    client = configured_client()
    calls = []

    def request(**kwargs):
        calls.append(kwargs["url"])
        assert kwargs["allow_redirects"] is False
        return SimpleNamespace(ok=status < 400, status_code=status, text="{}", headers={})

    monkeypatch.setattr(client.session, "request", request)
    try:
        with pytest.raises(AgenticDomeHTTPError) as exc:
            client.guard_native_tool(EVENT)
        assert exc.value.status_code == status
        assert calls == ["https://fixture.invalid/identity/v1/enrol"]
    finally:
        client.close()
