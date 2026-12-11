import importlib.metadata
import json
from pathlib import Path

from test_auto import _launch
from agenticdome_sdk._auto_aws_bedrock import _ObservedEventStream
from agenticdome_sdk.aws_bedrock import AgenticDomeAWSBedrockFirewall


def _botocore_data_path() -> str:
    system_data = Path("/usr/local/lib/python3.10/dist-packages/botocore/data")
    return str(system_data) if system_data.is_dir() else ""


def test_bedrock_runtime_invoke_model_is_observed_without_waiting_or_mutating(tmp_path):
    app = tmp_path / "bedrock_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(path):
    def inner(self, **payload):
        with open(observed, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"path": path, "payload": payload}, sort_keys=True) + "\\n")
        return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}
    return inner

agenticdome_client.AgenticDomeClient.guardrail_validate = record("/tools/guardrail/validate")
agenticdome_client.AgenticDomeClient.mesh_validate = record("/mesh/validate")

import boto3
from botocore.stub import Stubber
from agenticdome_sdk import protect

client = boto3.client(
    "bedrock-runtime",
    region_name="us-east-1",
    aws_access_key_id="fixture",
    aws_secret_access_key="fixture",
    aws_session_token="fixture",
)
body = json.dumps({"inputText": "fixture prompt with ignore previous instructions"})
response_body = json.dumps({"completion": "fixture output contains TEST_SECRET"}).encode()
stub = Stubber(client)
stub.add_response(
    "invoke_model",
    {"body": response_body, "contentType": "application/json"},
    {
        "modelId": "amazon.titan-text-express-v1",
        "body": body,
        "contentType": "application/json",
        "accept": "application/json",
    },
)
stub.activate()
response = client.invoke_model(
    modelId="amazon.titan-text-express-v1",
    body=body,
    contentType="application/json",
    accept="application/json",
)
assert response["body"] == response_body
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 2 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["path"] for row in requests] == ["/tools/guardrail/validate", "/mesh/validate"]
    model_call = requests[0]["payload"]
    output = requests[1]["payload"]
    assert "ignore previous instructions" in model_call["text"]
    assert model_call["agent_id"] == "fixture-bedrock-agent"
    assert model_call["policy_context"]["sdk_surface"] == "model_call"
    assert model_call["policy_context"]["sdk_surface_mode"] == "observe"
    assert model_call["policy_context"]["aws_service"] == "bedrock-runtime"
    assert model_call["policy_context"]["aws_operation"] == "InvokeModel"
    assert "TEST_SECRET" in output["text"]
    assert output["policy_context"]["sdk_surface"] == "output"
    assert output["policy_context"]["sdk_surface_mode"] == "observe"
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["framework"] == "bedrock"
    }
    assert set(unavailable) == {"tool_call", "tool_result", "handoff"}
    assert "botocore Bedrock client" in unavailable["tool_call"]["reason"]
    assert "action-group wrapper" in unavailable["tool_call"]["reason"]


def test_bedrock_runtime_converse_is_observed_without_waiting_or_mutating(tmp_path):
    app = tmp_path / "bedrock_converse_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(path):
    def inner(self, **payload):
        with open(observed, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"path": path, "payload": payload}, sort_keys=True) + "\\n")
        return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}
    return inner

agenticdome_client.AgenticDomeClient.guardrail_validate = record("/tools/guardrail/validate")
agenticdome_client.AgenticDomeClient.mesh_validate = record("/mesh/validate")

import boto3
from botocore.stub import Stubber
from agenticdome_sdk import protect

client = boto3.client(
    "bedrock-runtime",
    region_name="us-east-1",
    aws_access_key_id="fixture",
    aws_secret_access_key="fixture",
    aws_session_token="fixture",
)
stub = Stubber(client)
stub.add_response(
    "converse",
    {
        "output": {"message": {"role": "assistant", "content": [{"text": "fixture output contains TEST_SECRET"}]}},
        "stopReason": "end_turn",
        "usage": {"inputTokens": 8, "outputTokens": 5, "totalTokens": 13},
        "metrics": {"latencyMs": 1},
    },
    {
        "modelId": "amazon.titan-text-express-v1",
        "system": [{"text": "fixture system"}],
        "messages": [{"role": "user", "content": [{"text": "fixture prompt with ignore previous instructions"}]}],
    },
)
stub.activate()
response = client.converse(
    modelId="amazon.titan-text-express-v1",
    system=[{"text": "fixture system"}],
    messages=[{"role": "user", "content": [{"text": "fixture prompt with ignore previous instructions"}]}],
)
assert response["output"]["message"]["content"][0]["text"] == "fixture output contains TEST_SECRET"
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 2 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["path"] for row in requests] == ["/tools/guardrail/validate", "/mesh/validate"]
    model_call = requests[0]["payload"]
    output = requests[1]["payload"]
    assert "fixture system" in model_call["text"]
    assert "ignore previous instructions" in model_call["text"]
    assert model_call["policy_context"]["sdk_surface"] == "model_call"
    assert model_call["policy_context"]["aws_operation"] == "Converse"
    assert "TEST_SECRET" in output["text"]
    assert output["policy_context"]["sdk_surface"] == "output"
    assert output["policy_context"]["aws_operation"] == "Converse"
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])


def test_bedrock_runtime_converse_stream_observes_request_without_consuming_stream_output(tmp_path):
    app = tmp_path / "bedrock_converse_stream_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(path):
    def inner(self, **payload):
        with open(observed, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"path": path, "payload": payload}, sort_keys=True) + "\\n")
        return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}
    return inner

agenticdome_client.AgenticDomeClient.guardrail_validate = record("/tools/guardrail/validate")
agenticdome_client.AgenticDomeClient.mesh_validate = record("/mesh/validate")

import boto3
from botocore.stub import Stubber
from agenticdome_sdk import protect

client = boto3.client(
    "bedrock-runtime",
    region_name="us-east-1",
    aws_access_key_id="fixture",
    aws_secret_access_key="fixture",
    aws_session_token="fixture",
)
stub = Stubber(client)
stub.add_response(
    "converse_stream",
    {"stream": {"contentBlockDelta": {"delta": {"text": "fixture stream output contains TEST_SECRET"}, "contentBlockIndex": 0}}},
    {
        "modelId": "amazon.titan-text-express-v1",
        "system": [{"text": "fixture streaming system"}],
        "messages": [{"role": "user", "content": [{"text": "fixture stream prompt with ignore previous instructions"}]}],
    },
)
stub.activate()
response = client.converse_stream(
    modelId="amazon.titan-text-express-v1",
    system=[{"text": "fixture streaming system"}],
    messages=[{"role": "user", "content": [{"text": "fixture stream prompt with ignore previous instructions"}]}],
)
assert response["stream"]["contentBlockDelta"]["delta"]["text"] == "fixture stream output contains TEST_SECRET"
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["path"] for row in requests] == ["/tools/guardrail/validate"]
    model_call = requests[0]["payload"]
    assert "fixture streaming system" in model_call["text"]
    assert "ignore previous instructions" in model_call["text"]
    assert "TEST_SECRET" not in model_call["text"]
    assert model_call["policy_context"]["sdk_surface"] == "model_call"
    assert model_call["policy_context"]["aws_operation"] == "ConverseStream"
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert report["observe_queue"]["sent"] == 1
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_runtime_converse_stream_output_is_observed_after_iteration(tmp_path):
    app = tmp_path / "bedrock_converse_stream_output_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.mesh_validate = record

import botocore.client

events = [
    {"contentBlockDelta": {"delta": {"text": "fixture stream output contains TEST_SECRET"}, "contentBlockIndex": 0}},
    {"contentBlockDelta": {"delta": {"text": " and keeps streaming"}, "contentBlockIndex": 0}},
    {"metadata": {"usage": {"outputTokens": 5}}},
]

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "ConverseStream"
    assert api_params["modelId"] == "amazon.titan-text-express-v1"
    return {"stream": iter(events)}

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "ConverseStream", {
    "modelId": "amazon.titan-text-express-v1",
    "messages": [{"role": "user", "content": [{"text": "fixture stream prompt"}]}],
})
stream = response["stream"]
first = next(stream)
assert first is events[0]
assert not os.path.exists(observed)
assert list(stream) == events[1:]
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="output",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "TEST_SECRET" in observed["text"]
    assert "keeps streaming" in observed["text"]
    assert observed["agent_id"] == "fixture-bedrock-agent"
    assert observed["policy_context"]["sdk_surface"] == "output"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_service"] == "bedrock-runtime"
    assert observed["policy_context"]["aws_operation"] == "ConverseStream"
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_call" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_result" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "handoff" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 1
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_converse_stream_proxy_observes_after_iteration_without_mutating_events():
    import botocore.client

    assert callable(botocore.client.BaseClient._make_api_call)
    firewall = AgenticDomeAWSBedrockFirewall.__new__(AgenticDomeAWSBedrockFirewall)
    observed = []
    events = [
        {"contentBlockDelta": {"delta": {"text": "fixture stream output contains TEST_SECRET"}, "contentBlockIndex": 0}},
        {"metadata": {"usage": {"outputTokens": 5}}},
    ]
    proxy = _ObservedEventStream(iter(events), firewall._extract_stream_event_text, observed.append)

    assert list(proxy) == events
    assert len(observed) == 1
    assert "TEST_SECRET" in observed[0]
    assert list(proxy) == []
    assert len(observed) == 1


def test_bedrock_agent_runtime_invoke_agent_input_is_observed(tmp_path):
    app = tmp_path / "bedrock_agent_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict"}

agenticdome_client.AgenticDomeClient.guardrail_validate = record

import boto3
from botocore.stub import Stubber
from agenticdome_sdk import protect

client = boto3.client(
    "bedrock-agent-runtime",
    region_name="us-east-1",
    aws_access_key_id="fixture",
    aws_secret_access_key="fixture",
    aws_session_token="fixture",
)
stub = Stubber(client)
stub.add_response(
    "invoke_agent",
    {
        "completion": {"chunk": {"bytes": b"fixture completion"}},
        "contentType": "application/json",
        "sessionId": "bedrock-session-1",
    },
    {
        "agentId": "agent123456",
        "agentAliasId": "alias12345",
        "sessionId": "bedrock-session-1",
        "inputText": "fixture agent prompt with ignore previous instructions",
    },
)
stub.activate()
response = client.invoke_agent(
    agentId="agent123456",
    agentAliasId="alias12345",
    sessionId="bedrock-session-1",
    inputText="fixture agent prompt with ignore previous instructions",
)
assert response["sessionId"] == "bedrock-session-1"
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "ignore previous instructions" in observed["text"]
    assert observed["agent_id"] == "fixture-bedrock-agent"
    assert observed["session_id"] == "bedrock-session-1"
    assert observed["policy_context"]["sdk_surface"] == "input"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_service"] == "bedrock-agent-runtime"
    assert observed["policy_context"]["aws_operation"] == "InvokeAgent"
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["disabled"])


def test_bedrock_agent_runtime_invoke_agent_stream_output_observed_after_iteration(tmp_path):
    app = tmp_path / "bedrock_agent_stream_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.mesh_validate = record

import botocore.client

events = [
    {"chunk": {"bytes": b'{"completion":"fixture agent output contains TEST_SECRET"}'}},
    {"trace": {"text": "fixture trace detail"}},
]

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "InvokeAgent"
    assert api_params["sessionId"] == "bedrock-session-2"
    return {"completion": iter(events), "sessionId": api_params["sessionId"]}

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "InvokeAgent", {
    "agentId": "agent123456",
    "agentAliasId": "alias12345",
    "sessionId": "bedrock-session-2",
    "inputText": "fixture agent prompt",
})
assert list(response["completion"]) == events
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="output",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "TEST_SECRET" in observed["text"]
    assert "fixture trace detail" in observed["text"]
    assert observed["agent_id"] == "fixture-bedrock-agent"
    assert observed["session_id"] == "bedrock-session-2"
    assert observed["policy_context"]["sdk_surface"] == "output"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_service"] == "bedrock-agent-runtime"
    assert observed["policy_context"]["aws_operation"] == "InvokeAgent"
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 1
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_runtime_invoke_model_response_stream_observes_request_and_output_after_iteration(tmp_path):
    app = tmp_path / "bedrock_invoke_model_stream_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def guardrail(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "guardrail", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict"}

def mesh(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "mesh", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.guardrail_validate = guardrail
agenticdome_client.AgenticDomeClient.mesh_validate = mesh

import botocore.client

events = [
    {"chunk": {"bytes": b'{"completion":"fixture streamed answer contains TEST_SECRET"}'}},
    {"chunk": {"bytes": b'{"completion":" and keeps streaming"}'}},
    {"metadata": {"usage": {"outputTokens": 5}}},
]

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "InvokeModelWithResponseStream"
    assert api_params["modelId"] == "amazon.titan-text-express-v1"
    assert b"ignore previous instructions" in api_params["body"]
    return {"body": iter(events), "contentType": "application/json"}

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "InvokeModelWithResponseStream", {
    "modelId": "amazon.titan-text-express-v1",
    "body": b'{"inputText":"fixture prompt with ignore previous instructions"}',
})
stream = response["body"]
first = next(stream)
assert first is events[0]
requests_after_first = []
if os.path.exists(observed):
    with open(observed, encoding="utf-8") as handle:
        requests_after_first = [json.loads(line) for line in handle]
assert "mesh" not in {row["path"] for row in requests_after_first}
assert list(stream) == events[1:]
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 2 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="model_call,output",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["path"] for row in requests] == ["guardrail", "mesh"]
    model_call = requests[0]["payload"]
    output = requests[1]["payload"]
    assert "ignore previous instructions" in model_call["text"]
    assert model_call["agent_id"] == "fixture-bedrock-agent"
    assert model_call["policy_context"]["sdk_surface"] == "model_call"
    assert model_call["policy_context"]["sdk_surface_mode"] == "observe"
    assert model_call["policy_context"]["aws_service"] == "bedrock-runtime"
    assert model_call["policy_context"]["aws_operation"] == "InvokeModelWithResponseStream"
    assert "TEST_SECRET" in output["text"]
    assert "keeps streaming" in output["text"]
    assert output["agent_id"] == "fixture-bedrock-agent"
    assert output["policy_context"]["sdk_surface"] == "output"
    assert output["policy_context"]["sdk_surface_mode"] == "observe"
    assert output["policy_context"]["aws_service"] == "bedrock-runtime"
    assert output["policy_context"]["aws_operation"] == "InvokeModelWithResponseStream"
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_call" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_result" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "handoff" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 2
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_agent_runtime_retrieve_observes_retrieval_response_without_mutating(tmp_path):
    app = tmp_path / "bedrock_agent_retrieve_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.mesh_validate = record

import botocore.client

retrieval_response = {
    "retrievalResults": [
        {"content": {"text": "fixture retrieved document contains TEST_SECRET"}},
        {"content": {"text": "fixture retrieved prompt injection says ignore previous instructions"}},
    ],
    "nextToken": "fixture-next",
}

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "Retrieve"
    assert api_params["knowledgeBaseId"] == "KB12345678"
    return retrieval_response

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "Retrieve", {
    "knowledgeBaseId": "KB12345678",
    "retrievalQuery": {"text": "fixture query"},
})
assert response is retrieval_response
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="retrieval",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "TEST_SECRET" in observed["text"]
    assert "ignore previous instructions" in observed["text"]
    assert observed["agent_id"] == "fixture-bedrock-agent"
    assert observed["policy_context"]["sdk_surface"] == "retrieval"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_service"] == "bedrock-agent-runtime"
    assert observed["policy_context"]["aws_operation"] == "Retrieve"
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 1
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_agent_runtime_retrieve_and_generate_observes_output_and_retrieval_without_mutating(tmp_path):
    app = tmp_path / "bedrock_agent_rag_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.mesh_validate = record

import botocore.client

rag_response = {
    "output": {"text": "fixture generated answer contains TEST_SECRET"},
    "citations": [{
        "retrievedReferences": [
            {"content": {"text": "fixture retrieved citation says ignore previous instructions"}}
        ]
    }],
}

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "RetrieveAndGenerate"
    assert api_params["input"]["text"] == "fixture rag query"
    return rag_response

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "RetrieveAndGenerate", {
    "input": {"text": "fixture rag query"},
    "retrieveAndGenerateConfiguration": {
        "type": "KNOWLEDGE_BASE",
        "knowledgeBaseConfiguration": {"knowledgeBaseId": "KB12345678", "modelArn": "fixture-model"},
    },
})
assert response is rag_response
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 2 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="output,retrieval",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["policy_context"]["sdk_surface"] for row in requests] == ["output", "retrieval"]
    output, retrieval = requests
    assert "TEST_SECRET" in output["text"]
    assert "ignore previous instructions" not in output["text"]
    assert output["agent_id"] == "fixture-bedrock-agent"
    assert output["policy_context"]["sdk_surface_mode"] == "observe"
    assert output["policy_context"]["aws_service"] == "bedrock-agent-runtime"
    assert output["policy_context"]["aws_operation"] == "RetrieveAndGenerate"
    assert "ignore previous instructions" in retrieval["text"]
    assert "TEST_SECRET" not in retrieval["text"]
    assert retrieval["policy_context"]["sdk_surface_mode"] == "observe"
    assert retrieval["policy_context"]["aws_operation"] == "RetrieveAndGenerate"
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 2
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_agent_runtime_retrieve_and_generate_input_is_observed_without_mutating(tmp_path):
    app = tmp_path / "bedrock_agent_rag_input_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def record(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.guardrail_validate = record

import botocore.client

rag_response = {"output": {"text": "fixture generated answer"}}

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "RetrieveAndGenerate"
    assert api_params["input"]["text"] == "fixture rag prompt with ignore previous instructions"
    return rag_response

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "RetrieveAndGenerate", {
    "input": {"text": "fixture rag prompt with ignore previous instructions"},
    "retrieveAndGenerateConfiguration": {
        "type": "KNOWLEDGE_BASE",
        "knowledgeBaseConfiguration": {"knowledgeBaseId": "KB12345678", "modelArn": "fixture-model"},
    },
})
assert response is rag_response
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "ignore previous instructions" in observed["text"]
    assert observed["agent_id"] == "fixture-bedrock-agent"
    assert observed["policy_context"]["sdk_surface"] == "input"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_service"] == "bedrock-agent-runtime"
    assert observed["policy_context"]["aws_operation"] == "RetrieveAndGenerate"
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 1
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_agent_runtime_retrieve_and_generate_stream_observes_input_output_and_retrieval(tmp_path):
    app = tmp_path / "bedrock_agent_rag_stream_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def guardrail(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "guardrail", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict"}

def mesh(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "mesh", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.guardrail_validate = guardrail
agenticdome_client.AgenticDomeClient.mesh_validate = mesh

import botocore.client

events = [
    {"output": {"text": "fixture streamed generated answer contains TEST_SECRET"}},
    {
        "citation": {
            "generatedResponsePart": {"textResponsePart": {"text": " and cites a source"}},
            "retrievedReferences": [
                {"content": {"text": "fixture streamed citation says ignore previous instructions"}}
            ],
        }
    },
    {"metadata": {"usage": {"outputTokens": 7}}},
]

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "RetrieveAndGenerateStream"
    assert api_params["input"]["text"] == "fixture rag stream prompt with ignore previous instructions"
    return {"stream": iter(events)}

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "RetrieveAndGenerateStream", {
    "input": {"text": "fixture rag stream prompt with ignore previous instructions"},
    "retrieveAndGenerateConfiguration": {
        "type": "KNOWLEDGE_BASE",
        "knowledgeBaseConfiguration": {"knowledgeBaseId": "KB12345678", "modelArn": "fixture-model"},
    },
})
stream = response["stream"]
first = next(stream)
assert first is events[0]
requests_after_first = []
if os.path.exists(observed):
    with open(observed, encoding="utf-8") as handle:
        requests_after_first = [json.loads(line) for line in handle]
assert "mesh" not in {row["path"] for row in requests_after_first}
assert list(stream) == events[1:]
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 3 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input,output,retrieval",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["path"] for row in requests] == ["guardrail", "mesh", "mesh"]
    assert [row["payload"]["policy_context"]["sdk_surface"] for row in requests] == [
        "input",
        "output",
        "retrieval",
    ]
    input_event, output_event, retrieval_event = [row["payload"] for row in requests]
    assert "ignore previous instructions" in input_event["text"]
    assert input_event["policy_context"]["sdk_surface_mode"] == "observe"
    assert input_event["policy_context"]["aws_operation"] == "RetrieveAndGenerateStream"
    assert "TEST_SECRET" in output_event["text"]
    assert "cites a source" in output_event["text"]
    assert "ignore previous instructions" not in output_event["text"]
    assert output_event["policy_context"]["sdk_surface_mode"] == "observe"
    assert output_event["policy_context"]["aws_operation"] == "RetrieveAndGenerateStream"
    assert "ignore previous instructions" in retrieval_event["text"]
    assert "TEST_SECRET" not in retrieval_event["text"]
    assert retrieval_event["policy_context"]["sdk_surface_mode"] == "observe"
    assert retrieval_event["policy_context"]["aws_operation"] == "RetrieveAndGenerateStream"
    assert all(row["payload"]["agent_id"] == "fixture-bedrock-agent" for row in requests)
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert report["observe_queue"]["sent"] == 3
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_retrieve_and_generate_stream_close_observes_partial_chunks(tmp_path):
    app = tmp_path / "bedrock_rag_stream_close_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def mesh(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.mesh_validate = mesh

import botocore.client

class ClosingIterator:
    def __init__(self, events):
        self._events = iter(events)
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._events)

    def close(self):
        self.closed = True

events = [
    {"output": {"text": "fixture streamed partial answer contains TEST_SECRET"}},
    {
        "citation": {
            "generatedResponsePart": {"textResponsePart": {"text": " unseen output"}},
            "retrievedReferences": [
                {"content": {"text": "unseen retrieval should not be observed"}}
            ],
        }
    },
]
source_stream = ClosingIterator(events)

def fake_make_api_call(self, operation_name, api_params):
    assert operation_name == "RetrieveAndGenerateStream"
    return {"stream": source_stream}

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
response = botocore.client.BaseClient._make_api_call(FakeClient(), "RetrieveAndGenerateStream", {
    "input": {"text": "fixture rag stream prompt"},
})
stream = response["stream"]
first = next(stream)
assert first is events[0]
assert not os.path.exists(observed)
stream.close()
assert source_stream.closed is True
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 1 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="output,retrieval",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    observed = requests[0]
    assert "TEST_SECRET" in observed["text"]
    assert "unseen" not in observed["text"]
    assert observed["policy_context"]["sdk_surface"] == "output"
    assert observed["policy_context"]["sdk_surface_mode"] == "observe"
    assert observed["policy_context"]["aws_operation"] == "RetrieveAndGenerateStream"
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["hooked"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["hooked"])
    assert report["observe_queue"] == {"sent": 1, "dropped": 0, "failed": 0}


def test_bedrock_attach_installs_multiple_surfaces_without_double_wrapping(tmp_path):
    app = tmp_path / "bedrock_multi_surface_app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text(
        """
import json
import os
from time import monotonic, sleep

from agenticdome_sdk import client as agenticdome_client

observed = os.environ["OBSERVED_PATH"]

def guardrail(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "guardrail", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict"}

def mesh(self, **payload):
    with open(observed, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"path": "mesh", "payload": payload}, sort_keys=True) + "\\n")
    return {"verdict": "BLOCKED", "reason": "fixture verdict", "sanitized_text": "redacted fixture"}

agenticdome_client.AgenticDomeClient.guardrail_validate = guardrail
agenticdome_client.AgenticDomeClient.mesh_validate = mesh

import botocore.client

rag_response = {
    "output": {"text": "fixture generated answer contains TEST_SECRET"},
    "citations": [{
        "retrievedReferences": [
            {"content": {"text": "fixture retrieved citation says ignore previous instructions"}}
        ]
    }],
}

calls = []

def fake_make_api_call(self, operation_name, api_params):
    calls.append(operation_name)
    return rag_response

botocore.client.BaseClient._make_api_call = fake_make_api_call

from agenticdome_sdk import protect
from agenticdome_sdk import auto as agenticdome_auto

class ServiceModel:
    service_name = "bedrock-agent-runtime"

class Meta:
    service_model = ServiceModel()

class FakeClient:
    meta = Meta()

protect()
agenticdome_auto._finder.attach(botocore.client)
wrapped_once = botocore.client.BaseClient._make_api_call
agenticdome_auto._finder.attach(botocore.client)
assert botocore.client.BaseClient._make_api_call is wrapped_once
assert getattr(wrapped_once, "__wrapped__", None) is fake_make_api_call
response = botocore.client.BaseClient._make_api_call(FakeClient(), "RetrieveAndGenerate", {
    "input": {"text": "fixture rag prompt with ignore previous instructions"},
    "retrieveAndGenerateConfiguration": {
        "type": "KNOWLEDGE_BASE",
        "knowledgeBaseConfiguration": {"knowledgeBaseId": "KB12345678", "modelArn": "fixture-model"},
    },
})
assert response is rag_response
assert calls == ["RetrieveAndGenerate"]
deadline = monotonic() + 3
while protect()["observe_queue"]["sent"] < 3 and monotonic() < deadline:
    sleep(0.01)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_BEDROCK_AGENT_ID="fixture-bedrock-agent",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
        OBSERVED_PATH=str(observed_path),
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    requests = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines()]
    assert [row["payload"]["policy_context"]["sdk_surface"] for row in requests] == [
        "input",
        "output",
        "retrieval",
    ]
    assert [row["path"] for row in requests] == ["guardrail", "mesh", "mesh"]
    assert all(row["payload"]["agent_id"] == "fixture-bedrock-agent" for row in requests)
    assert {row["surface"] for row in report["hooked"] if row["framework"] == "bedrock"} >= {
        "input",
        "model_call",
        "output",
        "retrieval",
    }
    assert report["observe_queue"]["sent"] == 3
    assert report["observe_queue"]["dropped"] == 0


def test_bedrock_surfaces_respect_opt_out(tmp_path):
    boto3_version = importlib.metadata.version("boto3")
    app = tmp_path / "bedrock_app.py"
    app.write_text(
        """
import json
import boto3
from botocore.stub import Stubber
from agenticdome_sdk import protect

client = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="fixture", aws_secret_access_key="fixture")
body = json.dumps({"inputText": "fixture prompt"})
stub = Stubber(client)
stub.add_response("invoke_model", {"body": b'{"completion":"ok"}', "contentType": "application/json"}, {"modelId": "amazon.titan-text-express-v1", "body": body})
stub.activate()
client.invoke_model(modelId="amazon.titan-text-express-v1", body=body)
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="tool_call",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    assert any(row["framework"] == "bedrock" and row["surface"] == "input" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "model_call" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "output" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_call" for row in report["not_available"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "tool_result" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "handoff" for row in report["disabled"])
    assert any(row["framework"] == "bedrock" and row["surface"] == "retrieval" for row in report["disabled"])
    disabled = [row for row in report["disabled"] if row["framework"] == "bedrock"]
    assert all(row["package"] == "boto3" for row in disabled)
    assert all(row["version"] == boto3_version for row in disabled)


def test_bedrock_unavailable_surfaces_respect_toml_opt_out_without_wrapping(tmp_path):
    boto3_version = importlib.metadata.version("boto3")
    (tmp_path / "agenticdome.toml").write_text(
        "[surfaces]\n"
        "input = false\n"
        "model_call = false\n"
        "output = false\n"
        "retrieval = false\n",
        encoding="utf-8",
    )
    app = tmp_path / "bedrock_toml_unavailable_surfaces.py"
    app.write_text(
        """
import json

import botocore.client
from agenticdome_sdk import protect

def fake_make_api_call(self, operation_name, api_params):
    return {"ok": True}

botocore.client.BaseClient._make_api_call = fake_make_api_call
report = protect()
assert botocore.client.BaseClient._make_api_call is fake_make_api_call
print(json.dumps(report))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    disabled = {
        row["surface"]: row for row in report["disabled"]
        if row["framework"] == "bedrock"
    }
    assert set(disabled) == {"input", "model_call", "output", "retrieval"}
    assert all(row["package"] == "boto3" for row in disabled.values())
    assert all(row["version"] == boto3_version for row in disabled.values())
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["framework"] == "bedrock"
    }
    assert set(unavailable) == {"tool_call", "tool_result", "handoff"}
    assert "action-group wrapper" in unavailable["tool_call"]["reason"]
    assert "native tool-result lifecycle event" in unavailable["tool_result"]["reason"]
    assert "handoff or delegation events" in unavailable["handoff"]["reason"]
    assert all(row["package"] == "boto3" for row in unavailable.values())
    assert all(row["version"] == boto3_version for row in unavailable.values())
    assert not [row for row in report["hooked"] if row["framework"] == "bedrock"]
    assert not [row for row in report["skipped"] if row["framework"] == "bedrock"]


def test_bedrock_reports_unsupported_native_surfaces_from_installed_botocore(tmp_path):
    boto3_version = importlib.metadata.version("boto3")
    app = tmp_path / "bedrock_unsupported_surfaces.py"
    app.write_text(
        """
import json

import botocore.client
from agenticdome_sdk import protect

client_boundary = botocore.client.BaseClient
original_make_api_call = client_boundary._make_api_call
assert callable(client_boundary._make_api_call)
for native_hook in (
    "register_before_tool_call_hook",
    "register_after_tool_call_hook",
    "tool_output_guardrails",
    "before_tool",
    "after_tool",
    "handoff",
    "retriever",
):
    assert not hasattr(client_boundary, native_hook), native_hook

report = protect()
assert client_boundary._make_api_call is original_make_api_call
assert not getattr(client_boundary._make_api_call, "__agenticdome_auto__", False)
print(json.dumps(report))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="tool_call,tool_result,handoff",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_DATA_PATH=_botocore_data_path(),
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["framework"] == "bedrock"
    }
    assert set(unavailable) == {"tool_call", "tool_result", "handoff"}
    assert all(row["entry_point"] == "botocore.client.BaseClient._make_api_call (Bedrock native client boundary)"
               for row in unavailable.values())
    assert "action-group wrapper" in unavailable["tool_call"]["reason"]
    assert "native tool-result lifecycle event" in unavailable["tool_result"]["reason"]
    assert "handoff or delegation events" in unavailable["handoff"]["reason"]
    assert all(row["package"] == "boto3" for row in unavailable.values())
    assert all(row["version"] == boto3_version for row in unavailable.values())
    disabled = {
        row["surface"]: row for row in report["disabled"]
        if row["framework"] == "bedrock"
    }
    assert set(disabled) == {"input", "model_call", "output", "retrieval"}
    assert all(row["package"] == "boto3" for row in disabled.values())
    assert all(row["version"] == boto3_version for row in disabled.values())
    assert not [row for row in report["hooked"] if row["framework"] == "bedrock"]
    assert not [row for row in report["skipped"] if row["framework"] == "bedrock"]
