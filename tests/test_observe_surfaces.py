import json
from importlib.metadata import version
from threading import Event

import pytest

from agenticdome_sdk._observe_surfaces import ObserveQueue
from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification
from test_auto import _launch


def test_observe_queue_overflow_keeps_newest_and_counts_failures():
    started = Event()
    release = Event()
    delivered = []
    queue = ObserveQueue(capacity=2)

    def evaluate(value):
        if value == 0:
            started.set()
            assert release.wait(3)
        if value == 2:
            raise RuntimeError("offline fixture")
        delivered.append(value)

    try:
        queue.submit(evaluate, 0)
        assert started.wait(3)
        for value in (1, 2, 3):
            queue.submit(evaluate, value)
        assert queue.counters() == {"sent": 0, "dropped": 1, "failed": 0}
    finally:
        release.set()
        queue.close(timeout=3)

    assert delivered == [0, 3]
    assert queue.counters() == {"sent": 2, "dropped": 1, "failed": 1}


@pytest.mark.parametrize(("surfaces", "outage"), [("tool_result", False), ("tool_result", True), ("tool_call", False)])
def test_crewai_native_tool_result_is_observed_without_waiting_or_mutating(tmp_path, surfaces, outage):
    pytest.importorskip("crewai.hooks.tool_hooks")
    bounds = FRAMEWORK_HOOK_CATALOG["crewai"]["packages"]["crewai"]
    if version_satisfies_certification(version("crewai"), bounds) is not True:
        pytest.skip("Installed CrewAI is outside the SDK hook catalogue range")
    app = tmp_path / "app.py"
    observed_path = tmp_path / "observed.jsonl"
    app.write_text('''import json
import os
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace

from agenticdome_sdk import client as agenticdome_client
from agenticdome_sdk import protect
from crewai.hooks.tool_hooks import ToolCallHookContext, run_after_tool_call_hooks

ready = Path(__file__).with_name("returned")
observed = Path(os.environ["OBSERVED_PATH"])

def record(self, **payload):
    if os.environ["FIXTURE_RUNTIME_OUTAGE"] == "1":
        raise agenticdome_client.AgenticDomeHTTPError(503, "fixture outage")
    deadline = monotonic() + 2
    while not ready.exists() and monotonic() < deadline:
        sleep(0.01)
    with observed.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"payload": payload, "returned": ready.exists()}, sort_keys=True) + "\\n")
    return {"verdict":"BLOCKED","sanitized_text":"fixture replacement"}

agenticdome_client.AgenticDomeClient.mesh_validate = record

original = "Fixture with test-only text"
ctx = ToolCallHookContext(tool_name="fixture", tool_input={}, tool=object(), tool_result=original,
                          agent=SimpleNamespace(id="fixture-agent"), task=SimpleNamespace(id="fixture-session"))
run_after_tool_call_hooks(ctx)
assert ctx.tool_result == original
ready.touch()
if os.environ["AGENTICDOME_SURFACES"] == "tool_result":
    field = "failed" if os.environ["FIXTURE_RUNTIME_OUTAGE"] == "1" else "sent"
    deadline = monotonic() + 3
    while protect()["observe_queue"][field] < 1 and monotonic() < deadline:
        sleep(0.01)
    assert protect()["observe_queue"][field] == 1
print(json.dumps(protect()), flush=True)
os._exit(0)
''')
    completed = _launch(app, tmp_path, AGENTICDOME_MODE="local_sim", AGENTICDOME_TENANT_ID="fixture-only",
                        AGENTICDOME_EVIDENCE_ENABLED="false", AGENTICDOME_SURFACES=surfaces,
                        FIXTURE_RUNTIME_OUTAGE="1" if outage else "0", OBSERVED_PATH=str(observed_path),
                        XDG_DATA_HOME=str(tmp_path / ".local-share"))

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    crew = lambda row: row["framework"] == "crewai" and row["surface"] == "tool_result"
    if surfaces == "tool_result":
        if outage:
            assert not observed_path.exists()
        else:
            [line] = observed_path.read_text(encoding="utf-8").splitlines()
            recorded = json.loads(line)
            request = recorded["payload"]
            assert recorded["returned"] is True
            assert request["text"] == "Fixture with test-only text"
            assert request["agent_id"] == "fixture-agent"
            assert request["session_id"] == "fixture-session"
            assert request["policy_context"]["sdk_surface"] == "tool_result"
        assert any(crew(row) and row["mode"] == "observe" for row in report["hooked"])
        assert "automatic tool checks are disabled" in completed.stderr
    else:
        assert not observed_path.exists()
        assert any(crew(row) for row in report["disabled"])
