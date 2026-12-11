import os
import subprocess
import sys

import pytest

from test_auto import SDK_ROOT


@pytest.mark.parametrize("path_format", ["separate", "combined"])
def test_console_run_uses_the_requested_directory_and_preserves_exit_status(tmp_path, path_format):
    path_arguments = ["--path", str(tmp_path)] if path_format == "separate" else [f"--path={tmp_path}"]
    command = [sys.executable, "-m", "agenticdome_sdk._command", *path_arguments, "run", "--", sys.executable,
               "-c", "import sys; from pathlib import Path; print(Path.cwd()); sys.exit(23)"]
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}
    env.update(PYTHONPATH=str(SDK_ROOT), AGENTICDOME_MODE="local_sim", XDG_CACHE_HOME=str(tmp_path / "cache"))
    done = subprocess.run(command, env=env, text=True, capture_output=True, timeout=10)
    assert done.returncode == 23, done.stderr
    assert done.stdout.strip() == str(tmp_path)


def test_public_sdk_exports_resolve_lazily_to_the_same_objects():
    from agenticdome_sdk import AgenticDomeClient, ExecutionSpy, guarded_tool_executor, tool
    from agenticdome_sdk import action_path_proof, client

    assert AgenticDomeClient is client.AgenticDomeClient
    assert ExecutionSpy is action_path_proof.ExecutionSpy
    assert tool is guarded_tool_executor


def test_short_agenticdome_alias_exports_protect_and_tool():
    import agenticdome
    import agenticdome_sdk

    assert agenticdome.protect is agenticdome_sdk.protect
    assert agenticdome.tool is agenticdome_sdk.guarded_tool_executor
    assert "protect" in agenticdome.__all__
    assert "tool" in agenticdome.__all__
