"""Hand off a workload command to the operating system with the SDK preloaded."""

import os
import sys
from pathlib import Path
from typing import Sequence

from ._hook_status import launch_environment


def launch_python(root: Path, command: Sequence[str]) -> int:
    args = list(command)
    if args and args[0] == "--":
        args.pop(0)
    if not args:
        sys.stderr.write("Pass your workload command after agenticdome run --.\n")
        return 2

    env = os.environ.copy()
    env.update(launch_environment(root))
    # exec preserves the launcher PID. A Gunicorn child has a different PID.
    if Path(args[0]).name == "gunicorn" or (
        Path(args[0]).name.startswith("python") and args[1:3] == ["-m", "gunicorn"]
    ):
        env["AGENTICDOME_GUNICORN_MASTER_PID"] = str(os.getpid())
    startup = str(Path(__file__).resolve().with_name("_startup"))
    pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join([startup, pythonpath] if pythonpath else [startup])
    if Path(args[0]).name.lower() in {"node", "nodejs", "npx", "npm", "tsx", "node.exe", "npx.cmd", "npm.cmd"}:
        node_cli = next((
            directory / "node_modules" / "agenticdome-sdk" / "cli.mjs"
            for directory in (root, *root.parents)
            if (directory / "node_modules" / "agenticdome-sdk" / "cli.mjs").is_file()
        ), None)
        if node_cli is not None:
            args = ["node", str(node_cli), "run", "--", *args]
        else:
            sys.stderr.write("The TypeScript SDK preload is unavailable for this project. The command will start with its existing configuration.\n")

    # Replacing the launcher preserves the command's exit code and signal
    # handling. Python processes started by the command inherit the hook.
    os.chdir(root)
    try:
        os.execvpe(args[0], args, env)
    except FileNotFoundError:
        sys.stderr.write("AgenticDome could not find the workload command.\n")
        return 127
    except OSError:
        sys.stderr.write("AgenticDome could not start the workload command.\n")
        return 126
