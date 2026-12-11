"""Start a workload without importing the offline inspection CLI."""

import sys


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    path = "."
    workload = args
    if len(args) >= 4 and args[0] == "--path":
        path, workload = args[1], args[2:]
    elif len(args) >= 3 and args[0].startswith("--path="):
        path, workload = args[0].split("=", 1)[1], args[1:]

    if workload[:2] == ["run", "--"]:
        from pathlib import Path
        from ._launch import launch_python

        root = Path(path).resolve()
        if not root.is_dir():
            raise SystemExit(f"Project directory does not exist: {root}")
        return launch_python(root, workload[2:])

    from .onboarding_cli import main as onboarding_main

    return onboarding_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
