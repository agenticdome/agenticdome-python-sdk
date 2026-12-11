"""Attach the SDK while preserving the application's existing site hook."""

import importlib.machinery
import os
import sys


def _run_existing_site_hook():
    startup_path = os.path.dirname(os.path.realpath(__file__))
    original_paths = [path for path in sys.path if os.path.realpath(path) != startup_path]
    original = importlib.machinery.PathFinder.find_spec("sitecustomize", original_paths)
    if original is None or original.loader is None:
        return

    module = sys.modules[__name__]
    module.__spec__ = original
    module.__loader__ = original.loader
    module.__file__ = original.origin
    if original.submodule_search_locations is not None:
        module.__path__ = original.submodule_search_locations
    original.loader.exec_module(module)


def _attach_sdk():
    sdk_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    sys.path.insert(0, sdk_root)
    try:
        from agenticdome_sdk import protect

        protect()
    except Exception:
        # Keep startup working even if the SDK cannot install its import hook.
        sys.stderr.write("AgenticDome could not attach its Python startup hook.\n")
    finally:
        sys.path.remove(sdk_root)


_attach_sdk()
_run_existing_site_hook()
