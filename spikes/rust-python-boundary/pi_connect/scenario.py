"""Loads pi-connect's scenario module from its unchanged copy
(``upstream/pi_connect_scenario.py.orig``, see ORIGIN.md) as
``pi_connect_scenario``."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

NAME = "pi_connect_scenario"
PATH = Path(__file__).parent / "upstream" / "pi_connect_scenario.py.orig"


def load() -> ModuleType:
    if NAME in sys.modules:
        return sys.modules[NAME]
    loader = importlib.machinery.SourceFileLoader(NAME, str(PATH))
    spec = importlib.util.spec_from_loader(NAME, loader)
    if spec is None:
        raise ImportError(NAME)
    module = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = module
    loader.exec_module(module)
    return module
