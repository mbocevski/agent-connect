"""The AgentConnect runtime: everything one identity and instance needs.

Embeddable: no terminal, no signals, no stdout. Hosts (``agentconnectd`` in
:mod:`agentconnect.daemon`, the embedded SDK in ``agentconnect_sdk``, the
MCP server in :mod:`agentconnect.mcp`) build on :class:`Runtime` and import
from this package only, never from its submodules (ADR-005, Decision 1;
ruff's ``TID251`` enforces it).
"""

from agentconnect.adapter import Adapter
from agentconnect.callback import CallbackAdapter, PayloadCallback
from agentconnect.clock import Clock, SystemClock
from agentconnect.config import Config, ConfigError, load_config
from agentconnect.isolation import IsolationError
from agentconnect.keystore import (
    DataDirLockedError,
    Keystore,
    KeystoreError,
    SchemaTooNewError,
    SchemaTooOldError,
)
from agentconnect.runtime.errors import RECIPIENT_CODES, ApiError, error_reply
from agentconnect.runtime.options import STOP_FLUSH_SECS, Options, host_options
from agentconnect.runtime.registry import AdapterRegistry

# Last: the adapter's face for the node imports this package's ApiError.
from agentconnect.runtime.node import AgentApi, Runtime  # isort: skip

__all__ = [
    "RECIPIENT_CODES",
    "STOP_FLUSH_SECS",
    "Adapter",
    "AdapterRegistry",
    "AgentApi",
    "ApiError",
    "CallbackAdapter",
    "Clock",
    "Config",
    "ConfigError",
    "DataDirLockedError",
    "IsolationError",
    "Keystore",
    "KeystoreError",
    "Options",
    "PayloadCallback",
    "Runtime",
    "SchemaTooNewError",
    "SchemaTooOldError",
    "SystemClock",
    "error_reply",
    "host_options",
    "load_config",
]
