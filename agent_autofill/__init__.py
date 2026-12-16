# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Agent Autofill: local-first personal information broker for agent clients."""

from __future__ import annotations

from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .imap_adapter import IMAPEmailAdapter
    from .local import LocalConnection, connect_service
    from .messages_adapter import MacMessagesAdapter
    from .service import AuthorizationError, Broker, BrokerError, CredentialUseError

try:
    __version__ = version("agent-autofill")
except PackageNotFoundError:
    __version__ = "uninstalled"

ATTRIBUTION = "Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AuthorizationError": (".service", "AuthorizationError"),
    "Broker": (".service", "Broker"),
    "BrokerError": (".service", "BrokerError"),
    "CredentialUseError": (".service", "CredentialUseError"),
    "IMAPEmailAdapter": (".imap_adapter", "IMAPEmailAdapter"),
    "LocalConnection": (".local", "LocalConnection"),
    "MacMessagesAdapter": (".messages_adapter", "MacMessagesAdapter"),
    "connect_service": (".local", "connect_service"),
}

__all__ = [
    "ATTRIBUTION",
    "AuthorizationError",
    "Broker",
    "BrokerError",
    "CredentialUseError",
    "IMAPEmailAdapter",
    "LocalConnection",
    "MacMessagesAdapter",
    "connect_service",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value
