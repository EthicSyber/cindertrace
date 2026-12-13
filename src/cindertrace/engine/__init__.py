"""Engines run a Query and return a ResultSet.

* ``LabEngine``          in-process, against a LabStore (no network)
* ``DefenderEngine``     Microsoft Defender XDR advanced hunting via Microsoft Graph
* ``LogAnalyticsEngine`` Microsoft Sentinel / Log Analytics workspaces
* ``KustoEngine``        Azure Data Explorer clusters (or the free personal cluster)

The cloud engines talk to their REST APIs with the standard library only (no extra packages);
they are imported on first use.
"""
from .base import Engine
from .local import LabEngine

__all__ = ["Engine", "LabEngine", "DefenderEngine", "LogAnalyticsEngine", "KustoEngine"]


def __getattr__(name: str):
    if name == "DefenderEngine":
        from .defender import DefenderEngine

        return DefenderEngine
    if name == "LogAnalyticsEngine":
        from .azure import LogAnalyticsEngine

        return LogAnalyticsEngine
    if name == "KustoEngine":
        from .azure import KustoEngine

        return KustoEngine
    raise AttributeError(name)
