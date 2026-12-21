"""Collecting host logs on demand into a local lab store, so the same pipe-style KQL hunts run over them.

Nothing is installed on the host and collectors only read. ``cindertrace.collect.windows`` reads Windows
event logs on this computer into ``WindowsEvent`` (``cindertrace collect windows`` on the command line).
"""
from .windows import (
    ChannelResult, CollectRequest, CollectResult, collect_windows, event_to_row, parse_since, read_output_file,
    store_events,
)

__all__ = ["collect_windows", "CollectRequest", "CollectResult", "ChannelResult", "parse_since",
           "read_output_file", "store_events", "event_to_row"]
