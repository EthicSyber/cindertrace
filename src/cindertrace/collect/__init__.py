"""Collecting host logs on demand into a local lab store, so the same pipe-style KQL hunts run over them.

Nothing is installed on the host and collectors only read. ``cindertrace.collect.windows`` reads Windows
event logs on this computer into ``WindowsEvent`` (``cindertrace collect windows`` on the command line), or another computer's with
``--computer``;
``cindertrace.collect.unix`` reads a Linux or macOS computer's logs into ``Syslog`` and its running
processes into ``DeviceProcessEvents`` (``cindertrace collect linux`` and ``collect macos``).
"""
from .unix import (
    SourceResult, UnixCollectRequest, UnixCollectResult, collect_linux, collect_macos, store_rows,
)
from .windows import (
    ChannelResult, CollectRequest, CollectResult, RemoteTarget, collect_windows, event_to_row, parse_since, read_output_file,
    store_events,
)

__all__ = ["collect_windows", "CollectRequest", "CollectResult", "ChannelResult", "RemoteTarget", "parse_since",
           "read_output_file", "store_events", "event_to_row", "collect_linux", "collect_macos",
           "UnixCollectRequest", "UnixCollectResult", "SourceResult", "store_rows"]
