"""Who reached a site or an address."""
from __future__ import annotations

import ipaddress
from typing import Iterable

from .. import F, col, extend, lit, project, sort, summarize, union, where
from ..query import Query
from ..schema.defender import DeviceNetworkEvents, UrlClickEvents
from ._match import any_of, filled_set, first_filled, texts
from ._registry import hunt


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@hunt(tables=["DeviceNetworkEvents", "UrlClickEvents"], mitre=["T1204.001", "T1071.001"],
      tags=["endpoint", "email", "network", "ioc"], takes=("sites", "ip"))
def who_visited(sites: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Everyone whose device connected to a site or IP address, or who clicked a link to it, one row per person.

    ``sites`` is a domain, part of a URL or an IP address (or a list). A domain matches whole words, so
    ``evil.com`` finds ``www.evil.com`` but not ``notevil.com``. ``SeenIn`` says ``device`` or ``click``;
    ``Outcomes`` shows whether it was allowed, blocked or failed.
    """
    wanted = texts(sites, "a domain, part of a URL or an IP address")
    ips = [w for w in wanted if _is_ip(w)]
    N, U = DeviceNetworkEvents, UrlClickEvents
    # links can point straight at an address, so clicks are matched on every value
    connections = (N | where(N.Timestamp > F.ago(lookback),
                             any_of(([N.RemoteIP.in_(ips)] if ips else []) + [N.RemoteUrl.has(w) for w in wanted]))
                     | project(N.Timestamp,
                               F.tolower(first_filled(N.InitiatingProcessAccountUpn,
                                                      N.InitiatingProcessAccountName)).alias("Person"),
                               first_filled(N.RemoteUrl, N.RemoteIP).alias("Site"), N.RemoteIP, N.DeviceName,
                               N.InitiatingProcessFileName.alias("Program"), N.ActionType)
                     | extend(source="device"))
    clicks = (U | where(U.Timestamp > F.ago(lookback), any_of([U.Url.has(w) for w in wanted]))
                | project(U.Timestamp, F.tolower(U.AccountUpn).alias("Person"), U.Url.alias("Site"), U.ActionType)
                | extend(lit("").alias("RemoteIP"), source="click", device_name="", program=""))
    return (union(connections, clicks, isfuzzy=True)
            | summarize(seen_in=F.make_set(col("Source")), first_seen=F.min(col("Timestamp")),
                        last_seen=F.max(col("Timestamp")), events=F.count(), outcomes=filled_set(col("ActionType")),
                        devices=filled_set(col("DeviceName")), programs=filled_set(col("Program")),
                        sites=filled_set(col("Site")), addresses=filled_set(col("RemoteIP")), by=col("Person"))
            | sort(col("FirstSeen").asc()))
