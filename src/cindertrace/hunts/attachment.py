"""Who had an attachment, from the mail tables and from devices."""
from __future__ import annotations

import re
from typing import Iterable

from .. import F, col, extend, join, project, sort, summarize, union, where
from ..errors import QueryBuildError
from ..query import Query
from ..schema.defender import DeviceFileEvents, EmailAttachmentInfo, EmailEvents
from ._registry import as_list, hunt

_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


@hunt(tables=["EmailAttachmentInfo", "EmailEvents", "DeviceFileEvents"], mitre=["T1566.001"],
      tags=["email", "endpoint", "file"], takes=("attachment", "sha256"))
def who_had_attachment(attachment: Iterable[str] | str, partial: bool = False, sources: str = "email,device",
                       lookback: str = "30d") -> Query:
    """Everyone who was sent an attachment or had the file on a device, one row per person.

    ``attachment`` is a file name or a SHA256 (or a list mixing both). ``partial=True`` also matches
    names that contain the text. ``SeenIn`` says how each person had it: ``email``, ``device`` or both.
    ``Delivery`` shows whether the mail was delivered or blocked. Without the email tables, use
    ``sources="device"``. The device side matches the file wherever it came from, so a very common
    name finds unrelated copies; a SHA256 doesn't.
    """
    wanted = [attachment] if isinstance(attachment, str) else list(attachment)  # file names can hold commas
    wanted = [w.strip() for w in wanted if w.strip()]
    if not wanted:
        raise QueryBuildError("who_had_attachment needs a file name or a SHA256.")
    chosen = as_list(sources)
    if not chosen or set(chosen) - {"email", "device"}:
        raise QueryBuildError(f"sources must be email, device or both, got {sources!r}.")
    hashes = [w.lower() for w in wanted if _SHA256.fullmatch(w)]
    names = [w for w in wanted if not _SHA256.fullmatch(w)]

    def matches(table):
        tests = [table.SHA256.in_ci(hashes)] if hashes else []
        if names:
            tests += [table.FileName.contains(n) for n in names] if partial else [table.FileName.in_ci(names)]
        found = tests[0]
        for test in tests[1:]:
            found = found | test
        return found

    A, E, FE = EmailAttachmentInfo, EmailEvents, DeviceFileEvents
    legs = []
    if "email" in chosen:
        legs.append(
            A | where(A.Timestamp > F.ago(lookback), matches(A))
              | join(E | where(E.Timestamp > F.ago(lookback))
                       | project(E.NetworkMessageId, E.RecipientEmailAddress, E.Subject, E.DeliveryAction),
                     on=[A.NetworkMessageId, A.RecipientEmailAddress], kind="leftouter")
              | project(A.Timestamp, A.RecipientEmailAddress.tolower().alias("Person"), A.FileName, A.SHA256,
                        A.SenderFromAddress, E.Subject, E.DeliveryAction)
              | extend(source="email", device_name=""))
    if "device" in chosen:
        legs.append(
            FE | where(FE.Timestamp > F.ago(lookback), matches(FE))
               | project(FE.Timestamp,
                         F.tolower(F.iff(F.isnotempty(FE.InitiatingProcessAccountUpn), FE.InitiatingProcessAccountUpn,
                                         FE.InitiatingProcessAccountName)).alias("Person"),
                         FE.FileName, FE.SHA256, FE.DeviceName)
               | extend(source="device", sender_from_address="", subject="", delivery_action=""))
    rows = union(*legs, isfuzzy=True) if len(legs) > 1 else legs[0]

    def values(name):
        return F.make_set_if(col(name), F.isnotempty(col(name)), 50)

    return (rows
            | summarize(seen_in=F.make_set(col("Source")), first_seen=F.min(col("Timestamp")),
                        last_seen=F.max(col("Timestamp")), devices=values("DeviceName"), delivery=values("DeliveryAction"),
                        file_names=values("FileName"), senders=values("SenderFromAddress"), subjects=values("Subject"),
                        hashes=values("SHA256"), by=col("Person"))
            | sort(col("FirstSeen").asc()))
