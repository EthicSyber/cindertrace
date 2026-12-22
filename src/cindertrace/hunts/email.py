"""Email hunts (Defender for Office 365 tables)."""
from __future__ import annotations

from typing import Iterable

from .. import F, col, join, let, project, sort, summarize, take, where
from ..query import Query
from ..schema.defender import (
    DeviceFileEvents, DeviceProcessEvents, EmailAttachmentInfo, EmailEvents, UrlClickEvents,
)
from ._registry import as_list, hunt


@hunt(tables=["EmailAttachmentInfo", "EmailEvents", "DeviceFileEvents", "DeviceProcessEvents"],
      mitre=["T1566.001"], tags=["email", "ioc"], takes=("hashes", "sha256"))
def malicious_hash_spread(hashes: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Follow attachment hashes from delivery to disk to execution.

    Which senders sent them, to whom, what subjects, which devices wrote the file to disk,
    and whether a process with that hash ran.
    """
    A, E, FE, PE = EmailAttachmentInfo, EmailEvents, DeviceFileEvents, DeviceProcessEvents
    bad = let("MaliciousFileHashes", [h.lower() for h in as_list(hashes)])
    return (
        A
        | where(A.Timestamp > F.ago(lookback), A.SHA256.in_ci(bad))
        | join(E | where(E.Timestamp > F.ago(lookback))
                 | project(E.NetworkMessageId, E.Subject, E.SenderIPv4, E.DeliveryLocation, E.DeliveryAction),
               on=A.NetworkMessageId, kind="inner")
        | join(FE | where(FE.Timestamp > F.ago(lookback), FE.SHA256.in_ci(bad))
                  | project(FE.DeviceName.alias("FileDevice"), FE.SHA256, FE.ActionType.alias("FileAction")),
               on=A.SHA256, kind="leftouter")
        | join(PE | where(PE.Timestamp > F.ago(lookback), PE.SHA256.in_ci(bad))
                  | project(PE.DeviceName.alias("ProcessDevice"), PE.SHA256, PE.ProcessCommandLine),
               on=A.SHA256, kind="leftouter")
        | summarize(
            first_seen=F.min(A.Timestamp),
            last_seen=F.max(A.Timestamp),
            recipients=F.make_set(A.RecipientEmailAddress),
            subjects=F.make_set(E.Subject),
            file_names=F.make_set(A.FileName),
            SenderIPs=F.make_set(E.SenderIPv4),
            # leftouter leaves "" where nothing matched; keep those out of the device lists
            devices_with_file=F.make_set_if(col("FileDevice"), F.isnotempty(col("FileDevice"))),
            devices_executed=F.make_set_if(col("ProcessDevice"), F.isnotempty(col("ProcessDevice"))),
            by=[A.SenderFromAddress, A.SHA256],
        )
        | sort(col("FirstSeen"))
    )


@hunt(tables=["EmailEvents", "UrlClickEvents", "EmailAttachmentInfo"], mitre=["T1566"], tags=["email"],
      takes=("senders", "sender"))
def sender_campaign_summary(senders: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Per sender: how many emails, delivered vs blocked, clicks, and attachments.
    """
    E, U, A = EmailEvents, UrlClickEvents, EmailAttachmentInfo
    targets = let("TargetSenders", [s.lower() for s in as_list(senders)])
    clicks = (U | where(U.Timestamp > F.ago(lookback))
                | summarize(click_count=F.count(), by=U.NetworkMessageId))
    files = (A | where(A.Timestamp > F.ago(lookback))
               | project(A.NetworkMessageId, A.FileName, A.SHA256))
    return (
        E
        | where(E.Timestamp > F.ago(lookback), E.SenderFromAddress.in_ci(targets))
        | join(clicks, on=E.NetworkMessageId, kind="leftouter")
        | join(files, on=E.NetworkMessageId, kind="leftouter")
        | summarize(
            email_count=F.dcount(E.NetworkMessageId),
            first_seen=F.min(E.Timestamp),
            last_seen=F.max(E.Timestamp),
            delivered=F.dcountif(E.NetworkMessageId, E.DeliveryAction == "Delivered"),
            blocked=F.dcountif(E.NetworkMessageId, E.DeliveryAction == "Blocked"),
            total_clicks=F.sum(F.coalesce(col("ClickCount"), 0)),
            subjects=F.make_set(E.Subject, 20),
            files_seen=F.make_set(A.FileName),
            file_hashes=F.make_set(A.SHA256),
            by=E.SenderFromAddress,
        )
        | sort(col("EmailCount"))
    )


@hunt(tables=["EmailEvents"], tags=["email", "lookup"], takes=("network_message_id", "message_id"))
def emails_by_message_id(network_message_id: str, lookback: str = "30d", limit: int = 500) -> Query:
    """Every delivery record for one NetworkMessageId."""
    E = EmailEvents
    return E | where(E.Timestamp > F.ago(lookback), E.NetworkMessageId == network_message_id) | take(limit)


@hunt(tables=["EmailEvents"], tags=["email", "lookup"], takes=("sender", "sender"))
def emails_by_sender(sender: str, lookback: str = "30d", limit: int = 1000) -> Query:
    """Recent emails from one sender address (case-insensitive)."""
    E = EmailEvents
    return (E | where(E.Timestamp > F.ago(lookback), E.SenderFromAddress.ieq(sender))
              | project(E.Timestamp, E.RecipientEmailAddress, E.Subject, E.DeliveryAction,
                        E.DeliveryLocation, E.ThreatTypes, E.NetworkMessageId)
              | sort(E.Timestamp) | take(limit))


@hunt(tables=["EmailEvents", "EmailAttachmentInfo"], tags=["email", "lookup"])
def emails_by_internet_message_id(internet_message_id: str, lookback: str = "30d") -> Query:
    """Recipients and attachments for one InternetMessageId (the header Message-ID)."""
    E, A = EmailEvents, EmailAttachmentInfo
    return (E | where(E.Timestamp > F.ago(lookback), E.InternetMessageId == internet_message_id)
              | join(A | project(A.NetworkMessageId, A.FileName, A.SHA256), on=E.NetworkMessageId, kind="leftouter")
              | project(E.Timestamp, E.RecipientEmailAddress, E.DeliveryAction, A.FileName, A.SHA256))
