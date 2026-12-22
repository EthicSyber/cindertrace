"""Mailbox hunts over the Exchange audit events in CloudAppEvents."""
from __future__ import annotations

from typing import Any, Iterable

from .. import F, col, extend, mv_apply, project, sort, summarize, where
from ..query import Query
from ..schema.defender import CloudAppEvents
from ._match import any_of, first_filled
from ._registry import as_list, hunt

RULE_ACTIONS = ["New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Remove-InboxRule", "UpdateInboxRules"]


def _raw(key: str) -> Any:
    return F.tostring(CloudAppEvents.RawEventData[key])


def _rules(actions: list[str], lookback: str, *conditions: Any) -> Query:
    """Inbox rule events with the rule's name and settings pulled out of the audit record.

    Outlook on the web and PowerShell record a rule as ``Parameters``; Outlook on the desktop records
    ``UpdateInboxRules`` with ``OperationProperties``. Both are lists of Name/Value pairs.
    """
    C = CloudAppEvents
    pair = col("Pair")

    def setting(key: str) -> Any:
        return F.tostring(col("Settings")[key])

    return (C
            | where(C.Timestamp > F.ago(lookback), C.ActionType.in_(actions), *conditions)
            | extend(pairs=F.iff(C.ActionType == "UpdateInboxRules", C.RawEventData["OperationProperties"],
                                 C.RawEventData["Parameters"]))
            | mv_apply(pair=col("Pairs"), on=[
                summarize(settings=F.make_bag(F.bag_pack(F.tostring(pair["Name"]), pair["Value"])))])
            | extend(rule_name=first_filled(setting("RuleName"), setting("Name"), setting("Identity")),
                     operation=first_filled(setting("RuleOperation"), C.ActionType))
            | project(C.Timestamp, _raw("UserId").alias("Account"),
                      first_filled(_raw("MailboxOwnerUPN"), setting("Mailbox"), _raw("UserId")).alias("Mailbox"),
                      col("RuleName"), F.strlen(col("RuleName")).alias("NameLength"), col("Operation"),
                      C.IPAddress, C.CountryCode, col("Settings")))


@hunt(tables=["CloudAppEvents"], mitre=["T1564.008", "T1114.003"], tags=["email", "mailbox", "cloud"])
def short_inbox_rules(shorter_than: int = 5, lookback: str = "7d") -> Query:
    """Inbox rules created recently whose name is shorter than ``shorter_than`` characters.

    Names such as ``.`` or ``..`` are easy to miss in a rule list. ``Settings`` shows what each rule does.
    A rule whose audit record holds no name is listed too, with length 0.
    """
    return (_rules(["New-InboxRule", "UpdateInboxRules"], lookback)
            | where(col("Operation").in_("New-InboxRule", "AddMailboxRule"), col("NameLength") < int(shorter_than))
            | sort(col("Timestamp")))


@hunt(tables=["CloudAppEvents"], mitre=["T1564.008", "T1114.003"], tags=["email", "mailbox", "cloud"],
      takes=("users", "upn"))
def inbox_rules(users: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Every inbox rule these users created, changed or removed, whatever its name."""
    wanted = as_list(users)
    return (_rules(RULE_ACTIONS, lookback, _raw("UserId").in_ci(wanted) | _raw("MailboxOwnerUPN").in_ci(wanted))
            | sort(col("Timestamp")))


@hunt(tables=["CloudAppEvents"], mitre=["T1114.002"], tags=["mailbox", "cloud"], takes=("users", "upn"))
def mailbox_activity(users: Iterable[str] | str, lookback: str = "30d") -> Query:
    """What these users' accounts did in cloud apps: one row per user, action and IP address."""
    C = CloudAppEvents
    return (C | where(C.Timestamp > F.ago(lookback), _raw("UserId").in_ci(as_list(users)))
              | summarize(events=F.count(), first_seen=F.min(C.Timestamp), last_seen=F.max(C.Timestamp),
                          by=[_raw("UserId").alias("Account"), C.ActionType, C.IPAddress, C.CountryCode])
              | sort(col("LastSeen")))


FORWARDING = ["ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "ForwardingSmtpAddress", "ForwardingAddress"]


@hunt(tables=["CloudAppEvents"], mitre=["T1114.003"], tags=["email", "mailbox", "cloud"])
def mail_forwarding(lookback: str = "30d") -> Query:
    """Mailboxes set to send their mail elsewhere, by an inbox rule or a mailbox setting.

    ``ForwardsTo`` is the destination as Exchange recorded it, inside or outside your organisation. For a
    rule made in desktop Outlook it is the rule's whole action text. Turning forwarding off isn't listed.
    """
    targets = [F.tostring(col("Settings")[key]) for key in FORWARDING]
    desktop = F.tostring(col("Settings")["RuleActions"])
    is_setting = col("Operation") == "Set-Mailbox"
    return (_rules(["New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox"], lookback)
            | where(any_of([F.isnotempty(t) for t in targets]
                           + [desktop.contains("Forward"), desktop.contains("Redirect")]),
                    col("Operation") != "RemoveMailboxRule")
            | project(col("Timestamp"), col("Account"),
                      F.iff(is_setting, first_filled(F.tostring(col("Settings")["Identity"]), col("Mailbox")),
                            col("Mailbox")).alias("Mailbox"),
                      first_filled(*targets, desktop).alias("ForwardsTo"), col("Operation"),
                      F.iff(is_setting, "", col("RuleName")).alias("RuleName"), col("IPAddress"),
                      col("CountryCode"), col("Settings"))
            | sort(col("Timestamp")))
