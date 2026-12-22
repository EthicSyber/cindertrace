"""A library of parameterized hunts.

Each hunt is a plain function that returns a Query, so you can render it, validate it,
run it in the lab, or run it in your tenant::

    from cindertrace import hunts
    q = hunts.malicious_hash_spread(["<sha256>", "<sha256>"], lookback="14d")
    print(q.kql())

``hunts.catalog()`` lists them (the CLI uses it too).

A result leads to the next hunt: ``rs.pivots()`` lists where its values can go, and
``rs.pivot("inbox_rules")`` builds that hunt with the values filled in.
"""
from __future__ import annotations

from ._registry import Hunt, catalog, get, hunt
from ._pivot import PIVOT_COLUMNS, Pivot, pivot, pivots
from .attachment import who_had_attachment
from .email import (
    emails_by_internet_message_id, emails_by_message_id, emails_by_sender, malicious_hash_spread,
    sender_campaign_summary,
)
from .endpoint import (
    device_timeline, encoded_powershell, file_execution, file_on_disk, file_origin, office_spawning_shell,
    who_ran,
)
from .identity import (
    accounts_from_ip, bruteforce, conditional_access_blocks, last_logon_devices, logon_burst,
    logon_triage, logons_after_malware_email, many_countries, password_spray, sign_ins_by_user,
)
from .mailbox import inbox_rules, mail_forwarding, mailbox_activity, short_inbox_rules
from .network import who_visited

__all__ = [
    "Hunt", "catalog", "get", "hunt", "PIVOT_COLUMNS", "Pivot", "pivot", "pivots",
    "who_had_attachment", "short_inbox_rules", "inbox_rules", "mailbox_activity", "sign_ins_by_user",
    "accounts_from_ip", "who_visited", "who_ran", "device_timeline", "mail_forwarding", "logon_triage",
    "password_spray", "many_countries",
    "malicious_hash_spread", "sender_campaign_summary", "emails_by_message_id", "emails_by_sender",
    "emails_by_internet_message_id", "file_on_disk", "file_origin", "file_execution",
    "office_spawning_shell", "encoded_powershell", "last_logon_devices", "conditional_access_blocks",
    "bruteforce", "logons_after_malware_email", "logon_burst",
]
