"""A library of parameterized hunts.

Each hunt is a plain function that returns a Query, so you can render it, validate it,
run it in the lab, or run it in your tenant::

    from cindertrace import hunts
    q = hunts.malicious_hash_spread(["<sha256>", "<sha256>"], lookback="14d")
    print(q.kql())

``hunts.catalog()`` lists them (the CLI uses it too).
"""
from __future__ import annotations

from ._registry import Hunt, catalog, get, hunt
from .email import (
    emails_by_internet_message_id, emails_by_message_id, emails_by_sender, malicious_hash_spread,
    sender_campaign_summary,
)
from .endpoint import (
    encoded_powershell, file_execution, file_on_disk, file_origin, office_spawning_shell,
)
from .identity import (
    bruteforce, conditional_access_blocks, last_logon_devices, logon_burst, logons_after_malware_email,
)

__all__ = [
    "Hunt", "catalog", "get", "hunt",
    "malicious_hash_spread", "sender_campaign_summary", "emails_by_message_id", "emails_by_sender",
    "emails_by_internet_message_id", "file_on_disk", "file_origin", "file_execution",
    "office_spawning_shell", "encoded_powershell", "last_logon_devices", "conditional_access_blocks",
    "bruteforce", "logons_after_malware_email", "logon_burst",
]
