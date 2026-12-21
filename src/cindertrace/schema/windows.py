"""Windows event tables, in the shape Microsoft uses for the ``WindowsEvent`` table in Azure Monitor and
Microsoft Sentinel, so a hunt written against collected events reads the same in a workspace.

``cindertrace collect windows`` fills ``WindowsEvent`` in a local lab store. Columns that only exist in
a workspace (``TenantId``, ``ManagementGroupName``, ``EventOriginId`` and the ``_``-prefixed ones) are
left out, like the other workspace-only columns in this package.
"""
from ..table import Column, Table


class WindowsEvent(Table):
    """Windows event log records: one row per event, with the event's data fields in ``EventData``."""
    __tablename__ = 'WindowsEvent'
    __description__ = "Windows event log records, one row per event, with the event's data in EventData."
    TimeGenerated = Column('datetime', 'When the event was created on the computer (UTC).')
    Computer = Column('string', 'The computer that logged the event.')
    Channel = Column('string', 'The channel the event was logged to, such as Security or System.')
    Provider = Column('string', 'The provider that logged the event.')
    EventID = Column('int', "The provider's identifier for the event.")
    Version = Column('int', "The version of the event's definition.")
    EventLevel = Column('int', 'The severity level: 1 critical, 2 error, 3 warning, 4 information, 5 verbose.')
    EventLevelName = Column('string', 'The level as Windows names it.')
    Task = Column('int', 'The task defined in the event.')
    Opcode = Column('string', 'The opcode defined in the event.')
    Keywords = Column('string', 'The keywords bitmask, as hexadecimal text.')
    EventRecordId = Column('string', 'The record number the channel gave the event.')
    Correlation = Column('string', 'The activity ID that groups related events, when the event has one.')
    SystemProcessId = Column('int', 'The process that logged the event.')
    SystemThreadId = Column('int', 'The thread that logged the event.')
    SystemUserId = Column('string', 'The security ID of the account the event is about, when it has one.')
    EventData = Column('dynamic', "The event's data fields by name (EventData.TargetUserName), all as text.")
    RawEventData = Column('string', "The event's XML when it couldn't be read into EventData; empty otherwise.")
    Type = Column('string', 'The table name, WindowsEvent.')


TABLES = [WindowsEvent]
