"""The ``Syslog`` table, in the shape Microsoft uses for it in Azure Monitor and Microsoft Sentinel, so a
hunt written against collected log entries reads the same in a workspace.

``cindertrace collect linux`` fills it from the journal or syslog text files, and ``cindertrace collect
macos`` from the unified log. Columns that only exist in a workspace (``TenantId``, ``MG``, ``_ResourceId``
and the other ``_``-prefixed ones) are left out, like the other workspace-only columns in this package.
"""
from ..table import Column, Table


class Syslog(Table):
    """Log entries from Linux and macOS computers: one row per entry."""
    __tablename__ = 'Syslog'
    __description__ = 'Log entries from Linux and macOS computers, one row per entry.'
    TimeGenerated = Column('datetime', 'When the entry was logged (UTC).')
    Computer = Column('string', 'The computer the entry was collected from.')
    EventTime = Column('datetime', 'When the program says it wrote the entry (UTC); the same as TimeGenerated '
                                   'when it doesn\'t say.')
    Facility = Column('string', 'The syslog facility, such as auth, authpriv, daemon or kern. On macOS, the '
                                'subsystem, such as com.apple.xpc.launchd. Empty for syslog text files.')
    HostIP = Column('string', 'The address of the host that sent the entry; empty for local collection.')
    HostName = Column('string', 'The host name the entry carries.')
    ProcessID = Column('int', 'The process that logged the entry.')
    ProcessName = Column('string', 'The program that logged the entry: its syslog identifier (such as sshd), '
                                   'else its command name.')
    SeverityLevel = Column('string', 'emerg, alert, crit, err, warning, notice, info or debug. Empty for '
                                     'syslog text files.')
    SourceSystem = Column('string', 'Linux or macOS.')
    SyslogMessage = Column('string', 'The text of the entry.')
    CollectorHostName = Column('string', 'The computer that collected the entry.')
    Type = Column('string', 'The table name, Syslog.')


TABLES = [Syslog]
