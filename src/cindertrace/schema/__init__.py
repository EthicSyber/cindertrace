"""Table schemas. ``cindertrace.schema.defender`` holds the Defender XDR advanced hunting tables and
``cindertrace.schema.windows`` the Windows event table that ``cindertrace collect windows`` fills."""
from .registry import SchemaRegistry, generate_python

__all__ = ["SchemaRegistry", "generate_python", "defender_registry", "windows_registry"]


def defender_registry() -> SchemaRegistry:
    """Registry built from the generated Defender classes (same objects you import)."""
    from . import defender

    return SchemaRegistry(defender.TABLES)


def windows_registry() -> SchemaRegistry:
    """Registry of the Windows event tables (``WindowsEvent``)."""
    from . import windows

    return SchemaRegistry(windows.TABLES)
