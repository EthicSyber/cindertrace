"""Table schemas. ``cindertrace.schema.defender`` holds the Defender XDR advanced hunting tables."""
from .registry import SchemaRegistry, generate_python

__all__ = ["SchemaRegistry", "generate_python", "defender_registry"]


def defender_registry() -> SchemaRegistry:
    """Registry built from the generated Defender classes (same objects you import)."""
    from . import defender

    return SchemaRegistry(defender.TABLES)
