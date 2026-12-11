"""Exceptions raised by cindertrace."""
from __future__ import annotations


class KqlError(Exception):
    """Base class for every cindertrace error."""


class KqlValueError(KqlError, ValueError):
    """A value can't be rendered or doesn't fit where it was used."""


class KqlLengthMismatchError(KqlValueError):
    """Raised when columns and arguments don't line up."""

    def __init__(self, columns: int, arguments: int):
        super().__init__(
            f"Length mismatch: expected {columns} value(s) but got {arguments}."
        )


class KqlUnevenArgumentError(KqlValueError):
    """Raised when arguments must come in pairs but an odd number was passed."""

    def __init__(self, arguments_passed: int):
        super().__init__(
            f"Received {arguments_passed} argument(s); arguments must be passed in pairs."
        )


class KqlSchemaError(KqlError):
    """A query refers to a column or table that the schema doesn't have."""


class LabUnsupportedError(KqlError, NotImplementedError):
    """The local lab engine doesn't implement this operator or function yet."""


class EngineError(KqlError):
    """A remote engine (Defender, Log Analytics, ADX) rejected or failed a query."""


