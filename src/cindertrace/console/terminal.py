"""Colored terminal output and result tables (no third-party dependencies)."""
from __future__ import annotations

import datetime as _dt
import json
import os
import shutil
import sys
from typing import Any, Iterable, Sequence, TextIO

from .color_registry import ColorRegistry


def _color_enabled(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _style_name() -> str:
    return os.environ.get("CINDERTRACE_COLORS", "TrueColor")


class Terminal:
    """``Terminal.write(text, color="Red", bg_color="BgWhite", bold=True)`` as before."""

    _COLORS = ColorRegistry.to_dict(_style_name())

    @staticmethod
    def read(prompt: object = "") -> str:
        """Read a line of input after a prompt."""
        return input(str(prompt))

    @classmethod
    def style(cls, text: str, color: str | None = None, bg_color: str | None = None, bold: bool = False,
              underline: bool = False, dim: bool = False, stream: TextIO | None = None) -> str:
        """Text wrapped in ANSI colour/style codes (plain text when the stream isn't a colour terminal)."""
        if not _color_enabled(stream or sys.stdout):
            return text
        c = cls._COLORS
        prefix = ""
        if color and color in c and not color.lower().startswith("bg"):
            prefix += c[color]
        if bold:
            prefix += c["Bold"]
        if underline:
            prefix += c["Underline"]
        if dim:
            prefix += c["Dim"]
        if bg_color and bg_color in c and bg_color.lower().startswith("bg"):
            prefix += c[bg_color]
        return f"{prefix}{text}{c['Reset']}" if prefix else text

    @classmethod
    def write(cls, *values: object, color: str | None = None, bg_color: str | None = None, bold: bool = False,
              underline: bool = False, dim: bool = False, sep: str = " ", end: str = "\n",
              file: TextIO | None = None) -> None:
        """print() with colours and styles: ``Terminal.write('Done', color='Green', bold=True)``."""
        stream = file or sys.stdout
        text = sep.join(str(v) for v in values)
        stream.write(cls.style(text, color, bg_color, bold, underline, dim, stream) + end)

    @classmethod
    def kql(cls, query: Any, file: TextIO | None = None) -> None:
        """Print a query with light syntax coloring."""
        stream = file or sys.stdout
        text = query.kql() if hasattr(query, "kql") else str(query)
        if not _color_enabled(stream):
            stream.write(text + "\n")
            return
        for line in text.splitlines():
            stripped = line.lstrip()
            pad = line[: len(line) - len(stripped)]
            if stripped.startswith("| "):
                word, _, rest = stripped[2:].partition(" ")
                stream.write(pad + cls.style("| ", "Cyan") + cls.style(word, "Magenta", bold=True) + " " + rest + "\n")
            elif stripped.startswith("let "):
                stream.write(pad + cls.style("let", "Magenta", bold=True) + stripped[3:] + "\n")
            else:
                stream.write(pad + cls.style(stripped, "Blue", bold=True) + "\n")


def format_cell(value: Any) -> str:
    """How a value appears in a table cell.

    None is blank, booleans are true/false, datetimes are UTC ``YYYY-MM-DD HH:MM:SS``, floats keep
    4 significant digits, lists and dicts are compact JSON, newlines show as ``\\n``.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, _dt.datetime):
        if value.tzinfo is not None:
            value = value.astimezone(_dt.timezone.utc)
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, _dt.timedelta):
        return str(value)
    if isinstance(value, float):
        return f"{value:.4g}"
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=str, separators=(",", ":"))
    return str(value).replace("\n", "\\n")


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(1, width - 1)] + "…"


def render_table(columns: Sequence[str], rows: Iterable[Sequence[Any]], *, max_width: int = 40,
                 title: str | None = None, footer: str | None = None, color: bool = False,
                 highlight: dict[int, str] | None = None, total_width: int | None = None) -> str:
    """A box-drawn table. ``highlight`` maps row index -> color name."""
    cells = [[_clip(format_cell(v), max_width) for v in row] for row in rows]
    headers = [_clip(str(c), max_width) for c in columns]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, v in enumerate(row):
            widths[i] = max(widths[i], len(v))
    limit = total_width or shutil.get_terminal_size((160, 20)).columns
    # Shrink the widest columns until the table fits the terminal.
    while sum(widths) + 3 * len(widths) + 1 > limit and max(widths, default=0) > 8:
        j = widths.index(max(widths))
        widths[j] -= 1
    cells = [[_clip(v, widths[i]) for i, v in enumerate(row)] for row in cells]
    headers = [_clip(h, widths[i]) for i, h in enumerate(headers)]

    def paint(text: str, **kw: Any) -> str:
        return Terminal.style(text, stream=_ForceTTY() if color else _NoTTY(), **kw)

    def line(left: str, mid: str, right: str) -> str:
        return paint(left + mid.join("─" * (w + 2) for w in widths) + right, dim=True)

    bar = paint("│", dim=True)
    out = []
    if title:
        out.append(paint(title, bold=True))
    out.append(line("┌", "┬", "┐"))
    out.append(bar + bar.join(" " + paint(h.ljust(widths[i]), color="Cyan", bold=True) + " "
                              for i, h in enumerate(headers)) + bar)
    out.append(line("├", "┼", "┤"))
    for r, row in enumerate(cells):
        tint = (highlight or {}).get(r)
        out.append(bar + bar.join(" " + paint(v.ljust(widths[i]), color=tint) + " " for i, v in enumerate(row)) + bar)
    out.append(line("└", "┴", "┘"))
    if footer:
        out.append(paint(footer, dim=True))
    return "\n".join(out)


class _ForceTTY:
    def isatty(self) -> bool:
        return not os.environ.get("NO_COLOR")


class _NoTTY:
    def isatty(self) -> bool:
        return False
