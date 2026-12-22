from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from typing import Any, Callable

_CATALOG: dict[str, "Hunt"] = {}


@dataclass
class Hunt:
    name: str
    func: Callable[..., Any]
    description: str
    tables: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    takes: tuple[str, str] | None = None

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.func(*args, **kwargs)

    @property
    def params(self) -> dict[str, inspect.Parameter]:
        """The hunt's parameters (name -> inspect.Parameter)."""
        return dict(inspect.signature(self.func).parameters)

    def required(self) -> list[str]:
        """Names of parameters with no default."""
        return [n for n, p in self.params.items() if p.default is inspect.Parameter.empty]


def hunt(*, tables: list[str], mitre: list[str] | None = None, tags: list[str] | None = None,
         takes: tuple[str, str] | None = None):
    """Register a function that returns a Query.

    ``takes=("users", "upn")`` makes the hunt somewhere to pivot to: its ``users`` parameter is filled
    with the user names found in another hunt's results. The kinds of value are the keys of
    ``cindertrace.hunts.PIVOT_COLUMNS``. A parameter annotated ``Iterable`` gets every value found; any
    other gets exactly one.
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        doc = inspect.getdoc(func) or ""
        _CATALOG[func.__name__] = Hunt(func.__name__, func, doc.split("\n\n")[0].replace("\n", " "),
                                       tables, mitre or [], tags or [], takes)
        func.hunt = _CATALOG[func.__name__]  # type: ignore[attr-defined]
        return func

    return decorate


def catalog() -> list[Hunt]:
    """Every registered hunt, sorted by name."""
    return sorted(_CATALOG.values(), key=lambda h: h.name)


def get(name: str) -> Hunt:
    """The hunt with this name (raises KeyError with the list of names if unknown)."""
    try:
        return _CATALOG[name]
    except KeyError:
        import difflib

        close = difflib.get_close_matches(name, list(_CATALOG), n=3)
        raise KeyError(f"No hunt {name!r}." + (f" Did you mean {', '.join(close)}?" if close else "")) from None


def as_list(value: Any) -> list[Any]:
    """Accept one value, a comma-separated string (from the CLI), or a list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return list(value)
