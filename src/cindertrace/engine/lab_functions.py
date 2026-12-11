"""More scalar functions for the lab: strings, IPs, dates, math, dynamic arrays/bags/sets, series.

Each function takes already-evaluated Python values and follows Kusto's behavior for
nulls (usually: null in, null out). Functions marked APPROXIMATE use a simpler algorithm
than Kusto's and are meant for testing a hunt's shape, not for matching scores exactly.
"""
from __future__ import annotations

import base64
import calendar
import datetime as _dt
import hashlib
import ipaddress
import json
import math
import re
import shlex
import statistics
import urllib.parse
from typing import Any, Callable

UTC = _dt.timezone.utc


def _s(v: Any) -> str:
    from .local import _to_str

    return _to_str(v)


def _dyn(v: Any) -> Any:
    from .local import _as_dynamic

    return _as_dynamic(v)


def _nullsafe(fn: Callable[..., Any]) -> Callable[..., Any]:
    def wrapped(*args: Any) -> Any:
        if args and args[0] is None:
            return None
        return fn(*args)

    wrapped.__name__ = getattr(fn, "__name__", "fn")
    return wrapped


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------
def _indexof(s: Any, lookup: Any, start: int = 0, length: int = -1, occurrence: int = 1) -> Any:
    if s is None:
        return None
    text, sub = _s(s), _s(lookup)
    end = len(text) if length == -1 else start + length
    pos = start - 1
    for _ in range(max(1, occurrence)):
        pos = text.find(sub, pos + 1, end)
        if pos < 0:
            return -1
    return pos


def _replace_regex(s: Any, regex: Any, rewrite: Any) -> Any:
    if s is None:
        return None
    # KQL uses \1 for groups, same as Python.
    return re.sub(_s(regex), _s(rewrite), _s(s))


def _extract_all(regex: Any, *rest: Any) -> Any:
    """extract_all(regex, source) or extract_all(regex, captureGroups, source)."""
    source = rest[-1]
    if source is None:
        return None
    groups = rest[0] if len(rest) == 2 else None
    out = []
    for m in re.finditer(_s(regex), _s(source)):
        if not m.groups():
            out.append(m.group(0))
        elif groups:
            out.append([m.group(g) for g in groups])
        elif len(m.groups()) == 1:
            out.append(m.group(1))
        else:
            out.append(list(m.groups()))
    return out


def _trim_start(regex: Any, s: Any) -> Any:
    return None if s is None else re.sub(rf"^(?:{_s(regex)})+", "", _s(s))


def _trim_end(regex: Any, s: Any) -> Any:
    return None if s is None else re.sub(rf"(?:{_s(regex)})+$", "", _s(s))


def _strrep(s: Any, n: int, delim: Any = "") -> Any:
    return None if s is None else _s(delim).join([_s(s)] * max(0, int(n)))


def _translate(search: Any, replace: Any, s: Any) -> Any:
    if s is None:
        return None
    a, b = _s(search), _s(replace)
    table = {}
    for i, ch in enumerate(a):
        table[ord(ch)] = (b[i] if i < len(b) else (b[-1] if b else None))
    return _s(s).translate(table)


def _parse_csv(s: Any) -> Any:
    import csv
    import io

    if s is None:
        return None
    return next(csv.reader(io.StringIO(_s(s))), [])


def _parse_command_line(cmd: Any, parser: Any = "windows") -> Any:
    if cmd is None:
        return None
    text = _s(cmd)
    if _s(parser).lower() == "windows":
        # CommandLineToArgvW-style: quotes group, backslashes are literal except before quotes.
        args, cur, quoted, have = [], [], False, False
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == '"':
                quoted = not quoted
                have = True
            elif ch in " \t" and not quoted:
                if have or cur:
                    args.append("".join(cur))
                cur, have = [], False
            else:
                cur.append(ch)
            i += 1
        if have or cur:
            args.append("".join(cur))
        return args
    return shlex.split(text)


def _strcmp(a: Any, b: Any) -> Any:
    if a is None or b is None:
        return None
    a, b = _s(a), _s(b)
    return (a > b) - (a < b)


def _parse_version(v: Any) -> Any:
    if v is None:
        return None
    parts = _s(v).split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() and len(p) <= 8 for p in parts):
        return None
    nums = [int(p) for p in parts] + [0] * (4 - len(parts))
    return int("".join(f"{n:08d}" for n in nums))


# ---------------------------------------------------------------------------
# IPv4 / IPv6
# ---------------------------------------------------------------------------
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _ip(v: Any) -> Any:
    try:
        return ipaddress.ip_address(_s(v).split("/")[0])
    except ValueError:
        return None


def _net(v: Any, prefix: Any = None) -> Any:
    text = _s(v)
    if prefix is not None and "/" not in text:
        text = f"{text}/{int(prefix)}"
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _parse_ipv4(v: Any) -> Any:
    ip = _ip(v)
    if not isinstance(ip, ipaddress.IPv4Address):
        return None
    net = _net(v)
    return int(net.network_address) if net is not None and "/" in _s(v) else int(ip)


def _format_ipv4(v: Any, prefix: int = 32) -> Any:
    if v is None:
        return None
    try:
        ip = ipaddress.IPv4Address(int(v)) if isinstance(v, int) else ipaddress.IPv4Address(_s(v).split("/")[0])
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)


def _ip_compare(a: Any, b: Any, prefix: Any = None) -> Any:
    na, nb = _net(a, prefix), _net(b, prefix)
    if na is None or nb is None:
        return None
    if prefix is not None:
        bits = min(int(prefix), na.prefixlen, nb.prefixlen)
    else:
        bits = min(na.prefixlen, nb.prefixlen)
    x = int(na.network_address) >> (na.max_prefixlen - bits)
    y = int(nb.network_address) >> (nb.max_prefixlen - bits)
    return (x > y) - (x < y)


def _ip_is_match(a: Any, b: Any, prefix: Any = None) -> Any:
    c = _ip_compare(a, b, prefix)
    return None if c is None else c == 0


def _ip_in_any_range(ip: Any, *ranges: Any) -> Any:
    addr = _ip(ip)
    if addr is None:
        return None
    flat: list[Any] = []
    for r in ranges:
        flat.extend(_dyn(r) if isinstance(_dyn(r), list) else [r])
    return any(addr in n for n in (_net(r) for r in flat) if n is not None and n.version == addr.version)


def _has_ipv4(source: Any, ip: Any) -> Any:
    if source is None:
        return None
    return _s(ip) in _IPV4_RE.findall(_s(source))


def _has_ipv4_prefix(source: Any, prefix: Any) -> Any:
    if source is None:
        return None
    p = _s(prefix)
    return any(found.startswith(p) for found in _IPV4_RE.findall(_s(source)))


def _has_any_ipv4(source: Any, *ips: Any) -> Any:
    if source is None:
        return None
    flat: list[str] = []
    for x in ips:
        d = _dyn(x)
        flat.extend(_s(i) for i in (d if isinstance(d, list) else [d]))
    found = set(_IPV4_RE.findall(_s(source)))
    return any(i in found for i in flat)


def _ipv4_netmask_suffix(v: Any) -> Any:
    n = _net(v)
    return None if n is None or n.version != 4 else n.prefixlen


# ---------------------------------------------------------------------------
# Date and time
# ---------------------------------------------------------------------------
def _d(v: Any) -> Any:
    return None if v is None else v.astimezone(UTC)


def _startofweek(v: Any, offset: int = 0) -> Any:
    if v is None:
        return None
    d = _d(v)
    start = (d - _dt.timedelta(days=(d.weekday() + 1) % 7)).replace(hour=0, minute=0, second=0, microsecond=0)
    return start + _dt.timedelta(weeks=int(offset))


def _startofmonth(v: Any, offset: int = 0) -> Any:
    if v is None:
        return None
    d = _d(v)
    total = d.year * 12 + (d.month - 1) + int(offset)
    return _dt.datetime(total // 12, total % 12 + 1, 1, tzinfo=UTC)


def _startofyear(v: Any, offset: int = 0) -> Any:
    return None if v is None else _dt.datetime(_d(v).year + int(offset), 1, 1, tzinfo=UTC)


def _startofday(v: Any, offset: int = 0) -> Any:
    if v is None:
        return None
    return _d(v).replace(hour=0, minute=0, second=0, microsecond=0) + _dt.timedelta(days=int(offset))


_TICK = _dt.timedelta(microseconds=1)


def _endof(start_fn: Callable[..., Any]) -> Callable[..., Any]:
    def end(v: Any, offset: int = 0) -> Any:
        if v is None:
            return None
        return start_fn(v, int(offset) + 1) - _TICK

    return end


def _add_months(d: _dt.datetime, months: int) -> _dt.datetime:
    total = d.year * 12 + (d.month - 1) + months
    year, month = total // 12, total % 12 + 1
    day = min(d.day, calendar.monthrange(year, month)[1])
    return d.replace(year=year, month=month, day=day)


_PART_SECONDS = {"week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1,
                 "millisecond": 1e-3, "microsecond": 1e-6, "nanosecond": 1e-9}


def _datetime_add(part: Any, amount: Any, d: Any) -> Any:
    if d is None or amount is None:
        return None
    part = _s(part).lower()
    if part in ("year", "quarter", "month"):
        months = {"year": 12, "quarter": 3, "month": 1}[part] * int(amount)
        return _add_months(_d(d), months)
    if part not in _PART_SECONDS:
        raise ValueError(f"datetime_add part {part!r}")
    return _d(d) + _dt.timedelta(seconds=_PART_SECONDS[part] * amount)


def _datetime_part(part: Any, d: Any) -> Any:
    if d is None:
        return None
    d = _d(d)
    part = _s(part).lower()
    return {
        "year": d.year, "quarter": (d.month - 1) // 3 + 1, "month": d.month, "week_of_year": d.isocalendar()[1],
        "day": d.day, "dayofyear": d.timetuple().tm_yday, "hour": d.hour, "minute": d.minute, "second": d.second,
        "millisecond": d.microsecond // 1000, "microsecond": d.microsecond, "nanosecond": d.microsecond * 1000,
    }.get(part)


def _make_datetime(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: float = 0) -> Any:
    try:
        whole = int(second)
        return _dt.datetime(int(year), int(month), int(day), int(hour), int(minute), whole,
                            int(round((second - whole) * 1e6)), tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def _make_timespan(*parts: Any) -> Any:
    if len(parts) == 2:
        h, m = parts
        return _dt.timedelta(hours=h, minutes=m)
    if len(parts) == 3:
        h, m, s = parts
        return _dt.timedelta(hours=h, minutes=m, seconds=s)
    d, h, m, s = parts
    return _dt.timedelta(days=d, hours=h, minutes=m, seconds=s)


def _unix(scale: float) -> Callable[[Any], Any]:
    def convert(v: Any) -> Any:
        if v is None:
            return None
        try:
            return _dt.datetime(1970, 1, 1, tzinfo=UTC) + _dt.timedelta(seconds=float(v) * scale)
        except (TypeError, ValueError, OverflowError):
            return None

    return convert


def _totimespan(v: Any) -> Any:
    if v is None or isinstance(v, _dt.timedelta):
        return v
    if isinstance(v, (int, float)):
        return _dt.timedelta(microseconds=v / 10)  # numbers are ticks
    from ..literals import parse_timespan
    from ..results import parse_dotnet_timespan

    text = _s(v)
    try:
        return parse_dotnet_timespan(text) if ":" in text else parse_timespan(text)
    except (ValueError, Exception):  # noqa: BLE001 - KQL returns null for unparseable input
        return None


def _format_timespan(v: Any, fmt: Any) -> Any:
    if v is None:
        return None
    total = v.total_seconds()
    sign = "-" if total < 0 else ""
    total = abs(total)
    days, rem = divmod(int(total), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    frac = total - int(total)
    out = _s(fmt)
    for token, value in (("dd", f"{days:02d}"), ("d", str(days)), ("hh", f"{hours:02d}"), ("h", str(hours)),
                         ("mm", f"{minutes:02d}"), ("m", str(minutes)), ("ss", f"{seconds:02d}"), ("s", str(seconds))):
        out = out.replace(token, "\x00" + token + "\x00")
        out = out.replace("\x00" + token + "\x00", value)
    m = re.search(r"f+", out)
    if m:
        digits = len(m.group(0))
        out = out.replace(m.group(0), f"{frac:.{digits}f}"[2:])
    return sign + out


# ---------------------------------------------------------------------------
# Math
# ---------------------------------------------------------------------------
def _num(fn: Callable[..., Any]) -> Callable[..., Any]:
    def wrapped(*args: Any) -> Any:
        if any(a is None for a in args):
            return None
        try:
            return fn(*args)
        except (ValueError, ZeroDivisionError, OverflowError):
            return None

    return wrapped


def _of(pick: Callable[..., Any]) -> Callable[..., Any]:
    def wrapped(*args: Any) -> Any:
        vals = [a for a in args if a is not None]
        return pick(vals) if vals else None

    return wrapped


# ---------------------------------------------------------------------------
# Dynamic: arrays, bags, sets
# ---------------------------------------------------------------------------
def _arr(v: Any) -> Any:
    d = _dyn(v)
    return d if isinstance(d, list) else None


def _bag(v: Any) -> Any:
    d = _dyn(v)
    return d if isinstance(d, dict) else None


def _array_concat(*arrays: Any) -> Any:
    out: list[Any] = []
    for a in arrays:
        a = _arr(a)
        if a is None:
            return None
        out.extend(a)
    return out


def _array_slice(a: Any, start: int, end: int) -> Any:
    a = _arr(a)
    if a is None:
        return None
    n = len(a)
    s = start + n if start < 0 else start
    e = end + n if end < 0 else end
    return a[max(0, s): e + 1]


def _array_index_of(a: Any, value: Any, start: int = 0, length: int = -1, occurrence: int = 1) -> Any:
    from .local import _eq

    a = _arr(a)
    if a is None:
        return None
    end = len(a) if length == -1 else start + length
    seen = 0
    for i in range(start, min(end, len(a))):
        if _eq(a[i], value):
            seen += 1
            if seen == occurrence:
                return i
    return -1


def _array_sort(desc: bool) -> Callable[..., Any]:
    def sort(a: Any, nulls_last: bool = True) -> Any:
        a = _arr(a)
        if a is None:
            return None
        present = [x for x in a if x is not None]
        nulls = [x for x in a if x is None]
        try:
            present.sort(reverse=desc)
        except TypeError:
            present.sort(key=_s, reverse=desc)
        return present + nulls if nulls_last else nulls + present

    return sort


def _array_sum(a: Any) -> Any:
    a = _arr(a)
    if a is None:
        return None
    nums = [x for x in a if isinstance(x, (int, float)) and not isinstance(x, bool)]
    return float(sum(nums)) if len(nums) == len(a) else None


def _array_split(a: Any, indices: Any) -> Any:
    a = _arr(a)
    if a is None:
        return None
    idx = _arr(indices) if isinstance(_dyn(indices), list) else [indices]
    cuts = sorted({max(0, min(len(a), i if i >= 0 else len(a) + i)) for i in idx})
    out, prev = [], 0
    for c in cuts:
        out.append(a[prev:c])
        prev = c
    out.append(a[prev:])
    return out


def _bag_keys(b: Any) -> Any:
    b = _bag(b)
    return None if b is None else list(b)


def _bag_has_key(b: Any, key: Any) -> Any:
    b = _bag(b)
    if b is None:
        return None
    path = _s(key)
    if path.startswith("$."):
        cur: Any = b
        for part in path[2:].split("."):
            if not isinstance(cur, dict) or part not in cur:
                return False
            cur = cur[part]
        return True
    return path in b


def _bag_merge(*bags: Any) -> Any:
    out: dict[str, Any] = {}
    for b in bags:
        b = _bag(b)
        if b is None:
            continue
        for k, v in b.items():
            out.setdefault(k, v)  # first bag wins, as in Kusto
    return out


def _bag_remove_keys(b: Any, keys: Any) -> Any:
    b = _bag(b)
    if b is None:
        return None
    drop = {_s(k) for k in (_arr(keys) or [])}
    return {k: v for k, v in b.items() if k not in drop}


def _bag_set_key(b: Any, key: Any, value: Any) -> Any:
    b = _bag(b)
    if b is None:
        return None
    out = dict(b)
    out[_s(key)] = value
    return out


def _set_op(kind: str) -> Callable[..., Any]:
    def op(*arrays: Any) -> Any:
        from .local import _hashable

        lists = [_arr(a) for a in arrays]
        if any(x is None for x in lists):
            return None
        first = lists[0]
        keyed_rest = [{_hashable(x) for x in lst} for lst in lists[1:]]
        out, seen = [], set()
        if kind == "union":
            for lst in lists:
                for x in lst:
                    k = _hashable(x)
                    if k not in seen:
                        seen.add(k)
                        out.append(x)
            return out
        for x in first:
            k = _hashable(x)
            if k in seen:
                continue
            inside = all(k in r for r in keyed_rest)
            if (kind == "intersect" and inside) or (kind == "difference" and not any(k in r for r in keyed_rest)):
                seen.add(k)
                out.append(x)
        return out

    return op


def _jaccard(a: Any, b: Any) -> Any:
    from .local import _hashable

    a, b = _arr(a), _arr(b)
    if a is None or b is None:
        return None
    sa, sb = {_hashable(x) for x in a}, {_hashable(x) for x in b}
    union = sa | sb
    return len(sa & sb) / len(union) if union else 0.0


def _zip(*arrays: Any) -> Any:
    lists = [_arr(a) or [] for a in arrays]
    n = max((len(x) for x in lists), default=0)
    return [[lst[i] if i < len(lst) else None for lst in lists] for i in range(n)]


def _repeat(value: Any, count: int) -> Any:
    return [value] * max(0, int(count))


def _range_array(start: Any, stop: Any, step: Any = 1) -> Any:
    out, v, guard = [], start, 0
    if step == 0 or step is None:
        return None
    while (v <= stop if step > 0 * step else v >= stop) and guard < 1_048_576:
        out.append(v)
        v = v + step
        guard += 1
    return out


def _extract_json(path: Any, text: Any, typ: Any = None) -> Any:
    doc = _dyn(text)
    if doc is None:
        return None
    p = _s(path)
    if not p.startswith("$"):
        return None
    tokens = re.findall(r"\.([A-Za-z_][\w]*)|\[(\d+)\]|\['([^']*)'\]", p[1:])
    cur = doc
    for name, idx, quoted in tokens:
        key = name or quoted
        if key:
            if not isinstance(cur, dict) or key not in cur:
                return None
            cur = cur[key]
        else:
            if not isinstance(cur, list) or int(idx) >= len(cur):
                return None
            cur = cur[int(idx)]
    return cur


def _dynamic_to_json(v: Any) -> Any:
    return json.dumps(_dyn(v), sort_keys=True, separators=(",", ":"), default=str)


def _strcat_array(a: Any, delim: Any) -> Any:
    a = _arr(a)
    return None if a is None else _s(delim).join(_s(x) for x in a)


# ---------------------------------------------------------------------------
# Series (time series built with make-series)
# ---------------------------------------------------------------------------
def _series(v: Any) -> Any:
    a = _arr(v)
    return None if a is None else [float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else None
                                   for x in a]


def _elementwise(fn: Callable[[float, float], float]) -> Callable[..., Any]:
    def op(a: Any, b: Any) -> Any:
        sa = _series(a) if isinstance(_dyn(a), list) else None
        sb = _series(b) if isinstance(_dyn(b), list) else None
        if sa is None and sb is None:
            return None
        n = max(len(sa or []), len(sb or []))
        out = []
        for i in range(n):
            x = sa[i] if sa is not None and i < len(sa) else (a if sa is None else None)
            y = sb[i] if sb is not None and i < len(sb) else (b if sb is None else None)
            try:
                out.append(None if x is None or y is None else fn(x, y))
            except ZeroDivisionError:
                out.append(None)
        return out

    return op


def _series_fill_const(a: Any, const: Any = 0, missing: Any = None) -> Any:
    a = _arr(a)
    return None if a is None else [const if (x is None or x == missing) else x for x in a]


def _series_fill_forward(a: Any, missing: Any = None) -> Any:
    a = _arr(a)
    if a is None:
        return None
    out, last = [], None
    for x in a:
        if x is None or x == missing:
            out.append(last)
        else:
            out.append(x)
            last = x
    return out


def _series_fill_backward(a: Any, missing: Any = None) -> Any:
    a = _arr(a)
    return None if a is None else list(reversed(_series_fill_forward(list(reversed(a)), missing)))


def _series_fill_linear(a: Any, missing: Any = None) -> Any:
    a = _arr(a)
    if a is None:
        return None
    vals = [None if (x is None or x == missing) else float(x) for x in a]
    known = [i for i, v in enumerate(vals) if v is not None]
    if not known:
        return vals
    out = list(vals)
    for i in range(len(vals)):
        if vals[i] is not None:
            continue
        before = [k for k in known if k < i]
        after = [k for k in known if k > i]
        if before and after:
            l, r = before[-1], after[0]
            out[i] = vals[l] + (vals[r] - vals[l]) * (i - l) / (r - l)
        else:
            out[i] = vals[before[-1]] if before else vals[after[0]]
    return out


def _series_stats_dynamic(a: Any, ignore_nonfinite: bool = False) -> Any:
    s = _series(a)
    if s is None:
        return None
    vals = [x for x in s if x is not None and (not ignore_nonfinite or math.isfinite(x))]
    if not vals:
        return {"min": None, "min_idx": None, "max": None, "max_idx": None, "avg": None,
                "variance": None, "stdev": None}
    mn, mx = min(vals), max(vals)
    var = statistics.variance(vals) if len(vals) > 1 else 0.0
    return {"min": mn, "min_idx": s.index(mn), "max": mx, "max_idx": s.index(mx),
            "avg": sum(vals) / len(vals), "variance": var, "stdev": math.sqrt(var)}


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def _tukey_scores(values: list[float | None], low_q: float, high_q: float) -> list[float]:
    present = sorted(v for v in values if v is not None)
    lo, hi = _quantile(present, low_q), _quantile(present, high_q)
    spread = (hi - lo) or 1.0
    out = []
    for v in values:
        if v is None:
            out.append(0.0)
        elif v > hi:
            out.append((v - hi) / spread)
        elif v < lo:
            out.append((v - lo) / spread)
        else:
            out.append(0.0)
    return out


def _series_outliers(a: Any, kind: Any = "ctukey", ignore_val: Any = None, min_pct: float = 10,
                     max_pct: float = 90) -> Any:
    """APPROXIMATE: Tukey fences on the given percentiles (Kusto's default 10th/90th)."""
    s = _series(a)
    if s is None:
        return None
    vals = [None if (ignore_val is not None and v == ignore_val) else v for v in s]
    return _tukey_scores(vals, min_pct / 100, max_pct / 100)


def _linefit(vals: list[float | None]) -> list[float]:
    pts = [(i, v) for i, v in enumerate(vals) if v is not None]
    if len(pts) < 2:
        mean = pts[0][1] if pts else 0.0
        return [mean] * len(vals)
    n = len(pts)
    mx = sum(i for i, _ in pts) / n
    my = sum(v for _, v in pts) / n
    den = sum((i - mx) ** 2 for i, _ in pts) or 1.0
    slope = sum((i - mx) * (v - my) for i, v in pts) / den
    return [my + slope * (i - mx) for i in range(len(vals))]


def _series_decompose_anomalies(a: Any, threshold: float = 1.5, seasonality: int = -1,
                                trend: Any = "linefit", test_points: int = 0, method: Any = "ctukey",
                                seasonality_threshold: float = 0.6) -> Any:
    """APPROXIMATE stand-in for Kusto's decomposition.

    Baseline = trend (linear fit, or the average when trend="avg", none when "none") plus,
    when ``seasonality`` > 1, the average residual at each position in the period
    (auto-detection, seasonality=-1, is treated as no seasonality). Residuals are scored
    with Tukey fences on the 25th/75th percentiles. Returns (flags, scores, baseline),
    flags being -1 / 0 / 1 where |score| > threshold.
    """
    s = _series(a)
    if s is None:
        return None
    t = _s(trend).lower()
    if t == "none":
        base = [0.0] * len(s)
    elif t == "avg":
        present = [v for v in s if v is not None]
        avg = sum(present) / len(present) if present else 0.0
        base = [avg] * len(s)
    else:
        base = _linefit(s)
    resid = [None if v is None else v - b for v, b in zip(s, base)]
    if isinstance(seasonality, int) and seasonality > 1:
        buckets: dict[int, list[float]] = {}
        for i, r in enumerate(resid):
            if r is not None:
                buckets.setdefault(i % seasonality, []).append(r)
        seasonal = {k: sum(v) / len(v) for k, v in buckets.items()}
        base = [b + seasonal.get(i % seasonality, 0.0) for i, b in enumerate(base)]
        resid = [None if v is None else v - b for v, b in zip(s, base)]
    scores = _tukey_scores(resid, 0.25, 0.75)
    flags = [1 if sc > threshold else (-1 if sc < -threshold else 0) for sc in scores]
    return (flags, scores, base)


def _series_decompose(a: Any, seasonality: int = -1, trend: Any = "linefit") -> Any:
    """APPROXIMATE: (baseline, seasonal, trend, residual)."""
    s = _series(a)
    if s is None:
        return None
    tr = _linefit(s) if _s(trend).lower() != "none" else [0.0] * len(s)
    seasonal = [0.0] * len(s)
    if isinstance(seasonality, int) and seasonality > 1:
        buckets: dict[int, list[float]] = {}
        for i, (v, t) in enumerate(zip(s, tr)):
            if v is not None:
                buckets.setdefault(i % seasonality, []).append(v - t)
        avg = {k: sum(v) / len(v) for k, v in buckets.items()}
        seasonal = [avg.get(i % seasonality, 0.0) for i in range(len(s))]
    baseline = [t + se for t, se in zip(tr, seasonal)]
    resid = [None if v is None else v - b for v, b in zip(s, baseline)]
    return (baseline, seasonal, tr, resid)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
EXTRA_SCALARS: dict[str, Callable[..., Any]] = {
    # strings
    "indexof": _indexof,
    "replace_regex": _replace_regex,
    "extract_all": _extract_all,
    "trim_start": _trim_start,
    "trim_end": _trim_end,
    "strrep": _strrep,
    "string_size": _nullsafe(lambda s: len(_s(s).encode("utf-8"))),
    "translate": _translate,
    "url_decode": _nullsafe(lambda s: urllib.parse.unquote_plus(_s(s))),
    "url_encode": _nullsafe(lambda s: urllib.parse.quote_plus(_s(s))),
    "url_encode_component": _nullsafe(lambda s: urllib.parse.quote(_s(s), safe="")),
    "base64_encode_tostring": _nullsafe(lambda s: base64.b64encode(_s(s).encode()).decode()),
    "base64_decode_toarray": _nullsafe(lambda s: list(base64.b64decode(_s(s)))),
    "tohex": _nullsafe(lambda v, *n: format(int(v) & ((1 << 64) - 1), "x").zfill(int(n[0]) if n else 0)),
    "hash_sha1": _nullsafe(lambda v: hashlib.sha1(_s(v).encode()).hexdigest()),  # noqa: S324
    "parse_csv": _parse_csv,
    "parse_command_line": _parse_command_line,
    "strcmp": _strcmp,
    "isascii": _nullsafe(lambda s: _s(s).isascii()),
    "isutf8": _nullsafe(lambda s: True),
    "parse_version": _parse_version,
    "new_guid": None,  # contextual: handled by the engine (seeded)
    # IP
    "parse_ipv4": _parse_ipv4,
    "parse_ipv4_mask": _nullsafe(lambda ip, prefix: int(_net(ip, prefix).network_address) if _net(ip, prefix) else None),
    "format_ipv4": _format_ipv4,
    "format_ipv4_mask": _nullsafe(lambda ip, prefix=32: f"{_format_ipv4(ip, prefix)}/{prefix}"),
    "ipv4_compare": _ip_compare,
    "ipv4_is_match": _ip_is_match,
    "ipv6_compare": _ip_compare,
    "ipv6_is_match": _ip_is_match,
    "ipv4_is_in_any_range": _ip_in_any_range,
    "ipv6_is_in_any_range": _ip_in_any_range,
    "ipv6_is_in_range": _nullsafe(lambda ip, cidr: _ip_in_any_range(ip, cidr)),
    "ipv4_netmask_suffix": _ipv4_netmask_suffix,
    "has_ipv4": _has_ipv4,
    "has_ipv4_prefix": _has_ipv4_prefix,
    "has_any_ipv4": _has_any_ipv4,
    "has_any_ipv4_prefix": _nullsafe(lambda src, *ps: any(_has_ipv4_prefix(src, p) for d in ps
                                                          for p in (_dyn(d) if isinstance(_dyn(d), list) else [d]))),
    "parse_ipv6": _nullsafe(lambda v: _ip(v).exploded if _ip(v) is not None else None),
    # date / time
    "startofday": _startofday,
    "startofweek": _startofweek,
    "startofmonth": _startofmonth,
    "startofyear": _startofyear,
    "endofday": _endof(_startofday),
    "endofweek": _endof(_startofweek),
    "endofmonth": _endof(_startofmonth),
    "endofyear": _endof(_startofyear),
    "dayofmonth": _nullsafe(lambda d: _d(d).day),
    "dayofyear": _nullsafe(lambda d: _d(d).timetuple().tm_yday),
    "getmonth": _nullsafe(lambda d: _d(d).month),
    "monthofyear": _nullsafe(lambda d: _d(d).month),
    "getyear": _nullsafe(lambda d: _d(d).year),
    "weekofyear": _nullsafe(lambda d: _d(d).isocalendar()[1]),
    "week_of_year": _nullsafe(lambda d: _d(d).isocalendar()[1]),
    "datetime_add": _datetime_add,
    "datetime_part": _datetime_part,
    "make_datetime": _make_datetime,
    "make_timespan": _make_timespan,
    "unixtime_seconds_todatetime": _unix(1),
    "unixtime_milliseconds_todatetime": _unix(1e-3),
    "unixtime_microseconds_todatetime": _unix(1e-6),
    "unixtime_nanoseconds_todatetime": _unix(1e-9),
    "totimespan": _totimespan,
    "totime": _totimespan,
    "format_timespan": _format_timespan,
    # math
    "pow": _num(lambda a, b: a ** b),
    "sqrt": _num(lambda a: math.sqrt(a) if a >= 0 else None),
    "log": _num(math.log),
    "log10": _num(math.log10),
    "log2": _num(math.log2),
    "exp": _num(math.exp),
    "exp2": _num(lambda a: 2 ** a),
    "exp10": _num(lambda a: 10 ** a),
    "ceiling": _num(lambda a: math.ceil(a)),
    "sign": _num(lambda a: (a > 0) - (a < 0)),
    "isnan": _nullsafe(lambda a: isinstance(a, float) and math.isnan(a)),
    "isinf": _nullsafe(lambda a: isinstance(a, float) and math.isinf(a)),
    "isfinite": _nullsafe(lambda a: not (isinstance(a, float) and not math.isfinite(a))),
    "min_of": _of(min),
    "max_of": _of(max),
    "pi": lambda: math.pi,
    "todecimal": _nullsafe(lambda v: float(v)),
    "toguid": _nullsafe(lambda v: _s(v).lower() if re.fullmatch(r"[0-9a-fA-F-]{36}", _s(v)) else None),
    # dynamic
    "array_concat": _array_concat,
    "array_slice": _array_slice,
    "array_index_of": _array_index_of,
    "array_reverse": _nullsafe(lambda a: list(reversed(_arr(a))) if _arr(a) is not None else None),
    "array_sort_asc": _array_sort(False),
    "array_sort_desc": _array_sort(True),
    "array_sum": _array_sum,
    "array_split": _array_split,
    "array_rotate_left": _nullsafe(lambda a, n: (lambda x: x[n % len(x):] + x[:n % len(x)] if x else x)(_arr(a))),
    "array_shift_left": _nullsafe(lambda a, n, fill=None: (lambda x: x[n:] + [fill] * min(n, len(x)))(_arr(a))),
    "bag_keys": _bag_keys,
    "bag_has_key": _bag_has_key,
    "bag_merge": _bag_merge,
    "bag_remove_keys": _bag_remove_keys,
    "bag_set_key": _bag_set_key,
    "set_union": _set_op("union"),
    "set_intersect": _set_op("intersect"),
    "set_difference": _set_op("difference"),
    "jaccard_index": _jaccard,
    "zip": _zip,
    "repeat": _repeat,
    "range": _range_array,
    "extract_json": _extract_json,
    "extractjson": _extract_json,
    "dynamic_to_json": _dynamic_to_json,
    "strcat_array": _strcat_array,
    "isarray": lambda v: isinstance(_dyn(v), list),
    # series
    "series_add": _elementwise(lambda x, y: x + y),
    "series_subtract": _elementwise(lambda x, y: x - y),
    "series_multiply": _elementwise(lambda x, y: x * y),
    "series_divide": _elementwise(lambda x, y: x / y),
    "series_greater": _elementwise(lambda x, y: x > y),
    "series_less": _elementwise(lambda x, y: x < y),
    "series_fill_const": _series_fill_const,
    "series_fill_forward": _series_fill_forward,
    "series_fill_backward": _series_fill_backward,
    "series_fill_linear": _series_fill_linear,
    "series_stats_dynamic": _series_stats_dynamic,
    "series_outliers": _series_outliers,
    "series_decompose_anomalies": _series_decompose_anomalies,
    "series_decompose": _series_decompose,
}
EXTRA_SCALARS = {k: v for k, v in EXTRA_SCALARS.items() if v is not None}
