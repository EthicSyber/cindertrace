<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/api.svg" alt="cindertrace: Library API" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# cindertrace library reference

Version 0.2.0. Generated from the code by `scripts/make_reference.py`;
edit the docstrings and regenerate rather than editing this file.

See also: [REFERENCE.md](REFERENCE.md) (concepts and workflows), [CLI.md](CLI.md) (commands),
[SCHEMA.md](SCHEMA.md) (tables and columns).

Most of what you need is importable from the top level:

```python
from cindertrace import F, col, where, project, summarize, join, Hearth  # and so on
from cindertrace.schema.defender import DeviceProcessEvents
from cindertrace.engine import LabEngine, KustoEngine, DefenderEngine
from cindertrace.lab import LabStore
```

## Contents

1. [Tables and columns](#1-tables-and-columns)
2. [Expressions](#2-expressions)
3. [Functions (`F`)](#3-functions-f)
4. [Operators](#4-operators)
5. [Queries, sources and lets](#5-queries-sources-and-lets)
6. [Validation](#6-validation)
7. [Engines](#7-engines)
8. [Signing in](#8-signing-in)
9. [Settings files](#9-settings-files)
10. [Results](#10-results)
11. [Hearth: analysis in Python](#11-hearth-analysis-in-python)
12. [The lab](#12-the-lab)
13. [Schemas](#13-schemas)
14. [Hunts](#14-hunts)
15. [Types, literals and errors](#15-types-literals-and-errors)
16. [Terminal output](#16-terminal-output)
17. [Command line entry points](#17-command-line-entry-points)
- [Everything else](#everything-else)
- [Appendix A: what the lab engine runs](#appendix-a-what-the-lab-engine-runs)
- [Appendix B: syntax-tree classes](#appendix-b-syntax-tree-classes)

## 1. Tables and columns

Tables are classes and columns are attributes, so `DeviceProcessEvents.FileName` is a column
you can compare, call functions on, and pass to operators. The Defender tables live in
`cindertrace.schema.defender` (every column is listed in [SCHEMA.md](SCHEMA.md)). `col("Name")`
refers to a column by name, for columns you create along the way (`col("Failures")`).

### class `Table(name=None)`
<sub>`cindertrace.table`</sub>

Base class for every table. Set `__tablename__` when the KQL name differs.

- `.columns()` *(classmethod)*: Columns keyed by their KQL name.
- `.column(name)` *(classmethod)*: The Column object for a name (raises if the table has no such column).
- `.schema()` *(classmethod)*: Column name -> KqlType for this table.
- `.define(name, columns, description='')` *(classmethod)*: Build a table class at runtime from {name: type} (or (name, type[, description]) rows).

### class `Column(kql_type=KqlType.string, description='', *, name=None)` (ColumnRef)
<sub>`cindertrace.table`</sub>

A typed column on a Table. Accepts a KQL type name, a KqlType or a Python type.

### `col(name, kql_type=None)`
<sub>`cindertrace.expr`</sub>

Refer to a column by name, e.g. one created by `extend` or `summarize`.

### `lit(value)`
<sub>`cindertrace.expr`</sub>

Wrap a Python value as an expression (expressions pass through).

### `STAR`
<sub>`cindertrace.expr`</sub>

`*` in KQL: `summarize arg_max(Timestamp, *)` is `F.arg_max(T.Timestamp, STAR)`.

### `table_name(source)`
<sub>`cindertrace.table`</sub>

The KQL table name of a Table class or instance, else None.

### `table_columns(source)`
<sub>`cindertrace.table`</sub>

The column types of a Table class/instance, or None if it isn't a known table.

## 2. Expressions

Every column, literal and function call is an `Expr`. Python operators build KQL:

| Python | KQL | Notes |
|---|---|---|
| `a == b`, `a != b` | `==`, `!=` | case-sensitive; use `.ieq()` / `.ine()` to ignore case |
| `a < b`, `<=`, `>`, `>=` | same | |
| `a & b`, `a \| b`, `~a` | `and`, `or`, `not()` | wrap comparisons in brackets: `(a == 1) & (b == 2)` |
| `a + b`, `-`, `*`, `/`, `%` | same | `/` on two longs truncates, as in Kusto |
| `-a` | `-a` | |
| `a["key"]`, `a[0]` | `a.key`, `a[0]` | dynamic (JSON) access |

Python's own `and`, `or`, `not` and `if a:` don't work on expressions and raise an error, because
Python would try to decide true/false before any data exists.

Methods (all return a new `Expr`):

### class `Expr` (Node)
<sub>`cindertrace.expr`</sub>

A scalar expression. Python operators on it build bigger expressions.

- `.ieq(other)`: Case-insensitive equality (`=~`).
- `.ine(other)`: Case-insensitive inequality (`!~`).
- `.has(term, case_sensitive=False, negate=False)`: Whole-term match. Faster than `contains` because it uses the term index.
- `.not_has(term, case_sensitive=False)`: `!has`: the column does not contain the whole term (case-insensitive unless case_sensitive).
- `.contains(sub, case_sensitive=False, negate=False)`: Substring match anywhere in the value.
- `.not_contains(sub, case_sensitive=False)`: `!contains`: the text does not contain the substring anywhere.
- `.startswith(prefix, case_sensitive=False, negate=False)`: `startswith`: text begins with prefix (`startswith_cs` if case_sensitive, `!startswith` if negate).
- `.endswith(suffix, case_sensitive=False, negate=False)`: `endswith`: text ends with suffix (`endswith_cs` if case_sensitive, `!endswith` if negate).
- `.hasprefix(prefix, case_sensitive=False, negate=False)`: `hasprefix`: some whole term in the text starts with prefix (indexed, faster than startswith).
- `.hassuffix(suffix, case_sensitive=False, negate=False)`: `hassuffix`: some whole term in the text ends with suffix.
- `.matches_regex(pattern)`: `matches regex`: the whole value matches the regular expression (RE2 syntax in Kusto).
- `.has_any(*terms)`: True when any of the terms appears as a whole term.
- `.has_all(*terms)`: `has_all(...)`: the text contains every one of the terms.
- `.in_(*values, case_sensitive=True)`: `Col in (...)`. Accepts values, one list, a let variable or a subquery.
- `.is_in(*values, case_sensitive=True)`: same as `.in_`.
- `.in_ci(*values)`: Case-insensitive membership (`in~`).
- `.not_in(*values, case_sensitive=True)`: `!in` (or `!in~` when case_sensitive=False): the value is none of the given values.
- `.between(low, high)`: Inclusive range: `Col between (low .. high)`.
- `.not_between(low, high)`: `!between (low .. high)`: outside the inclusive range.
- `.isempty()`: `isempty(x)`: null or the empty string.
- `.isnotempty()`: `isnotempty(x)`: not null and not the empty string.
- `.isnull()`: `isnull(x)`: null (strings are never null in Kusto; use isempty for them).
- `.isnotnull()`: `isnotnull(x)`: anything but null.
- `.bin(size)`: Round down to a bucket: `bin(Timestamp, 1h)`. Strings like "1h" become timespans.
- `.tostring()`: `tostring(x)`: convert to string (dynamic values become JSON text).
- `.tolower()`: `tolower(x)`.
- `.toupper()`: `toupper(x)`.
- `.strlen()`: `strlen(x)`: length in characters.
- `.split(delimiter)`: `split(x, delimiter)`: a dynamic array of the parts.
- `.extract(regex, group=1)`: `extract(regex, group, x)`: the text captured by a regex group, or empty.
- `.to(kql_type)`: Convert: `.to("long")` -> `tolong(Col)`.
- `.count()`: Renders `count(x)`. For KQL's usual row count, `count()`, use `F.count()`.
- `.dcount(accuracy=None)`: `dcount(x)`: number of distinct values (approximate in Kusto for large sets).
- `.sum()`: `sum(x)` aggregation.
- `.avg()`: `avg(x)` aggregation.
- `.min()`: `min(x)` aggregation.
- `.max()`: `max(x)` aggregation.
- `.make_set(max_size=None)`: `make_set(x)`: list of distinct values (nulls skipped, empty strings kept), optionally capped.
- `.make_list(max_size=None)`: `make_list(x)`: list of all values in order, optionally capped.
- `.percentile(p=95)`: `percentile(x, p)`: the p-th percentile.
- `.take_any()`: `take_any(x)`: any one value from the group.
- `.alias(name)`: Name the result: `count().alias("Logons")` -> `Logons = count()`.

  A tuple/list of names assigns a multi-value function's outputs:
  `F.series_decompose_anomalies(y).alias(("Flags", "Score", "Baseline"))`.
- `.as_(name)`: same as `.alias`.
- `.label(name)`: same as `.alias`.
- `.asc(nulls=None)`: Sort key, ascending (`nulls='first'|'last'` to override where nulls go).
- `.desc(nulls=None)`: Sort key, descending (the KQL default for sort and top).

## 3. Functions (`F`)

Scalar and aggregation functions live in the `F` namespace: `F.ago("7d")`, `F.count()`,
`F.make_set(T.Col)`. Below are the functions with their own wrappers (they add types and
checks). **Any other KQL function works too**: `F.series_decompose_anomalies(x)` renders as
`series_decompose_anomalies(x)`, and `F.call("name", ...)` reaches names that clash with Python.
Which functions the offline lab can run is listed in [Appendix A](#appendix-a-what-the-lab-engine-runs).

### `F.timespan(value)`

A timespan literal from "7d", "90m", a timedelta, or seconds.

### `F.datetime(value)`

A datetime literal. Strings are parsed as ISO 8601 so they can't inject KQL.

### `F.dynamic(value)`

`dynamic([...])` / `dynamic({...})`.

### `F.null(kql_type)`

A typed null literal, e.g. `F.null('long')` renders `long(null)`.

### `F.raw(text)`

Verbatim KQL text (not escaped: only use with text you wrote yourself).

### `F.ago(span)`

`ago(span)`: the current time minus a span such as `"7d"` or `"90m"`.

### `F.now(offset=None)`

`now()` or `now(offset)`: the current UTC time, optionally shifted.

### `F.bin(value, size)`

`bin(value, size)`: round down to a bucket; a string size like `"1h"` is a timespan.

### `F.startofday(value)`

`startofday(t)`: midnight UTC of that day.

### `F.datetime_diff(part, a, b)`

`datetime_diff(part, a, b)`: whole `part` units (`'day'`, `'hour'`…) between a and b.

### `F.format_datetime(value, fmt)`

`format_datetime(t, fmt)`: text in a Kusto format such as `'yyyy-MM-dd HH:mm'`.

### `F.not_(expr)`

`not(expr)`: the same as `~expr`.

### `F.iff(condition, if_true, if_false)`

`iff(condition, if_true, if_false)`.

### `F.case(*pairs_then_else)`

`case(cond1, val1, cond2, val2, ..., else_value)`.

### `F.coalesce(*values)`

`coalesce(a, b, …)`: the first value that isn't null (or empty, for strings).

### `F.isempty(value)`

`isempty(x)`: null or the empty string.

### `F.isnotempty(value)`

`isnotempty(x)`: not null and not the empty string.

### `F.strcat(*values)`

`strcat(a, b, …)`: join values into one string.

### `F.tostring(value)`

`tostring(x)`.

### `F.toint(value)`

`toint(x)`: 32-bit integer, or null if it can't convert.

### `F.tolong(value)`

`tolong(x)`: 64-bit integer, or null if it can't convert.

### `F.todatetime(value)`

`todatetime(x)`: datetime, or null if it can't convert.

### `F.parse_json(value)`

`parse_json(text)`: JSON text to a dynamic value.

### `F.todynamic(value)`

`parse_json(text)`: JSON text to a dynamic value.

### `F.split(value, delimiter, index=None)`

`split(x, delimiter)` or `split(x, delimiter, index)` for one part.

### `F.extract(regex, group, source)`

`extract(regex, group, source)`: the text captured by a regex group.

### `F.bag_pack(*args)`

`bag_pack("key1", val1, "key2", val2)` -> a property bag.

### `F.pack(*args)`

`bag_pack("key1", val1, "key2", val2)` -> a property bag.

### `F.array_length(value)`

`array_length(arr)`: number of elements, or null if not an array.

### `F.toscalar(query)`

Use a single-value tabular result as a scalar.

### `F.binary_and(a, b)`

`binary_and(a, b)`: bitwise and.

### `F.binary_or(a, b)`

`binary_or(a, b)`: bitwise or.

### `F.binary_xor(a, b)`

`binary_xor(a, b)`: bitwise exclusive or.

### `F.binary_not(a)`

`binary_not(a)`: bitwise not.

### `F.ipv4_is_private(ip)`

`ipv4_is_private(ip)`: true for RFC 1918 addresses (10/8, 172.16/12, 192.168/16).

### `F.ipv4_is_in_range(ip, cidr)`

`ipv4_is_in_range(ip, cidr)`, e.g. `F.ipv4_is_in_range(Net.RemoteIP, '10.0.0.0/8')`.

### `F.next_(column, offset=1, default=None)`

`next(col, offset, default)`: a value from a later row (needs serialized or sorted input).

### `F.prev(column, offset=1, default=None)`

`prev(col, offset, default)`: a value from an earlier row (needs serialized or sorted input).

### `F.row_number(start=1)`

`row_number(start)`: position of the row in serialized input, starting at `start`.

### `F.row_window_session(expr, max_distance_from_first, max_distance_between, restart=None)`

Session start time for each row of a serialized, time-sorted row set.

### `F.count()`

`count()`: number of rows in the group.

### `F.countif(predicate)`

`countif(predicate)`: number of rows where predicate is true.

### `F.dcount(value, accuracy=None)`

`dcount(x)`: number of distinct values (approximate in Kusto for large sets).

### `F.dcountif(value, predicate)`

`dcountif(x, predicate)`: distinct values among rows where predicate is true.

### `F.count_distinctif(value, predicate)`

`count_distinctif(x, predicate)`: exact number of distinct values among rows where predicate is true.

### `F.sum(value)`

`sum(x)`.

### `F.sumif(value, predicate)`

`sumif(x, predicate)`.

### `F.avg(value)`

`avg(x)`.

### `F.min(value)`

`min(x)`.

### `F.max(value)`

`max(x)`.

### `F.make_set(value, max_size=None)`

`make_set(x, max_size)`: distinct values as a list (nulls skipped, empty strings kept).

### `F.make_set_if(value, predicate, max_size=None)`

`make_set_if(x, predicate, max_size)`: distinct values from rows where predicate is true.

### `F.make_list(value, max_size=None)`

`make_list(x, max_size)`: all values as a list, in order.

### `F.make_bag(value)`

`make_bag(dynamic)`: merge property bags into one.

### `F.arg_max(by, *columns)`

Row with the largest `by`. No columns means `*` (all of them).

### `F.arg_min(by, *columns)`

`arg_min(by, cols…)`: the row with the smallest `by`; `F.arg_min(T.Timestamp, STAR)` keeps all columns.

### `F.percentile(value, p=95)`

`percentile(x, p)`: the p-th percentile.

### `F.percentiles(value, *ps)`

`percentiles(x, p1, p2, …)`: several percentiles in one go.

### `F.percentilesw(value, weight, *ps)`

`percentilesw(x, weight, p1, p2, …)`: percentiles where each value counts `weight` times.

### `F.percentilesw_array(value, weight, *ps)`

`percentilesw_array(x, weight, p1, p2, …)`: weighted percentiles as one list.

### `F.stdev(value)`

`stdev(x)`: sample standard deviation.

### `F.variance(value)`

`variance(x)`: sample variance.

### `F.variancepif(value, predicate)`

`variancepif(x, predicate)`: population variance over rows where predicate is true.

### `F.buildschema(value)`

`buildschema(x)`: the smallest schema that fits every dynamic value (not run by the lab).

### `F.take_any(value)`

`take_any(x)`: any one value from the group.

### `F.call(name, *args)`

Call any KQL function by name, e.g. `F.call('iif', c, 1, 0)`.

## 4. Operators

Each operator is a function you pipe into: `Table | where(...) | project(...)`. Every one is also a
method on tables and queries (`Table.where(...).project(...)`); both styles build the same query.
Keyword names become PascalCase column names (`first_seen=` makes `FirstSeen`); use
`.alias("exact")` for an exact name. `render_chart` is the chart operator as a method, because
`Query.render()` returns the KQL text.

### `where(*conditions)`
<sub>`cindertrace.operators`</sub>

Keep rows matching every condition (they're joined with `and`).

### `filter_(*conditions)`
<sub>`cindertrace.operators`</sub>

Keep rows matching every condition (they're joined with `and`).

### `project(*columns, **named)`
<sub>`cindertrace.operators`</sub>

Pick (and optionally rename / compute) columns: `project(T.A, T.B, user=T.AccountName)`.

### `project_away(*columns)`
<sub>`cindertrace.operators`</sub>

Drop columns. Wildcards work: `project_away("InitiatingProcess*")`.

### `project_keep(*columns)`
<sub>`cindertrace.operators`</sub>

`project-keep`: keep only these columns, in their original order (wildcards allowed).

### `project_rename(**renames)`
<sub>`cindertrace.operators`</sub>

`project_rename(User=T.AccountName)` -> `project-rename User = AccountName`.

### `project_reorder(*columns)`
<sub>`cindertrace.operators`</sub>

`project-reorder`: move these columns to the front; the rest follow.

### `extend(*exprs, **named)`
<sub>`cindertrace.operators`</sub>

Add computed columns: `extend(user=F.tostring(T.AccountName))`.

### `summarize(*aggs, by=None, **named)`
<sub>`cindertrace.operators`</sub>

Aggregate: `summarize(F.count(), first_seen=F.min(T.Timestamp), by=[T.DeviceName])`.

### `sort(*columns, order=None, nulls=None)`
<sub>`cindertrace.operators`</sub>

Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.

### `order_by(*columns, order=None, nulls=None)`
<sub>`cindertrace.operators`</sub>

Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.

### `top(n, by, order='desc', nulls=None)`
<sub>`cindertrace.operators`</sub>

`top n by col [desc|asc]`: the n rows with the largest (or smallest) value.

### `take(n=5)`
<sub>`cindertrace.operators`</sub>

`take n`: any n rows (not sorted; use top or sort for 'first').

### `limit(n)`
<sub>`cindertrace.operators`</sub>

`limit n`: the same as take.

### `sample(n)`
<sub>`cindertrace.operators`</sub>

Random rows (rendered as `sample`).

### `distinct(*columns)`
<sub>`cindertrace.operators`</sub>

`distinct cols`: one row per distinct combination; with no columns, `distinct *`.

### `count()`
<sub>`cindertrace.operators`</sub>

As an operator: `| count`. Inside summarize it means the `count()` aggregate.

### `getschema()`
<sub>`cindertrace.operators`</sub>

`getschema`: column names and types of the input instead of its rows.

### `serialize(*exprs, **named)`
<sub>`cindertrace.operators`</sub>

Mark rows as ordered so next()/prev()/row_number() work.

### `join(right, on, kind='inner', hint=None)`
<sub>`cindertrace.operators`</sub>

Join with another table/query.

`kind` defaults to `inner` here, not KQL's `innerunique` (which silently
de-duplicates the left side). Pass `kind=None` to get KQL's default.
`on` takes columns with the same name on both sides, `(left_col, right_col)`
tuples, or `left(A) == right(B)`.

### `join_kind(kind, expr=None, on=None)`
<sub>`cindertrace.operators`</sub>

Original API: `join_kind("inner", OtherQuery, on=T.Col)`.

### `lookup(right, on, kind=None)`
<sub>`cindertrace.operators`</sub>

`lookup`: like a leftouter join against a small dimension table, keys not duplicated.

### `left(column)`
<sub>`cindertrace.operators`</sub>

`$left.Column` for join conditions where the names differ.

### `right(column)`
<sub>`cindertrace.operators`</sub>

Refer to the right side's column in a join condition: `on=[left(A.X) == right(B.Y)]`.

### `union(*tables, kind=None, withsource=None, isfuzzy=None)`
<sub>`cindertrace.operators`</sub>

`union`: rows of several tables or queries together (`withsource=` adds a column naming the source).

### `mv_expand(column=None, to_type=None, limit=None, **named)`
<sub>`cindertrace.operators`</sub>

One row per element of a dynamic array: `mv_expand(T.RecipientDetails)`.

### `mv_apply(*columns, on, to_type=None, **named)`
<sub>`cindertrace.operators`</sub>

Run a small pipeline over each row's array elements, e.g. the top item per row:

mv_apply(x=T.Scores, to_type="long", on=[top(1, col("X"))])

### `parse(source, *pattern, kind=None)`
<sub>`cindertrace.operators`</sub>

`parse(T.ProcessCommandLine, "-enc ", ("Payload", "string"), " ", "*")`.

### `make_series(*aggs, on, step, start=None, end=None, by=None, default=0, **named)`
<sub>`cindertrace.operators`</sub>

`make-series`: aggregate into arrays over evenly spaced time steps, for series_* analysis.

### `render(visualization, **props)`
<sub>`cindertrace.operators`</sub>

Chart hint, always last: `render("timechart", title="Logons")`.

### `as_(name)`
<sub>`cindertrace.operators`</sub>

`as name`: name the result so later steps (or a union) can refer to it.

### `partition(by, *ops, strategy=None)`
<sub>`cindertrace.operators`</sub>

Run a pipeline per group: `partition(T.DeviceName, top(3, T.Timestamp))` = latest 3 per device.

### `top_nested(*levels)`
<sub>`cindertrace.operators`</sub>

Hierarchical top-N: `top_nested(nested(5, T.DeviceName), nested(3, T.AccountName))`.

### `nested(n, of, by=None, order='desc', **named)`
<sub>`cindertrace.operators`</sub>

One level of top_nested. `by` defaults to count(); `n=None` keeps every value.

### `sample_distinct(n, column)`
<sub>`cindertrace.operators`</sub>

`sample-distinct n of col`: up to n distinct values of a column.

### `search(predicate, *, tables=None, case_sensitive=False)`
<sub>`cindertrace.operators`</sub>

Free-text search across columns (and tables). Slow on big tables: scope it first.

### `find(predicate, *, tables, project=None)`
<sub>`cindertrace.operators`</sub>

`find(T.SHA256 == h, tables=[DeviceProcessEvents, DeviceFileEvents])`.

### `top_hitters(n, of, by=None)`
<sub>`cindertrace.operators`</sub>

Most frequent values (or largest sums of `by`). The lab computes it exactly.

### `evaluate(plugin, *args, **hints)`
<sub>`cindertrace.operators`</sub>

Any plugin: `evaluate("autocluster")`, `evaluate("ipv4_lookup", "Ranges", T.IP, col("Net"))`.

Strings are literals here; pass columns as columns.

### `bag_unpack(column, prefix=None)`
<sub>`cindertrace.operators`</sub>

Spread a property bag into columns: `bag_unpack(T.AdditionalFields)`.

### `pivot(column, aggregation=None, *by)`
<sub>`cindertrace.operators`</sub>

One output column per distinct value of `column` (count by default).

### `narrow()`
<sub>`cindertrace.operators`</sub>

Unpivot every row into (Row, Column, Value) triples.

### `as_operator(value)`
<sub>`cindertrace.operators`</sub>

Turn a raw KQL string or an operator into an Operator (raw strings are used verbatim).

### `pascal(name)`
<sub>`cindertrace.operators`</sub>

Keyword names become PascalCase column names: first_seen -> FirstSeen, failures -> Failures.

Names with a leading/trailing underscore are left alone; use .alias("exact") for anything else.

### `colref(value)`
<sub>`cindertrace.operators`</sub>

A column-ish argument: Column/Expr pass through, strings name a column.

## 5. Queries, sources and lets

A `Query` is a source (a table, `datatable`, `print_`, `range_`, `externaldata`…) plus a list of
operators. `let` values are hoisted to the top of the KQL automatically, dependencies first.
`KQLQuery` is another name for `Query`.

### class `Query(source, ops=(), explicit_lets=())` (Node)
<sub>`cindertrace.query`</sub>

An immutable pipeline. `query | op` returns a new Query.

- `.pipe(*operators)`: Add several operators at once: `q.pipe(a, b)` is `q | a | b`.
- `.children()`: The source and operators (for walking the syntax tree).
- `.table` *(property)*: The Table class this query starts from, or None (datatable, print, …).
- `.lets()`: Every let this query needs, dependencies first.
- `.render(pretty=False, inline=False, indent=0)`: The KQL text on one line (pretty=True for one operator per line).

  inline=True leaves out the let statements, for embedding inside another query.
- `.kql(pretty=True)`: The finished query text (pretty-printed by default).
- `.run(engine, **kwargs)`: Execute against an engine (LabEngine, DefenderEngine, LogAnalyticsEngine...).
- `.validate(**kwargs)`: Check the query against the schema; returns a ValidationReport.
- `.where(*conditions)`: Keep rows matching every condition (they're joined with `and`).
- `.project(*columns, **named)`: Pick (and optionally rename / compute) columns: `project(T.A, T.B, user=T.AccountName)`.
- `.project_away(*columns)`: Drop columns. Wildcards work: `project_away("InitiatingProcess*")`.
- `.project_keep(*columns)`: `project-keep`: keep only these columns, in their original order (wildcards allowed).
- `.project_rename(**renames)`: `project_rename(User=T.AccountName)` -> `project-rename User = AccountName`.
- `.project_reorder(*columns)`: `project-reorder`: move these columns to the front; the rest follow.
- `.extend(*exprs, **named)`: Add computed columns: `extend(user=F.tostring(T.AccountName))`.
- `.summarize(*aggs, by=None, **named)`: Aggregate: `summarize(F.count(), first_seen=F.min(T.Timestamp), by=[T.DeviceName])`.
- `.sort(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.order_by(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.top(n, by, order='desc', nulls=None)`: `top n by col [desc|asc]`: the n rows with the largest (or smallest) value.
- `.take(n=5)`: `take n`: any n rows (not sorted; use top or sort for 'first').
- `.limit(n)`: `limit n`: the same as take.
- `.sample(n)`: Random rows (rendered as `sample`).
- `.distinct(*columns)`: `distinct cols`: one row per distinct combination; with no columns, `distinct *`.
- `.count()`: As an operator: `| count`. Inside summarize it means the `count()` aggregate.
- `.getschema()`: `getschema`: column names and types of the input instead of its rows.
- `.serialize(*exprs, **named)`: Mark rows as ordered so next()/prev()/row_number() work.
- `.join(right, on, kind='inner', hint=None)`: Join with another table/query.

  `kind` defaults to `inner` here, not KQL's `innerunique` (which silently
  de-duplicates the left side). Pass `kind=None` to get KQL's default.
  `on` takes columns with the same name on both sides, `(left_col, right_col)`
  tuples, or `left(A) == right(B)`.
- `.lookup(right, on, kind=None)`: `lookup`: like a leftouter join against a small dimension table, keys not duplicated.
- `.union(*tables, kind=None, withsource=None, isfuzzy=None)`: `union`: rows of several tables or queries together (`withsource=` adds a column naming the source).
- `.mv_expand(column=None, to_type=None, limit=None, **named)`: One row per element of a dynamic array: `mv_expand(T.RecipientDetails)`.
- `.mv_apply(*columns, on, to_type=None, **named)`: Run a small pipeline over each row's array elements, e.g. the top item per row:

  mv_apply(x=T.Scores, to_type="long", on=[top(1, col("X"))])
- `.parse(source, *pattern, kind=None)`: `parse(T.ProcessCommandLine, "-enc ", ("Payload", "string"), " ", "*")`.
- `.make_series(*aggs, on, step, start=None, end=None, by=None, default=0, **named)`: `make-series`: aggregate into arrays over evenly spaced time steps, for series_* analysis.
- `.render_chart(visualization, **props)`: Chart hint, always last: `render("timechart", title="Logons")`.
- `.as_(name)`: `as name`: name the result so later steps (or a union) can refer to it.
- `.evaluate(plugin, *args, **hints)`: Any plugin: `evaluate("autocluster")`, `evaluate("ipv4_lookup", "Ranges", T.IP, col("Net"))`.

  Strings are literals here; pass columns as columns.
- `.bag_unpack(column, prefix=None)`: Spread a property bag into columns: `bag_unpack(T.AdditionalFields)`.
- `.pivot(column, aggregation=None, *by)`: One output column per distinct value of `column` (count by default).
- `.narrow()`: Unpivot every row into (Row, Column, Value) triples.
- `.partition(by, *ops, strategy=None)`: Run a pipeline per group: `partition(T.DeviceName, top(3, T.Timestamp))` = latest 3 per device.
- `.top_nested(*levels)`: Hierarchical top-N: `top_nested(nested(5, T.DeviceName), nested(3, T.AccountName))`.
- `.sample_distinct(n, column)`: `sample-distinct n of col`: up to n distinct values of a column.
- `.search(predicate, *, tables=None, case_sensitive=False)`: Free-text search across columns (and tables). Slow on big tables: scope it first.
- `.top_hitters(n, of, by=None)`: Most frequent values (or largest sums of `by`). The lab computes it exactly.

### `as_query(value)`
<sub>`cindertrace.query`</sub>

Turn a Table class/instance, let, datatable, union or Query into a Query.

### `let(*args, materialize=False, **kwargs)`
<sub>`cindertrace.query`</sub>

Bind names.

* `let("Hashes", [...])` returns one reference you can use in expressions or pipe from.
* `let({"A": ..., "B": ...})` / `let(A=..., B=...)` returns a LetBlock;
  `block.A` is a reference and `block + Table | ...` prepends them.

Lets you reference are hoisted automatically, so prepending is optional.

### class `LetBlock(lets)`
<sub>`cindertrace.query`</sub>

Several lets at once. `let({...}) + Table` prepends them (the original API).

- `.render()`: The let statements as KQL text, one per line.

### `datatable(columns, rows)`
<sub>`cindertrace.query`</sub>

Inline table: `datatable({"User": "string", "Score": "long"}, [{"User": "a", "Score": 1}])`.

### `print_(*exprs, **named)`
<sub>`cindertrace.query`</sub>

`print`: a one-row table of expressions, e.g. `print_(x=F.now())`; handy for testing functions.

### `range_(column, start, stop, step)`
<sub>`cindertrace.query`</sub>

`range x from 1 to 10 step 1`: a one-column table of values.

### `externaldata(columns, uris, format=None, **props)`
<sub>`cindertrace.query`</sub>

External file as a table: `externaldata({"Ip": "string"}, url, format="csv", ignoreFirstRecord=True)`.

### `let_function(name, params, body)`
<sub>`cindertrace.query`</sub>

Define a KQL function. `body` gets one column reference per parameter.

    is_admin_port = let_function("IsAdminPort", {"port": "long"},
                                 lambda port: port.in_(22, 3389, 5985))
    T | where(is_admin_port(T.RemotePort))

Return a query from `body` for a tabular function.

### class `FunctionLet(name, params, body)` (LetRef, Node)
<sub>`cindertrace.query`</sub>

A `let` function. Build with :func:`let_function`; call it like a function.

- `.definition(pretty=False)`: The `let name = (params) { body };` statement.
- `.render()`: The function's name, as used where it's called.

### class `ExternalData(columns, uris, props)` (Source)
<sub>`cindertrace.query`</sub>

`externaldata(Ip:string) ["https://.../iocs.csv"] with (format="csv")`.

Handy for IOC feeds. In the lab, register what each URI should return with
`store.register_external(uri, rows_or_local_path)`; local paths also work directly.

- `.render(pretty=False, indent=0)`: The `externaldata (...) [uris] with (...)` text.
- `.where(*conditions)`: Keep rows matching every condition (they're joined with `and`).
- `.project(*columns, **named)`: Pick (and optionally rename / compute) columns: `project(T.A, T.B, user=T.AccountName)`.
- `.project_away(*columns)`: Drop columns. Wildcards work: `project_away("InitiatingProcess*")`.
- `.project_keep(*columns)`: `project-keep`: keep only these columns, in their original order (wildcards allowed).
- `.project_rename(**renames)`: `project_rename(User=T.AccountName)` -> `project-rename User = AccountName`.
- `.project_reorder(*columns)`: `project-reorder`: move these columns to the front; the rest follow.
- `.extend(*exprs, **named)`: Add computed columns: `extend(user=F.tostring(T.AccountName))`.
- `.summarize(*aggs, by=None, **named)`: Aggregate: `summarize(F.count(), first_seen=F.min(T.Timestamp), by=[T.DeviceName])`.
- `.sort(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.order_by(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.top(n, by, order='desc', nulls=None)`: `top n by col [desc|asc]`: the n rows with the largest (or smallest) value.
- `.take(n=5)`: `take n`: any n rows (not sorted; use top or sort for 'first').
- `.limit(n)`: `limit n`: the same as take.
- `.sample(n)`: Random rows (rendered as `sample`).
- `.distinct(*columns)`: `distinct cols`: one row per distinct combination; with no columns, `distinct *`.
- `.count()`: As an operator: `| count`. Inside summarize it means the `count()` aggregate.
- `.getschema()`: `getschema`: column names and types of the input instead of its rows.
- `.serialize(*exprs, **named)`: Mark rows as ordered so next()/prev()/row_number() work.
- `.join(right, on, kind='inner', hint=None)`: Join with another table/query.

  `kind` defaults to `inner` here, not KQL's `innerunique` (which silently
  de-duplicates the left side). Pass `kind=None` to get KQL's default.
  `on` takes columns with the same name on both sides, `(left_col, right_col)`
  tuples, or `left(A) == right(B)`.
- `.lookup(right, on, kind=None)`: `lookup`: like a leftouter join against a small dimension table, keys not duplicated.
- `.union(*tables, kind=None, withsource=None, isfuzzy=None)`: `union`: rows of several tables or queries together (`withsource=` adds a column naming the source).
- `.mv_expand(column=None, to_type=None, limit=None, **named)`: One row per element of a dynamic array: `mv_expand(T.RecipientDetails)`.
- `.mv_apply(*columns, on, to_type=None, **named)`: Run a small pipeline over each row's array elements, e.g. the top item per row:

  mv_apply(x=T.Scores, to_type="long", on=[top(1, col("X"))])
- `.parse(source, *pattern, kind=None)`: `parse(T.ProcessCommandLine, "-enc ", ("Payload", "string"), " ", "*")`.
- `.make_series(*aggs, on, step, start=None, end=None, by=None, default=0, **named)`: `make-series`: aggregate into arrays over evenly spaced time steps, for series_* analysis.
- `.render_chart(visualization, **props)`: Chart hint, always last: `render("timechart", title="Logons")`.
- `.as_(name)`: `as name`: name the result so later steps (or a union) can refer to it.
- `.evaluate(plugin, *args, **hints)`: Any plugin: `evaluate("autocluster")`, `evaluate("ipv4_lookup", "Ranges", T.IP, col("Net"))`.

  Strings are literals here; pass columns as columns.
- `.bag_unpack(column, prefix=None)`: Spread a property bag into columns: `bag_unpack(T.AdditionalFields)`.
- `.pivot(column, aggregation=None, *by)`: One output column per distinct value of `column` (count by default).
- `.narrow()`: Unpivot every row into (Row, Column, Value) triples.
- `.partition(by, *ops, strategy=None)`: Run a pipeline per group: `partition(T.DeviceName, top(3, T.Timestamp))` = latest 3 per device.
- `.top_nested(*levels)`: Hierarchical top-N: `top_nested(nested(5, T.DeviceName), nested(3, T.AccountName))`.
- `.sample_distinct(n, column)`: `sample-distinct n of col`: up to n distinct values of a column.
- `.search(predicate, *, tables=None, case_sensitive=False)`: Free-text search across columns (and tables). Slow on big tables: scope it first.
- `.top_hitters(n, of, by=None)`: Most frequent values (or largest sums of `by`). The lab computes it exactly.

## 6. Validation

Before a query is sent, the validator follows the columns through every step. Unknown columns,
wrong argument counts and similar mistakes are errors (the query is not sent); questionable but
valid patterns are warnings.

### `validate(query, registry=None, *, lint=True)`
<sub>`cindertrace.validate`</sub>

Check a query. `registry` (a SchemaRegistry) resolves tables given only by name.

### class `ValidationReport(issues=[], columns=None)`
<sub>`cindertrace.validate`</sub>

ValidationReport(issues: 'list[Issue]' = <factory>, columns: 'dict[str, KqlType | None] | None' = None)

- `.errors` *(property)*: Issues that stop the query from being sent.
- `.warnings` *(property)*: Lint findings: the query runs, but may not do what you mean.
- `.ok` *(property)*: True when there are no errors.
- `.raise_for_errors()`: Raise QueryValidationError listing the errors, or return self.

### class `Issue(level, message, step=None, operator='')`
<sub>`cindertrace.validate`</sub>

Issue(level: 'str', message: 'str', step: 'int | None' = None, operator: 'str' = '')

### `merge_join_columns(left, right, lookup_keys=None)`
<sub>`cindertrace.validate`</sub>

KQL's join naming: right-side duplicates get a numeric suffix (DeviceName -> DeviceName1).

## 7. Engines

An engine runs a query and returns a `ResultSet`. Query engines are read-only: they refuse
control commands (anything starting with `.`). `KustoLoader` is separate and is the only part that
writes, and only into its own folder.

### class `Engine(*, validate=True, registry=None)`
<sub>`cindertrace.engine.base`</sub>

Base class. Subclasses implement `_run(kql_text, timespan)`.

- `.prepare(query)`: Validate (errors stop the run, warnings don't) and render. Plain strings pass through.
- `.execute(query, *, timespan=None, **kwargs)`: Validate, render and run a query; return a ResultSet. Refuses control commands.

### class `LabEngine(store=None, *, now=None, seed=0)`
<sub>`cindertrace.engine.local`</sub>

Execute queries locally.

`now` pins `ago()`/`now()` so results are reproducible (defaults to the
store's `now` if it has one, else the real clock). `seed` drives `sample`.

- `.execute(query, **_)`: Run a query on the store's data with Kusto's rules and return a ResultSet.
- `.explain(query)`: Text showing what each step does and what was pushed down to SQLite.

### class `DefenderEngine(credential=None, *, tenant_id=None, client_id=None, client_secret=None, url='https://graph.microsoft.com/v1.0/security/runHuntingQuery', scope='https://graph.microsoft.com/.default', timeout=300, max_retries=3, validate=True, registry=None, transport=None)` (Engine)
<sub>`cindertrace.engine.defender`</sub>

Base class. Subclasses implement `_run(kql_text, timespan)`.

### class `LogAnalyticsEngine(workspace_id, credential=None, *, additional_workspaces=None, default_timespan=datetime.timedelta(days=1), server_timeout=180, url='https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query', timeout=300, max_retries=3, transport=None, validate=True, registry=None)`
<sub>`cindertrace.engine.azure`</sub>

Microsoft Sentinel / Log Analytics (tables like SigninLogs, SecurityEvent, DeviceEvents).

### class `KustoEngine(cluster, database, credential=None, *, timeout=300, max_retries=3, transport=None, validate=True, registry=None)`
<sub>`cindertrace.engine.azure`</sub>

Azure Data Explorer (or any Kusto endpoint) over the v1 REST query API.

### class `KustoLoader(cluster, database, credential=None, *, transport=None, timeout=300, folder='cindertrace')`
<sub>`cindertrace.engine.kusto_loader`</sub>

Upload lab tables into an Azure Data Explorer database (test databases only).

Creates, fills and drops tables only inside its own folder (`cindertrace`) and refuses to touch
any table outside it. The query engines stay read-only; this is the one part that writes.

- `.tables()`: Every table in the database -> its folder.
- `.own_tables()`: Names of the tables in the cindertrace folder.
- `.create_table(name, columns, *, replace=False, existing=None)`: Create (or with replace=True, recreate) a table in the cindertrace folder.
- `.append(name, columns, rows, chunk=1000)`: Inline-ingest rows (CSV, in chunks). Returns the number of rows sent.
- `.drop_table(name)`: Drop one table, only if it is in the cindertrace folder.
- `.drop_all()`: Drop every table in the cindertrace folder (and nothing else).
- `.upload_store(store, tables=None, *, replace=True, skip_empty=True, progress=None)`: Create each table (replacing earlier uploads) and fill it. Returns rows per table.

### `to_csv_lines(columns, rows)`
<sub>`cindertrace.engine.kusto_loader`</sub>

Rows as CSV text in the formats Kusto's inline ingestion expects.

### `ensure_read_only(text)`
<sub>`cindertrace.engine.base`</sub>

Refuse control commands (`.drop`, `.set`...). Queries can't change data; commands can.

### `iso8601_timespan(value)`
<sub>`cindertrace.engine.base`</sub>

timedelta -> 'P7D'; (start, end) datetimes -> 'start/end'; strings pass through.

### `parse_hunting_response(data)`
<sub>`cindertrace.engine.defender`</sub>

`{"schema": [{"name","type"}], "results": [{...}]}` -> ResultSet.

### `parse_kusto_v1_response(data)`
<sub>`cindertrace.engine.azure`</sub>

The first table of a v1 response is the query's primary result.

### `parse_log_analytics_response(data)`
<sub>`cindertrace.engine.azure`</sub>

Turn a Log Analytics query response into a ResultSet.

## 8. Signing in

Sign-in to Microsoft Entra ID using only the standard library. Tokens are cached in
`~/.cindertrace/tokens.json` (readable by you only; `CINDERTRACE_TOKEN_CACHE=off` disables it).
`credential_from_env()` picks a credential from environment variables:

| Variable | Meaning |
|---|---|
| `CINDERTRACE_TENANT_ID` | directory (tenant) ID, or `organizations` / `common` |
| `CINDERTRACE_CLIENT_ID` | application (client) ID of the app registration |
| `CINDERTRACE_CLIENT_SECRET` | if set, app-only sign-in with this secret instead of a person signing in |
| `CINDERTRACE_TOKEN_CACHE` | `off` to keep nothing on disk |

`AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` are used when the `CINDERTRACE_`
ones aren't set. Without a secret, sign-in opens the browser on a desktop and uses a device code
over SSH or on a machine with no display (`credential_from_env(interactive="device")` forces it).

### `credential_from_env(*, interactive='auto', **kwargs)`
<sub>`cindertrace.auth`</sub>

Pick a credential from CINDERTRACE_TENANT_ID / _CLIENT_ID / _CLIENT_SECRET (or AZURE_* equivalents).

With a secret: SecretCredential. Otherwise `interactive`: "browser", "device", or "auto"
(browser when a desktop session is likely, device code otherwise).

### class `BrowserCredential(tenant_id, client_id, *, port=0, open_browser=True, on_url=None, wait=300, **kwargs)`
<sub>`cindertrace.auth`</sub>

Sign in through the browser; Entra ID sends the code back to http://localhost:<port>.

Your app registration needs the "Mobile and desktop applications" platform with the
redirect URI `http://localhost`. The code is protected with PKCE and a random state.

### class `DeviceCodeCredential(tenant_id, client_id, *, prompt=None, sleep=sleep, **kwargs)`
<sub>`cindertrace.auth`</sub>

Sign in on another device: shows a code and a URL, waits for you to finish.

### class `SecretCredential(tenant_id, client_id, client_secret, **kwargs)`
<sub>`cindertrace.auth`</sub>

App-only sign-in with a client secret (application permissions).

### class `StaticTokenCredential(token, expires_on=None)`
<sub>`cindertrace.auth`</sub>

A token you already have (from a portal or another tool). Useful for one-off tests.

- `.get_token(*scopes)`: Return the fixed token, whatever the scope.

### class `TokenCache(path='~/.cindertrace/tokens.json')`
<sub>`cindertrace.auth`</sub>

Refresh tokens (and unexpired access tokens) on disk, file mode 0600.

- `.get(key)`: The cached entry for a key, or None.
- `.put(key, entry)`: Store an entry (the file is kept readable by you only).
- `.remove(key=None)`: Forget one key, or everything when key is None.

### class `AccessToken(token, expires_on)`
<sub>`cindertrace.auth`</sub>

AccessToken(token: 'str', expires_on: 'float')

### `kusto_scope(cluster)`
<sub>`cindertrace.auth`</sub>

The token scope for a Kusto cluster: `<cluster>/.default`.

## 9. Settings files

`load_env` reads a `.env`-style file into the environment the same way on macOS, Linux and Windows.
A variable that is already set wins over the file, and a file can't hold a secret. From a terminal,
`--env-file PATH` loads one before any command, and `cindertrace env export` prints it for your shell.

### `load_env(path='.env', *, override=False, environ=None)`
<sub>`cindertrace.envfile`</sub>

Load a settings file into the environment (`os.environ` by default) and return what was set.

A variable already in the environment is kept unless `override=True`, so a one-off `export`
or `$env:NAME = ...` in the terminal still wins over the file.

### `read_env_file(path, *, allow_secrets=False)`
<sub>`cindertrace.envfile`</sub>

Read a settings file (UTF-8, with or without a byte-order mark, any line endings).

### `parse_env(text, *, source='<text>', allow_secrets=False)`
<sub>`cindertrace.envfile`</sub>

Parse settings-file text into `{name: value}`. `source` names the file in error messages.

Raises :class:`EnvFileError` for a line that isn't `NAME=value` and :class:`SecretInEnvFileError`
for a secret (unless `allow_secrets`, which only tests should use).

### `shell_exports(values, shell='sh')`
<sub>`cindertrace.envfile`</sub>

Lines that set these variables in a shell: `sh`/`bash`/`zsh`, `pwsh`/`powershell` or `cmd`.

Every value is quoted for that shell, so nothing in it is run or expanded.

### `check_settings(path=None, environ=None)`
<sub>`cindertrace.envfile`</sub>

Where each known setting (and each name in the file) comes from. Never includes values.

### class `EnvSetting(name, source, description='')`
<sub>`cindertrace.envfile`</sub>

One row of `cindertrace env check`: a setting, where its value comes from, and what it's for.

### `is_secret_name(name)`
<sub>`cindertrace.envfile`</sub>

True for names that hold secrets (ending in SECRET, PASSWORD, PASSWD or _TOKEN).

## 10. Results

Every engine returns a `ResultSet`: the rows as dicts with Python types (datetimes, timedeltas,
lists/dicts for dynamic), plus the query that produced them. It is a `Hearth`, so everything in
the next section works on results too.

### class `ResultSet(columns, rows, *, query=None, source='', visualization=None, stats=None)` (Hearth)
<sub>`cindertrace.results`</sub>

What every engine returns: a Hearth plus where it came from.

All the Hearth methods work (`groupby`, `merge`, `rs["Col"] > 3`...), and on top:
`check()` against IOC lists, `compare()` against a baseline, `assert_matches()` for tests.

- `.group_count(column)`: value -> number of rows, for one column.
- `.check(column, against, *, case_sensitive=False)`: Which of `against` (IOCs, expected hosts, ...) appear in `column`.
- `.pivots()`: The hunts this result can lead to: each takes a kind of value (users, IPs, hashes...) found here.
- `.pivot(hunt, *, column=None, **params)`: The next hunt, filled in with values from this result: `rs.pivot("inbox_rules").run(engine)`.

  Narrow the rows first to follow only some of them: `rs[rs["RuleName"] == "."].pivot(...)`.
  `column=` names the column to take values from instead of finding it; other keywords go to the hunt.
- `.compare(other, key=None, ignore=())`: Diff against another result (a baseline, yesterday's run, the lab expectation).

  With `key`, rows are matched by those columns and changed values are reported;
  without it, whole rows are compared as a multiset.
- `.assert_matches(expected, *, ordered=False)`: For tests of your hunts: fail with a readable diff if rows differ.

### class `IocCheck(column, hits, misses)`
<sub>`cindertrace.results`</sub>

IocCheck(column: 'str', hits: 'dict[Any, list[dict[str, Any]]]', misses: 'list[Any]')

- `.found` *(property)*: Indicators that appeared in the results.
- `.summary()`: How many indicators were found, then each hit (with its row count) and each miss.
- `.show(file=None)`: Print summary().

### class `ResultDiff(added, removed, changed=[], keys=[])`
<sub>`cindertrace.results`</sub>

ResultDiff(added: 'list[dict[str, Any]]', removed: 'list[dict[str, Any]]', changed: 'list[tuple[dict[str, Any], dict[str, tuple[Any, Any]]]]' = <factory>, keys: 'list[str]' = <factory>)

- `.same` *(property)*: True when nothing was added, removed or changed.
- `.summary()`: Counts of added, removed and changed rows, then up to 20 examples of each.
- `.show(file=None)`: Print summary().

### `coerce_value(value, kql_type)`
<sub>`cindertrace.results`</sub>

Turn API/JSON values into Python ones (ISO strings -> datetime, etc.).

### `parse_datetime(text)`
<sub>`cindertrace.results`</sub>

Parse the datetime text Kusto returns (7 fractional digits, trailing Z) to a UTC datetime.

### `parse_dotnet_timespan(text)`
<sub>`cindertrace.results`</sub>

'1.02:03:04.5' -> timedelta.

## 11. Hearth: analysis in Python

`Hearth` is cindertrace's table class for working with data in Python: filter with masks, group,
count, pivot, merge, and save. `h["Col"]` is a `Series`; comparing a Series gives a `Mask` you
index with (`h[h["Failures"] > 10]`); combine masks with `&`, `|`, `~`.

### class `Hearth(columns=(), rows=())`
<sub>`cindertrace.hearth`</sub>

cindertrace's table class: typed columns plus rows as dicts.

Every query result is one (ResultSet extends it). Index with a column name for a Series, with a
Mask for rows, or with a list of names for columns. Pipe cindertrace operators straight into it
(`h | where(...)`) to run them with Kusto's rules in the lab engine.

- `.from_records(records, columns=None)` *(classmethod)*: Build from a list of dicts; column types are inferred unless given.
- `.from_csv(path, mapping=None, *, delimiter=',')` *(classmethod)*: Read a CSV. With a CsvMapping, headers are renamed and values typed on the way in.
- `.columns` *(property)*: Column names, in order.
- `.shape` *(property)*: (rows, columns).
- `.empty` *(property)*: True when there are no rows.
- `.series(name)`: One column as a Series (the same as `h[name]`).
- `.column(name)`: One column's values as a plain list.
- `.first()`: The first row as a dict, or None.
- `.scalar()`: The single value of a 1-row, 1-column frame (e.g. after `| count`).
- `.head(n=5)`: The first n rows.
- `.tail(n=5)`: The last n rows.
- `.select(*columns)`: Only these columns, in this order.
- `.drop(*columns)`: All columns except these.
- `.rename(mapping=None, **new_to_old)`: `rename({"old": "new"})` or `rename(New="old")`.
- `.filter(predicate)`: Keep rows by a function of the row, a boolean mask, or a cindertrace expression.
- `.assign(**columns)`: New or replaced columns from a function of the row, a list, a Series, an expression or a constant.
- `.sort_by(column, descending=False)`: Sorted by one or more columns (descending per column if given a list). Nulls go last.
- `.sort_values(by, ascending=True)`: Sorted by columns, `ascending=True` by default (or a list, one per column).
- `.drop_duplicates(subset=None)`: Without repeated rows (compared on subset columns, or all).
- `.dropna(subset=None)`: Without rows that have a null (in subset columns, or any column).
- `.fillna(value)`: Nulls replaced by value.
- `.apply(fn)`: fn(row dict) for every row, as a list.
- `.groupby(*keys)`: Group rows by key columns; follow with .size(), .agg(...), or iterate.
- `.value_counts(column)`: A Hearth of each value in a column and how often it appears, most frequent first.
- `.unique(column)`: Distinct values of a column.
- `.nunique(column)`: Number of distinct values in a column.
- `.describe()`: count / mean / std / min / 25% / 50% / 75% / max for every numeric column.
- `.pivot_table(index, columns, values=None, aggfunc='count', fill_value=None)`: Cross-table: one row per index value, one column per value of `columns`, cells from aggfunc.

  aggfunc is 'count', 'size', 'sum', 'mean', 'median', 'min', 'max', 'std', 'nunique', 'first', 'last',
  or a function that takes a list of values.
- `.merge(other, on=None, *, left_on=None, right_on=None, how='inner', suffixes=('', '_right'))`: Join two Hearths: how = inner | left | right | outer.
- `.concat(frames)` *(staticmethod)*: Stack several Hearths into one (columns are merged by name).
- `.pipe(*operators, store=None)`: Run cindertrace operators on this frame. `store` lets joins reach other lab tables.
- `.to_view(store, name)`: Register this Hearth as a view in a LabStore, so queries can use it by name.
- `.to_dicts()`: Rows as a list of dicts (copies).
- `.to_records()`: same as `.to_dicts`.
- `.to_hearth()`: A plain Hearth copy (drops ResultSet's query/source details).
- `.to_csv(path=None, mapping=None)`: CSV text (also written to `path` if given). `mapping` (a CsvExport) controls output.
- `.to_json(path=None)`: JSON with column types, so from_json gets the same types back. Writes to path if given.
- `.from_json(path_or_text)` *(classmethod)*: Read what to_json wrote, from a path or a JSON string.
- `.table(max_rows=25, max_width=40, color=False, title=None, total_width=None)`: The box-drawn table as a string (what show() prints).
- `.show(max_rows=25, max_width=40, title=None, file=None, *, vertical=False, skip_empty=False)`: Print as a table, or with vertical=True one `Column: value` block per row (for wide results).

  skip_empty=True leaves out empty and null values in the vertical view.
- `.vertical(max_rows=25, *, title=None, skip_empty=False, color=False)`: Each row as aligned `Column: value` lines, values in full.

### class `Series(name, values)`
<sub>`cindertrace.hearth`</sub>

One column. Comparisons give a boolean mask you can index a Hearth with.

- `.tolist()`: The values as a plain list.
- `.isin(values)`: Mask: value is one of the given values.
- `.isnull()`: Mask: value is None.
- `.notnull()`: Mask: value is not None.
- `.contains(sub, case=False)`: Mask: text contains sub (case-insensitive unless case=True).
- `.startswith(prefix, case=False)`: Mask: text starts with prefix (case-insensitive unless case=True).
- `.apply(fn)`: A new Series with fn applied to every value.
- `.count()`: Number of non-null values.
- `.sum()`: Sum of the non-null values.
- `.mean()`: Average of the non-null values, or None.
- `.min()`: Smallest non-null value, or None.
- `.max()`: Largest non-null value, or None.
- `.nunique()`: Number of distinct non-null values.
- `.unique()`: Distinct values in first-seen order.
- `.value_counts()`: value -> how many times it appears, most frequent first.

### class `Mask` (list)
<sub>`cindertrace.hearth`</sub>

A list of booleans from a Series comparison. Combine with & | ~.

### class `GroupBy(frame, keys)`
<sub>`cindertrace.hearth`</sub>

Rows of a Hearth split by key columns. Get one with `h.groupby('A', 'B')`.

- `.agg(**named)`: `agg(total=("Failures", "sum"), users=("AccountName", "nunique"))`.
- `.size(name='count')`: A Hearth with one row per group: the keys plus a row count column.
- `.count(name='count')`: same as `.size`.
- `.apply(fn)`: group key -> fn(group as a Hearth).

## 12. The lab

Local data for the lab engine: fake Defender data with a shared set of users and devices,
planted attack scenarios, your own rows and CSVs, or snapshots from a real engine.

### class `LabStore(registry=None, now=None)`
<sub>`cindertrace.lab.store`</sub>

In-memory tables, views and external data for the lab engine.

Fill it with fake data (`LabStore.fake()`), your own rows (`add_table`), CSVs (`load_csv`),
or results from a real engine (`snapshot`). Pin `now` so ago() is reproducible.
`save`/`load` keep it on disk as JSON.

- `.read(name)`: (column types, rows) of a table or view.
- `.names()`: Stored tables (views are listed by `views()`).
- `.rows(name)`: The rows of a table or view.
- `.hearth(name)`: A table or view as a Hearth.
- `.schema()`: A SchemaRegistry with the registry's tables plus everything stored here and every view, for `validate(query, store.schema())`.
- `.add_table(name, columns=None, rows=())`: Create or replace a table. Columns default to the registry's schema.
- `.insert(name, rows)`: Append rows (missing columns become null, values coerced to the column type).
- `.drop(name)`: Remove a table.
- `.clear()`: Remove every table and view.
- `.create_view(name, source)`: A named table computed from something else:

  * a query (`L | where(...)`): re-run each time the view is read, so it follows the data
  * a Hearth / ResultSet: a fixed table
  * a function `store -> query or Hearth`: called each time it is read
- `.drop_view(name)`: Remove a view.
- `.views()`: Names of the views.
- `.materialize(name, as_name=None)`: Store a view's current rows as a real table (under `as_name` or replacing the view).
- `.register_external(uri, source)`: What `externaldata` should return for `uri` in the lab: rows (dicts or lists) or a local file path (CSV, TSV, JSON array or JSON lines).
- `.external_rows(uri, columns, props)`: Rows for an externaldata URI (registered with register_external, or a local file).
- `.load_result(name, result, replace=True)`: Store a ResultSet as a table (replacing it, or appending when replace=False).
- `.snapshot(engine, query, name=None, **kwargs)`: Run a query on a real engine and keep the rows here, e.g. a day of DeviceLogonEvents.
- `.load_csv(name, path, columns=None, mapping=None, *, delimiter=',', replace=False)`: Load a CSV into a table.

  `mapping`: a CsvMapping (renames, types, date formats, defaults), or `"auto"` to match
  headers to the table's columns ignoring case/spaces/punctuation and type the values.
  Without a mapping, headers must already equal column names.
- `.overlay()`: A store that reads through to this one but keeps its own writes.
- `.save(directory)`: Write every table (and the pinned now) to a folder as JSON. Returns the folder.
- `.load(directory, registry=None)` *(classmethod)*: Read a folder written by save().
- `.copy_into(other)`: Copy every table (and the pinned time) into another store, e.g. a SqliteStore.
- `.fake(rows=200, *, seed=7, days=7, now=None, tables=None, registry=None, **kwargs)` *(classmethod)*: A store full of linked, realistic-looking Defender data.
- `.summary()`: One line per table (name, rows, columns), then the views.

### class `SqliteStore(path=':memory:', registry=None, now=None)` (LabStore)
<sub>`cindertrace.lab.sqlite`</sub>

The same lab as LabStore, kept in a SQLite file (or in memory).

Leading where() filters run inside SQLite when that gives exactly Kusto's answer; the rest runs
in Python. `map_table` exposes existing SQL tables read-only; `sql()` runs raw SQL.

- `.now` *(property)*: The pinned 'now' (saved in the file), or None for the real clock.
- `.close()`: Close the database file.
- `.sql_tables()`: Tables and views in the SQLite file that cindertrace doesn't manage.
- `.map_table(sql_table, name=None, columns=None, *, types=None, conversions=None)`: Expose an existing SQL table or view under a cindertrace table name.

  `columns`: {cindertrace_name: sql_column} or {name: (sql_column, type[, conversion])}.
  Without it every SQL column is mapped under its own name, typed from the declared SQL type
  or from the registry if `name` is a known table. `conversions`: "iso", "unix",
  "unix_ms", "json" or "bool" for columns stored in other formats.
- `.unmap_table(name)`: Forget a mapping made with map_table (the SQL table is untouched).
- `.sql(statement, params=())`: Run SQL directly. SELECTs come back as a Hearth; other statements are committed.
- `.explain(name, condition, const=None)`: The SQL a where-condition on `name` would push down, and what stays in Python.
- `.read_filtered(name, condition, const)`: (columns, rows, leftover_condition, sql) with the translatable part done in SQL, or None.

### class `CsvMapping(columns=None, *, types=None, defaults=None, datetime_format=None, keep_unmapped=False, auto=True, null_values=('', 'null', 'NULL', 'None', 'N/A', 'n/a', '-'), errors='raise', timezone=datetime.timezone.utc)`
<sub>`cindertrace.lab.csvmap`</sub>

How CSV columns become table columns: renames, types, date formats, defaults.

`CsvMapping({'Time': Col('Timestamp', fmt='%d/%m/%Y %H:%M')}, types={...})`. With auto=True,
headers that match a table column ignoring case and punctuation map themselves. `report()`
shows what maps where.

- `.for_table(table, columns=None, **kwargs)` *(classmethod)*: Types (and auto-matched names) come from a Table class or a {column: type} dict.
- `.resolve(headers)`: header -> Col for every header that maps somewhere.
- `.report(path_or_headers)`: Which headers matched which columns, which were ignored, which columns stay empty.
- `.apply(records)`: Map raw CSV records to (column types, typed rows).
- `.convert(raw, col, kql_type)`: Convert one raw value for a column (used by apply).
- `.parse_datetime(text, fmt)`: Parse date text with a strptime format, ISO 8601, or 'unix'/'unix_ms'.

### class `Col(target, type=None, format=None, transform=None, default=None)`
<sub>`cindertrace.lab.csvmap`</sub>

How one CSV column becomes one table column.

### class `CsvExport(columns=None, *, datetime_format='%Y-%m-%dT%H:%M:%SZ', null='')`
<sub>`cindertrace.lab.csvmap`</sub>

Control CSV output: which columns, in what order, under which headers, date format.

- `.export(frame)`: (header, rows) ready for csv.writer.

### `read_csv_records(path, delimiter=',')`
<sub>`cindertrace.lab.csvmap`</sub>

Read a CSV file into a list of dicts (all values as text).

### Scenarios

### class `Scenario(name, description, iocs=[], victims=[], rows=[])`
<sub>`cindertrace.lab.scenarios`</sub>

Scenario(name: 'str', description: 'str', iocs: 'dict[str, Any]' = <factory>, victims: 'dict[str, Any]' = <factory>, rows: 'dict[str, int]' = <factory>)

### `plant_phishing_attachment(store, *, seed=99, at=None, sender='billing@invoices-fabrikarn.com', file_name='Invoice_88213.docm', c2_ip='185.220.101.47', extra_recipients=2)`
<sub>`cindertrace.lab.scenarios`</sub>

A macro document is mailed to a few users; one opens it, Word spawns an encoded
PowerShell, which drops a payload and calls out to a C2 address.

### `plant_bruteforce(store, *, seed=5, attempts=25, source_ip='203.0.113.77', succeed=True, at=None)`
<sub>`cindertrace.lab.scenarios`</sub>

Repeated failed network logons against one server account from one IP, then a success.

### `plant_inbox_rule(store, *, seed=42, at=None, rule_name='.', source_ip='198.51.100.23')`
<sub>`cindertrace.lab.scenarios`</sub>

Someone signs in to a mailbox from an unfamiliar IP, reads mail, and adds an inbox rule with a very
short name that hides replies. A second, Outlook-style rule follows from the same IP.

### `plant_password_spray(store, *, seed=77, at=None, accounts=12, source_ip='192.0.2.66', forward_to='archive@mail-fabrikarn.com')`
<sub>`cindertrace.lab.scenarios`</sub>

One IP address tries a common password against many Entra accounts. One password is right but
MFA stops it; another account lets it in, and its mailbox is then set to forward everything to an outside
address.

### Fake data

### class `Universe(rng, n_users=24, n_devices=18)`
<sub>`cindertrace.lab.fake`</sub>

The shared entities every generated table draws from.

- `.file_named(name)`: The FileItem with this name (case-insensitive).
- `.report_id()`: The next ReportId (increasing, so rows are unique).

### class `User(name, upn, display, sid, object_id, department)`
<sub>`cindertrace.lab.fake`</sub>

User(name: 'str', upn: 'str', display: 'str', sid: 'str', object_id: 'str', department: 'str')

### class `Device(device_id, name, ip, os, users=[])`
<sub>`cindertrace.lab.fake`</sub>

Device(device_id: 'str', name: 'str', ip: 'str', os: 'str', users: 'list[User]' = <factory>)

### class `FileItem(name, folder, sha256, sha1, md5, size)`
<sub>`cindertrace.lab.fake`</sub>

FileItem(name: 'str', folder: 'str', sha256: 'str', sha1: 'str', md5: 'str', size: 'int')

- `.path` *(property)*: Full Windows path: folder plus name.

### class `Email(network_message_id, internet_message_id, sender, sender_display, sender_ip, recipient, subject, timestamp, attachments=[], urls=[], delivery_action='Delivered', threat_types='')`
<sub>`cindertrace.lab.fake`</sub>

Email(network_message_id: 'str', internet_message_id: 'str', sender: 'str', sender_display: 'str', sender_ip: 'str', recipient: 'User', subject: 'str', timestamp: '_dt.datetime', attachments: 'list[FileItem]' = <factory>, urls: 'list[str]' = <factory>, delivery_action: 'str' = 'Delivered', threat_types: 'str' = '')

### class `FakeGenerator(store, seed=7, days=7)`
<sub>`cindertrace.lab.fake`</sub>

Fills a LabStore with believable rows for every table in its schema.

Rows share one Universe of users, devices, files and emails, so joins across tables match.
Usually reached through `LabStore.fake(rows=..., seed=..., days=..., now=...)`.

- `.fill(rows=200, tables=None)`: Generate rows for the given tables (or all), in an order where lookup tables come first.
- `.rows_for(name, schema, count)`: Rows for one table (some tables have their own generator).
- `.ts()`: A random timestamp within the last `days`, weighted toward recent times.
- `.context(table, i)`: The device, user and file one generated row is about.
- `.row(table, schema, ctx)`: One row: a value for every column.
- `.value(col, t, ctx)`: A believable value for one column, given the row's context.
- `.email_row(schema, e)`: An EmailEvents-style row for one Email.

### `random_string(rng, n=8)`
<sub>`cindertrace.lab.fake`</sub>

n random lowercase letters (for IDs).

## 13. Schemas

Table definitions. The 23 Defender Advanced Hunting tables ship as `cindertrace.schema.defender`
(generated from `schema/data/defender.json`); see [SCHEMA.md](SCHEMA.md) for every column.

### class `SchemaRegistry(tables=())`
<sub>`cindertrace.schema.registry`</sub>

A set of tables you can look up by name. Also what the validator and lab use.

- `.add(table)`: Register a Table class (also usable as a class decorator).
- `.define(name, columns, description='')`: Create and register a Table class from {column: type}.
- `.from_dict(data)` *(classmethod)*: Build from the dict form written by to_dict().
- `.from_json(path)` *(classmethod)*: Read a schema JSON file.
- `.builtin(name='defender')` *(classmethod)*: A shipped schema; 'defender' is the 23 Advanced Hunting tables.
- `.add_getschema(table_name, result)`: Register a table from the rows of `Table | getschema` (ColumnName / ColumnType).
- `.merge(other)`: A new registry with both sets of tables (other wins on clashes).
- `.get(name)`: The Table class for a name, or None.
- `.names()`: Table names, sorted.
- `.to_dict()`: {table: {columns: [[name, type], …], description}}.
- `.to_json(path)`: Write the schema to a JSON file.
- `.to_python(module_doc='', table_import='cindertrace.table')`: Python source defining one Table class per table (what defender.py is made from).

### `defender_registry()`
<sub>`cindertrace.schema`</sub>

Registry built from the generated Defender classes (same objects you import).

### `generate_python(registry, module_doc='', table_import='cindertrace.table')`
<sub>`cindertrace.schema.registry`</sub>

Python source with one Table class per table, so your editor can autocomplete columns.

`table_import` is where Column/Table come from: `cindertrace.table` for your own files,
`..table` for modules inside the package (so it can't be loaded as a second copy).

### `pull_schemas(engine, tables, registry=None, *, on_error='warn')`
<sub>`cindertrace.schema.pull`</sub>

Run `<Table> | getschema` for each table and collect the results.

`on_error`: "warn" (print and continue), "skip" (silently continue) or "raise".

### class `TableMeta` (type)
<sub>`cindertrace.table`</sub>

Binds each table's columns to it and lets the class be piped (`Table | where(...)`).

- `.where(*conditions)`: Keep rows matching every condition (they're joined with `and`).
- `.project(*columns, **named)`: Pick (and optionally rename / compute) columns: `project(T.A, T.B, user=T.AccountName)`.
- `.project_away(*columns)`: Drop columns. Wildcards work: `project_away("InitiatingProcess*")`.
- `.project_keep(*columns)`: `project-keep`: keep only these columns, in their original order (wildcards allowed).
- `.project_rename(**renames)`: `project_rename(User=T.AccountName)` -> `project-rename User = AccountName`.
- `.project_reorder(*columns)`: `project-reorder`: move these columns to the front; the rest follow.
- `.extend(*exprs, **named)`: Add computed columns: `extend(user=F.tostring(T.AccountName))`.
- `.summarize(*aggs, by=None, **named)`: Aggregate: `summarize(F.count(), first_seen=F.min(T.Timestamp), by=[T.DeviceName])`.
- `.sort(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.order_by(*columns, order=None, nulls=None)`: Sort rows. KQL's default is descending; use `T.Col.asc()` or `order="asc"`.
- `.top(n, by, order='desc', nulls=None)`: `top n by col [desc|asc]`: the n rows with the largest (or smallest) value.
- `.take(n=5)`: `take n`: any n rows (not sorted; use top or sort for 'first').
- `.limit(n)`: `limit n`: the same as take.
- `.sample(n)`: Random rows (rendered as `sample`).
- `.distinct(*columns)`: `distinct cols`: one row per distinct combination; with no columns, `distinct *`.
- `.count()`: As an operator: `| count`. Inside summarize it means the `count()` aggregate.
- `.getschema()`: `getschema`: column names and types of the input instead of its rows.
- `.serialize(*exprs, **named)`: Mark rows as ordered so next()/prev()/row_number() work.
- `.join(right, on, kind='inner', hint=None)`: Join with another table/query.

  `kind` defaults to `inner` here, not KQL's `innerunique` (which silently
  de-duplicates the left side). Pass `kind=None` to get KQL's default.
  `on` takes columns with the same name on both sides, `(left_col, right_col)`
  tuples, or `left(A) == right(B)`.
- `.lookup(right, on, kind=None)`: `lookup`: like a leftouter join against a small dimension table, keys not duplicated.
- `.union(*tables, kind=None, withsource=None, isfuzzy=None)`: `union`: rows of several tables or queries together (`withsource=` adds a column naming the source).
- `.mv_expand(column=None, to_type=None, limit=None, **named)`: One row per element of a dynamic array: `mv_expand(T.RecipientDetails)`.
- `.mv_apply(*columns, on, to_type=None, **named)`: Run a small pipeline over each row's array elements, e.g. the top item per row:

  mv_apply(x=T.Scores, to_type="long", on=[top(1, col("X"))])
- `.parse(source, *pattern, kind=None)`: `parse(T.ProcessCommandLine, "-enc ", ("Payload", "string"), " ", "*")`.
- `.make_series(*aggs, on, step, start=None, end=None, by=None, default=0, **named)`: `make-series`: aggregate into arrays over evenly spaced time steps, for series_* analysis.
- `.render_chart(visualization, **props)`: Chart hint, always last: `render("timechart", title="Logons")`.
- `.as_(name)`: `as name`: name the result so later steps (or a union) can refer to it.
- `.evaluate(plugin, *args, **hints)`: Any plugin: `evaluate("autocluster")`, `evaluate("ipv4_lookup", "Ranges", T.IP, col("Net"))`.

  Strings are literals here; pass columns as columns.
- `.bag_unpack(column, prefix=None)`: Spread a property bag into columns: `bag_unpack(T.AdditionalFields)`.
- `.pivot(column, aggregation=None, *by)`: One output column per distinct value of `column` (count by default).
- `.narrow()`: Unpivot every row into (Row, Column, Value) triples.
- `.partition(by, *ops, strategy=None)`: Run a pipeline per group: `partition(T.DeviceName, top(3, T.Timestamp))` = latest 3 per device.
- `.top_nested(*levels)`: Hierarchical top-N: `top_nested(nested(5, T.DeviceName), nested(3, T.AccountName))`.
- `.sample_distinct(n, column)`: `sample-distinct n of col`: up to n distinct values of a column.
- `.search(predicate, *, tables=None, case_sensitive=False)`: Free-text search across columns (and tables). Slow on big tables: scope it first.
- `.top_hitters(n, of, by=None)`: Most frequent values (or largest sums of `by`). The lab computes it exactly.

## 14. Hunts

Hunts are plain functions that return a Query, registered with `@hunt` so the CLI and tests can
find them. The built-in ones are listed after the API.

### `hunt(*, tables, mitre=None, tags=None, takes=None)`
<sub>`cindertrace.hunts._registry`</sub>

Register a function that returns a Query.

`takes=("users", "upn")` makes the hunt somewhere to pivot to: its `users` parameter is filled
with the user names found in another hunt's results. The kinds of value are the keys of
`cindertrace.hunts.PIVOT_COLUMNS`. A parameter annotated `Iterable` gets every value found; any
other gets exactly one.

### class `Hunt(name, func, description, tables=[], mitre=[], tags=[], takes=None)`
<sub>`cindertrace.hunts._registry`</sub>

Hunt(name: 'str', func: 'Callable[..., Any]', description: 'str', tables: 'list[str]' = <factory>, mitre: 'list[str]' = <factory>, tags: 'list[str]' = <factory>, takes: 'tuple[str, str] | None' = None)

- `.params` *(property)*: The hunt's parameters (name -> inspect.Parameter).
- `.required()`: Names of parameters with no default.

### `catalog()`
<sub>`cindertrace.hunts._registry`</sub>

Every registered hunt, sorted by name.

### `get(name)`
<sub>`cindertrace.hunts._registry`</sub>

The hunt with this name (raises KeyError with the list of names if unknown).

### `as_list(value)`
<sub>`cindertrace.hunts._registry`</sub>

Accept one value, a comma-separated string (from the CLI), or a list.

### Pivots

### `pivots(rs)`
<sub>`cindertrace.hunts._pivot`</sub>

Every hunt this result has values for (the same as `rs.pivots()`).

### `pivot(rs, hunt, *, column=None, **params)`
<sub>`cindertrace.hunts._pivot`</sub>

The named hunt as a Query, given the values found in `rs` (the same as `rs.pivot(...)`).

### class `Pivot(hunt, kind, columns, values)`
<sub>`cindertrace.hunts._pivot`</sub>

One place a result can lead: the hunt, and the values it would be given.

- `.name` *(property)*: The hunt's name.
- `.many` *(property)*: True when the hunt accepts several values at once.
- `.summary()`: What would be passed on, and what the hunt answers.

### Built-in hunts

Run them from Python (`hunts.bruteforce(lookback='7d')` returns a Query) or the CLI
(`cindertrace run bruteforce -p lookback=7d`).

#### `accounts_from_ip`

Every account that signed in or used a cloud app from these IP addresses.

- **Parameters:** `ips`, `lookback` *(optional)*
- **Tables:** `EntraIdSignInEvents`, `CloudAppEvents`
- **MITRE ATT&CK:** T1078.004
- **Tags:** identity, entra, cloud

#### `bruteforce`

Devices/accounts with more than ``threshold`` failed logons.

- **Parameters:** `threshold` *(optional)*, `lookback` *(optional)*
- **Tables:** `DeviceLogonEvents`
- **MITRE ATT&CK:** T1110
- **Tags:** identity, bruteforce

#### `conditional_access_blocks`

Sign-ins for a user blocked by Conditional Access (error 53003), with the policy details.

- **Parameters:** `upn`, `lookback` *(optional)*
- **Tables:** `EntraIdSignInEvents`
- **MITRE ATT&CK:** T1078
- **Tags:** identity, entra

#### `device_timeline`

What happened on a device: programs, files, connections and logons in one list, newest first.

- **Parameters:** `devices`, `around` *(optional)*, `window` *(optional)*, `lookback` *(optional)*, `limit` *(optional)*
- **Tables:** `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents`
- **Tags:** endpoint, lookup

#### `emails_by_internet_message_id`

Recipients and attachments for one InternetMessageId (the header Message-ID).

- **Parameters:** `internet_message_id`, `lookback` *(optional)*
- **Tables:** `EmailEvents`, `EmailAttachmentInfo`
- **Tags:** email, lookup

#### `emails_by_message_id`

Every delivery record for one NetworkMessageId.

- **Parameters:** `network_message_id`, `lookback` *(optional)*, `limit` *(optional)*
- **Tables:** `EmailEvents`
- **Tags:** email, lookup

#### `emails_by_sender`

Recent emails from one sender address (case-insensitive).

- **Parameters:** `sender`, `lookback` *(optional)*, `limit` *(optional)*
- **Tables:** `EmailEvents`
- **Tags:** email, lookup

#### `encoded_powershell`

PowerShell started with an encoded command (-enc / -EncodedCommand), with the payload pulled out.

- **Parameters:** `lookback` *(optional)*
- **Tables:** `DeviceProcessEvents`
- **MITRE ATT&CK:** T1059.001, T1027
- **Tags:** endpoint, process

#### `file_execution`

Was the file opened or run? Matches by hash (executables) or command line (documents).

- **Parameters:** `file_name`, `lookback` *(optional)*
- **Tables:** `DeviceFileEvents`, `DeviceProcessEvents`
- **MITRE ATT&CK:** T1204.002
- **Tags:** endpoint, file

#### `file_on_disk`

Did the file land on a machine, get renamed or deleted? The evidence on disk.

- **Parameters:** `file_name`, `lookback` *(optional)*
- **Tables:** `DeviceFileEvents`
- **MITRE ATT&CK:** T1105
- **Tags:** endpoint, file

#### `file_origin`

Where a file was downloaded from and which app wrote it.

- **Parameters:** `file_name`, `lookback` *(optional)*
- **Tables:** `DeviceFileEvents`
- **MITRE ATT&CK:** T1105
- **Tags:** endpoint, file

#### `inbox_rules`

Every inbox rule these users created, changed or removed, whatever its name.

- **Parameters:** `users`, `lookback` *(optional)*
- **Tables:** `CloudAppEvents`
- **MITRE ATT&CK:** T1564.008, T1114.003
- **Tags:** email, mailbox, cloud

#### `last_logon_devices`

Which devices a user logs on to, newest first (account name without the @domain).

- **Parameters:** `account_name`, `lookback` *(optional)*
- **Tables:** `DeviceLogonEvents`
- **Tags:** identity, lookup

#### `logon_burst`

Accounts with an unusual number of logons on one device within a time bucket.

- **Parameters:** `threshold` *(optional)*, `lookback` *(optional)*, `bucket` *(optional)*
- **Tables:** `DeviceLogonEvents`
- **Tags:** identity, anomaly

#### `logon_triage`

Failed device logons per account: how many, how fast, from where, and whether one got in afterwards.

- **Parameters:** `accounts` *(optional)*, `min_failures` *(optional)*, `lookback` *(optional)*
- **Tables:** `DeviceLogonEvents`
- **MITRE ATT&CK:** T1110
- **Tags:** identity, bruteforce

#### `logons_after_malware_email`

Users who logged on to a device within ``window`` of receiving a malware email.

- **Parameters:** `window` *(optional)*, `lookback` *(optional)*
- **Tables:** `EmailEvents`, `DeviceLogonEvents`
- **MITRE ATT&CK:** T1566, T1078
- **Tags:** identity, email

#### `mail_forwarding`

Mailboxes set to send their mail elsewhere, by an inbox rule or a mailbox setting.

- **Parameters:** `lookback` *(optional)*
- **Tables:** `CloudAppEvents`
- **MITRE ATT&CK:** T1114.003
- **Tags:** email, mailbox, cloud

#### `mailbox_activity`

What these users' accounts did in cloud apps: one row per user, action and IP address.

- **Parameters:** `users`, `lookback` *(optional)*
- **Tables:** `CloudAppEvents`
- **MITRE ATT&CK:** T1114.002
- **Tags:** mailbox, cloud

#### `malicious_hash_spread`

Follow attachment hashes from delivery to disk to execution.

- **Parameters:** `hashes`, `lookback` *(optional)*
- **Tables:** `EmailAttachmentInfo`, `EmailEvents`, `DeviceFileEvents`, `DeviceProcessEvents`
- **MITRE ATT&CK:** T1566.001
- **Tags:** email, ioc

#### `many_countries`

Users who signed in successfully from several countries within one ``window`` of time.

- **Parameters:** `min_countries` *(optional)*, `window` *(optional)*, `lookback` *(optional)*
- **Tables:** `EntraIdSignInEvents`
- **MITRE ATT&CK:** T1078.004
- **Tags:** identity, entra, anomaly

#### `office_spawning_shell`

Office apps launching shells or LOLBins: the classic macro-document follow-through.

- **Parameters:** `lookback` *(optional)*
- **Tables:** `DeviceProcessEvents`
- **MITRE ATT&CK:** T1204.002, T1059
- **Tags:** endpoint, process

#### `password_spray`

One IP address failing to log on to many accounts, on devices or in Entra ID, and which accounts let it in.

- **Parameters:** `min_accounts` *(optional)*, `lookback` *(optional)*
- **Tables:** `DeviceLogonEvents`, `EntraIdSignInEvents`
- **MITRE ATT&CK:** T1110.003
- **Tags:** identity, entra, bruteforce

#### `sender_campaign_summary`

Per sender: how many emails, delivered vs blocked, clicks, and attachments.

- **Parameters:** `senders`, `lookback` *(optional)*
- **Tables:** `EmailEvents`, `UrlClickEvents`, `EmailAttachmentInfo`
- **MITRE ATT&CK:** T1566
- **Tags:** email

#### `short_inbox_rules`

Inbox rules created recently whose name is shorter than ``shorter_than`` characters.

- **Parameters:** `shorter_than` *(optional)*, `lookback` *(optional)*
- **Tables:** `CloudAppEvents`
- **MITRE ATT&CK:** T1564.008, T1114.003
- **Tags:** email, mailbox, cloud

#### `sign_ins_by_user`

Where these users signed in from: one row per user, IP address and country, newest first.

- **Parameters:** `users`, `lookback` *(optional)*
- **Tables:** `EntraIdSignInEvents`
- **MITRE ATT&CK:** T1078.004
- **Tags:** identity, entra

#### `who_had_attachment`

Everyone who was sent an attachment or had the file on a device, one row per person.

- **Parameters:** `attachment`, `partial` *(optional)*, `sources` *(optional)*, `lookback` *(optional)*
- **Tables:** `EmailAttachmentInfo`, `EmailEvents`, `DeviceFileEvents`
- **MITRE ATT&CK:** T1566.001
- **Tags:** email, endpoint, file

#### `who_ran`

Everyone who ran a program, one row per person and device.

- **Parameters:** `program`, `command` *(optional)*, `lookback` *(optional)*
- **Tables:** `DeviceProcessEvents`
- **MITRE ATT&CK:** T1204.002
- **Tags:** endpoint, process, ioc

#### `who_visited`

Everyone whose device connected to a site or IP address, or who clicked a link to it, one row per person.

- **Parameters:** `sites`, `lookback` *(optional)*
- **Tables:** `DeviceNetworkEvents`, `UrlClickEvents`
- **MITRE ATT&CK:** T1204.001, T1071.001
- **Tags:** endpoint, email, network, ioc

## 15. Types, literals and errors

### class `KqlType` (str, Enum)
<sub>`cindertrace.kqltypes`</sub>

The scalar types Kusto supports. The value is the KQL spelling.

Values: `bool`, `datetime`, `decimal`, `dynamic`, `guid`, `int`, `long`, `real`, `string`, `timespan`

- `.is_numeric` *(property)*: True for int, long, real and decimal.
- `.parse(value)` *(classmethod)*: Accept a KqlType, a KQL name, an alias, an API type name or a Python type.

### `infer_type(value)`
<sub>`cindertrace.kqltypes`</sub>

Best-effort KQL type of a Python value (dynamic when unknown).

### Literals

### `to_literal(value, kql_type=None)`
<sub>`cindertrace.literals`</sub>

Render any supported Python value as a KQL literal.

### `quote_string(value)`
<sub>`cindertrace.literals`</sub>

Double-quoted KQL string with every special character escaped.

### `ident(name)`
<sub>`cindertrace.literals`</sub>

Render an identifier, bracket-quoting it when it isn't a plain name.

### `is_plain_ident(name)`
<sub>`cindertrace.literals`</sub>

True if the name can be written bare in KQL (no brackets needed).

### `parse_timespan(value)`
<sub>`cindertrace.literals`</sub>

Turn "7d", "30 min", "1.5h" (or a timedelta / seconds) into a timedelta.

### `timespan_literal(td)`
<sub>`cindertrace.literals`</sub>

Shortest exact KQL timespan literal: 7d, 2h, 30m, 15s, 250ms, else time(...).

### `datetime_literal(value)`
<sub>`cindertrace.literals`</sub>

`datetime(2026-06-01T10:00:00Z)` text for a datetime or date.

### `dynamic_literal(value)`
<sub>`cindertrace.literals`</sub>

`dynamic(...)` text for a list, dict, scalar or None.

### `null_literal(kql_type=None)`
<sub>`cindertrace.literals`</sub>

Typed null text such as `long(null)`.

### Errors

### class `CinderException(message='', *, hint=None, code=None, query=None, **details)` (Exception)
<sub>`cindertrace.errors`</sub>

Base class for every cindertrace error.

`message` says what went wrong, `hint` what to try next, `code` is a short stable name for
matching, `query` is the KQL text involved (if any) and `details` holds extra facts.

- `.to_dict()`: The error as plain data: type, code, message, hint, query and details.
- `.summary()`: One line to search logs by: the code, then the details that say where it failed.

### class `QueryBuildError(message='', *, hint=None, code=None, query=None, **details)` (CinderException, ValueError)
<sub>`cindertrace.errors`</sub>

A value can't be rendered, or doesn't fit where it was used, while building a query.

### class `LengthMismatchError(columns, arguments)` (QueryBuildError)
<sub>`cindertrace.errors`</sub>

Columns and values don't line up (for example in `datatable` rows).

### class `UnevenArgumentsError(arguments_passed)` (QueryBuildError)
<sub>`cindertrace.errors`</sub>

Arguments must come in pairs, but an odd number was passed.

### class `QueryValidationError(message='', *, issues=None, **kwargs)` (CinderException)
<sub>`cindertrace.errors`</sub>

The validator found errors (or a table or column isn't in the schema); nothing was sent.

`issues` lists the validator's findings, each with its step number and operator.

- `.to_dict()`: As for every error, plus `issues` (level, step, operator, message).

### class `LabUnsupportedError(message='', *, hint=None, code=None, query=None, **details)` (CinderException, NotImplementedError)
<sub>`cindertrace.errors`</sub>

The local lab doesn't implement this operator or function yet. Real engines may still run it.

### class `EngineError(message='', *, hint=None, code=None, query=None, **details)` (CinderException)
<sub>`cindertrace.errors`</sub>

A real engine (Defender, Log Analytics, Data Explorer) refused or failed a query.

`details` may hold `engine`, `status` (HTTP), `server_code` (the service's own error code),
`line` and `position` (where in the query), `retry_after` (seconds) and `limit`.

- `.engine` *(property)*: The engine's name, such as `"defender"` or `"kusto"`.
- `.status` *(property)*: The HTTP status, when the error came from a response.

### class `AuthError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

Sign-in failed; the message carries Entra ID's explanation.

### class `PermissionDeniedError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

Signed in, but the account or app isn't allowed to run this query or read this table (401 or 403).

### class `QueryRejectedError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

The engine couldn't parse or resolve the query (a syntax or semantic error). `line` and
`position` say where, when the engine reports it; `str()` shows the line with a caret under it.

- `.line` *(property)*: 1-based line in the query text, when the engine reported it.
- `.position` *(property)*: 1-based column in that line, when the engine reported it.

### class `ThrottledError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

The engine kept answering 429 (too many requests) after every retry. `retry_after` is in seconds.

- `.retry_after` *(property)*: Seconds the engine asked to wait, when it said.

### class `LimitExceededError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

The query hit a service limit: result size, memory, run time or quota. `limit` names it.

- `.limit` *(property)*: Which limit: `"result_size"`, `"memory"`, `"timeout"`, `"quota"`, `"request_size"` or `"service_limit"` (the engine said a limit was hit without saying which).

### class `ControlCommandRefusedError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

cindertrace refused to send a control command (text starting with `.`, such as `.drop`).

### class `EngineUnavailableError(message='', *, hint=None, code=None, query=None, **details)` (EngineError)
<sub>`cindertrace.errors`</sub>

The engine couldn't be reached or failed on its side (network error, timeout, 5xx).

### class `EnvFileError(message='', *, hint=None, code=None, query=None, **details)` (CinderException)
<sub>`cindertrace.errors`</sub>

A settings (`.env`) file couldn't be read. `path` and `line` say where; values are never shown.

### class `SecretInEnvFileError(message='', *, hint=None, code=None, query=None, **details)` (EnvFileError)
<sub>`cindertrace.errors`</sub>

A settings file holds a client secret. Secrets only ever come from the environment itself.

### `error_from_response(status, raw, *, engine, query=None, label=None, headers=None)`
<sub>`cindertrace.errors`</sub>

Turn an engine's HTTP error response into the most specific :class:`EngineError`.

Reads the JSON error shapes used by Microsoft Graph, Log Analytics and Data Explorer, including
nested `innererror` objects, and picks out the most specific code, message and position.

A 429 is a :class:`ThrottledError` unless it names a quota that takes more than two minutes to
reset, or doesn't say when it does. The wait comes from the `Retry-After` header, or else from the
message ("You can request again in 21 seconds").

## 16. Terminal output

### class `Terminal`
<sub>`cindertrace.console.terminal`</sub>

`Terminal.write(text, color="Red", bg_color="BgWhite", bold=True)` as before.

- `.read(prompt='')` *(staticmethod)*: Read a line of input after a prompt.
- `.style(text, color=None, bg_color=None, bold=False, underline=False, dim=False, stream=None)` *(classmethod)*: Text wrapped in ANSI colour/style codes (plain text when the stream isn't a colour terminal).
- `.write(*values, color=None, bg_color=None, bold=False, underline=False, dim=False, sep=' ', end='\n', file=None)` *(classmethod)*: print() with colours and styles: `Terminal.write('Done', color='Green', bold=True)`.
- `.kql(query, file=None)` *(classmethod)*: Print a query with light syntax coloring.

### `format_cell(value)`
<sub>`cindertrace.console.terminal`</sub>

How a value appears in a table cell.

None is blank, booleans are true/false, datetimes are UTC `YYYY-MM-DD HH:MM:SS`, floats keep
4 significant digits, lists and dicts are compact JSON, newlines show as `\n`.

### `render_table(columns, rows, *, max_width=40, title=None, footer=None, color=False, highlight=None, total_width=None)`
<sub>`cindertrace.console.terminal`</sub>

A box-drawn table. `highlight` maps row index -> color name.

### class `ColorRegistry`
<sub>`cindertrace.console.color_registry`</sub>

- `.to_dict(color_style='TrueColor', include_format_styles=True)` *(classmethod)*: Colour name -> escape code for one palette ('TrueColor', 'StandardColor' or 'PaletteColor'), plus styles.
- `.filter_dict(dictionary, startswith_='__')` *(staticmethod)*: A dict without the keys that start with `startswith_` (used to drop dunder names).

### class `StandardColors`
<sub>`cindertrace.console.color_registry`</sub>

Standard 16-color ANSI codes (Widest compatibility, works everywhere)

### class `TrueColors`
<sub>`cindertrace.console.color_registry`</sub>

24-bit colour codes (exact colours; most modern terminals).

### class `Palette256Colors`
<sub>`cindertrace.console.color_registry`</sub>

256-color lookup table codes ([38;5;Xm format)

### class `FormattingStyles`
<sub>`cindertrace.console.color_registry`</sub>

Reset, bold, dim and underline codes.

## 17. Command line entry points

The commands themselves are documented in [CLI.md](CLI.md).

### `main(argv=None)`
<sub>`cindertrace.cli`</sub>

Run the `cindertrace` command with these arguments (default: the real command line). Returns the exit code.

### `run()`
<sub>`cindertrace.cli`</sub>

Console-script entry point: cindertrace errors print as a message and hint (exit code 1), and
`| head` closing the pipe early is not an error.

### `resolve(target, params)`
<sub>`cindertrace.cli`</sub>

A hunt name, or path/to/file.py:attr, or package.module:attr. Functions are called with params.

## Everything else

Public names not covered above, by module.

### `cindertrace.cli`

- function `build_parser()`: The argument parser for the `cindertrace` command (also used to generate docs/CLI.md).
- function `report_error(error, file=None)`: Print a cindertrace error for a person: the message in red, the hint, then a one-line summary (code and details) to search for. With `CINDERTRACE_ERROR_LOG` set, also append it to that file.
- function `log_error(error, path=None)`: Append the error to a JSON Lines file (`path`, else `$CINDERTRACE_ERROR_LOG`; nothing if neither).

  Each line is `to_dict()` plus the UTC time and cindertrace version, so past failures can be
  searched later. It holds the query text but never result rows or secrets.

### `cindertrace.collect.unix`

- class `UnixCollectRequest(system, sources, start, max_entries=5000, units=(), identifiers=(), priority=None, files=(), subsystems=(), process_names=(), include_info=False, include_debug=False)`: What to read on a Linux or macOS computer. Creating one checks every value, with the same limits the script applies.

  `system` is `"linux"` or `"macos"`. `sources` holds `logs` (Linux: the journal, or the syslog
  text files when there is no `journalctl`; macOS: the unified log), `journal`, `syslog_files`,
  `unified_log` and `processes`. The filters apply to their own source: `units`, `identifiers`
  and `priority` to the journal, `files` to the syslog files, `subsystems`, `processes` and
  `include_info`/`include_debug` to the unified log.
- function `find_shell(system)`: `/bin/sh`, after checking that this computer runs `system`. PATH is never searched.
- function `build_command(request, shell='/bin/sh', script=None)`: The command as a list (the shell, the script, then each argument): it runs without a shell command line, so nothing in it is ever read as code. `script` defaults to the one that ships with cindertrace.
- class `SourceResult(name, status='ok', count=0, truncated=False, message='')`: How one source went: `name` is `journal`, `file:/var/log/auth.log`, `unified_log` or `processes`; `status` is ok, limited, not_found, access_denied or failed; `count` is the rows it gave; `truncated` means --max-entries was reached, so older entries in the window were left out.
- class `UnixCollectResult(system='', computer='', kernel='', start_utc='', collected_utc='', sources=[], syslog_rows=[], process_rows=[], unparsed=0, complete=False, added=[], duplicates=[], notes=[])`: Everything one run produced: the computer, each source's result, the `Syslog` rows and the `DeviceProcessEvents` rows. After `store_rows`, `added` and `duplicates` count rows per table.
- function `read_output(lines, source='collector output', expect=None)`: Read the script's JSON lines into a :class:`UnixCollectResult`. Raises unless the output is complete. `expect` (`"linux"` or `"macos"`) refuses output collected on the other system.
- function `read_output_file(path, expect=None)`: Read a file the script wrote (`sh collect_unix.sh ... > host.jsonl`).
- function `run_collector(command, timeout=300.0, *, expect=None, env=None)`: Run the collector and read its output as it arrives. Everything it started is stopped once `timeout` seconds pass. It runs with a fixed PATH and the C locale (`env` replaces that).
- function `journal_to_row(text, context)`: One `journalctl --output=json` line as a `Syslog` row, or `None` if it can't be read.

  `Facility` and `SeverityLevel` use syslog's names (`auth`, `err`); `ProcessName` is the
  syslog identifier, else the command name; `HostName` is the host the entry names.
- function `syslog_line_to_row(text, context)`: One line of a syslog text file (`Dec 20 18:00:00 host sshd[812]: ...` or with an ISO 8601 time) as a `Syslog` row, or `None` if it isn't in either form.

  A time without a year or offset is read in the computer's own offset (from the start line), in the
  year that puts it at most a day after the collection. Text files don't say the facility or severity,
  so those stay empty.
- function `unified_to_row(text, context)`: One `log show --style ndjson` line as a `Syslog` row, or `None` if it can't be read.

  `Facility` holds the entry's subsystem (such as `com.apple.xpc.launchd`); `SeverityLevel` maps the
  message type: Fault is `crit`, Error `err`, Default `notice`, Info `info`, Debug `debug`.
- function `process_rows(lines, context, *, names=None, users=None, images=None)`: `ps` lines (`PID PPID UID <start, 5 words, UTC> COMMAND LINE`) as `DeviceProcessEvents` rows, with the parent's details in the `InitiatingProcess*` columns. Returns the rows, the number of lines that couldn't be read, and notes for the summary.

  Each row is a process that was running when the collector ran: `Timestamp` is that moment,
  `ProcessCreationTime` when the process started, and `ActionType` is `ProcessRunning`. The
  collector's own processes are left out.
- function `store_rows(store, result)`: Add the result's rows to `store`: log entries to `Syslog` and processes to `DeviceProcessEvents` (each created on first use). Rows already stored are skipped: the same log entry (computer, time, process and message), or the same process (computer, process ID and start time) seen by an earlier run, which keeps the first time it was seen. Sets `added` and `duplicates` and returns the result.
- function `raise_for_sources(result)`: Raise :class:`SourceReadError` if any source in `result` couldn't be read.
- function `window_start(since, system)`: The start of the log window: `since` as `"12h"`-style or an ISO 8601 time, in UTC.
- function `collect_linux(store, since='1d', *, logs='auto', processes=True, units=(), identifiers=(), priority=None, files=(), max_entries=5000, timeout=300.0, raise_on_source_error=False)`: Read this Linux computer's logs and running processes into `store`.

  `logs` is `"auto"` (the journal, or the syslog text files when there is no `journalctl`),
  `"journal"`, `"files"` or `"none"`. `units`, `identifiers` and `priority` narrow the journal;
  `files` names the text files (default: whichever of /var/log/syslog, messages, auth.log and secure
  exist). `since` is `"12h"`-style or an ISO 8601 time. Every value is checked before anything runs.
  Sources that couldn't be read are in `result.failed` (or raise :class:`SourceReadError` with
  `raise_on_source_error=True`, after the others are stored).
- function `collect_macos(store, since='1h', *, logs=True, processes=True, subsystems=(), process_names=(), include_info=False, include_debug=False, max_entries=5000, timeout=300.0, raise_on_source_error=False)`: Read this Mac's unified log and running processes into `store`.

  `subsystems` and `process_names` narrow the log (entries must match one of each list given);
  Info and Debug entries are left out unless `include_info` or `include_debug`. The unified log is
  large, so the default window is one hour. Otherwise as :func:`collect_linux`.

### `cindertrace.collect.windows`

- function `parse_since(text, now=None)`: The start of the collection window, in UTC to the second.

  `text` is a length of time back from `now` (`30m`, `12h`, `7d`, `1d12h`) or a point in time
  in ISO 8601 (`2026-12-20T08:00:00Z`; without an offset it is read as UTC).
- class `CollectRequest(channels, start, max_events=5000, event_ids=())`: What to read: channels, the window's start (UTC), the most events per channel and optional event IDs. Creating one checks every value, with the same limits the script applies.
- class `RemoteTarget(computer, user='', password='', use_ssl=False)`: Another Windows computer to read over PowerShell remoting: its name or IPv4 address, and optionally the account to connect with (`LAB-VM\ct_reader`) and its password. Without `user` the connection uses the account you are signed in with. `use_ssl` connects over HTTPS (port 5986).
- function `find_powershell(explicit=None)`: The PowerShell to run: `explicit` (an absolute path) if given, else Windows PowerShell at its fixed place under `%SystemRoot%`. PATH is never searched, so another program named powershell can't stand in.
- function `build_command(request, powershell, script=None)`: The command as a list (program, then each argument): it runs without a shell, so nothing in it is ever read as code. No profile is loaded, nothing waits for input, and the execution policy is left as it is. `script` defaults to the collector that ships with cindertrace (`SCRIPT`).
- function `build_remote_command(request, target, powershell)`: The command that reads `target`, as a list. The password is never in it: it goes in the environment of the script's own process (`target.environment()`).
- class `ChannelResult(name, status='ok', count=0, truncated=False, message='')`: How one channel went: `status` is ok, not_found, access_denied, disabled or failed; `count` is the events read; `truncated` means --max-events was reached, so older events in the window were not read.
- class `CollectResult(computer='', start_utc='', channels=[], rows=[], unparsed=0, complete=False, added=0, duplicates=0)`: Everything one run produced: the computer, each channel's result and the `WindowsEvent` rows. After `store_events`, `added` and `duplicates` say how many rows were new.
- function `read_output(lines, source='collector output')`: Read the script's JSON lines into a :class:`CollectResult`. Raises unless the output is complete.
- function `read_output_file(path)`: Read a file the script wrote (`collect_windows.ps1 ... > events.jsonl`).
- function `run_collector(command, timeout=300.0, *, env=None)`: Run the collector and read its output as it arrives. The process is stopped once `timeout` seconds pass; standard input is closed, so it can never wait for a person. `env` replaces the environment.
- function `event_to_row(xml, channel='', level_name='')`: One event's XML (as `Get-WinEvent` gives it) as a `WindowsEvent` row.

  `EventData` holds the named data fields as text. XML that can't be read (or that declares a DOCTYPE
  or entities, which event XML never does) is kept whole in `RawEventData` with `EventData` empty.
- function `store_events(store, result)`: Add the result's rows to `store`'s `WindowsEvent` table (created on first use). An event already stored (same computer, channel and record ID) is skipped, so collecting an overlapping window twice is safe. Sets `added` and `duplicates` on the result and returns it.
- function `collect_windows(store, channels, since='1d', *, max_events=5000, event_ids=(), timeout=300.0, powershell=None, raise_on_channel_error=False, computer=None, user='', password='', use_ssl=False)`: Read Windows event log channels on this computer into `store` as `WindowsEvent` rows.

  With `computer`, read that computer instead, over PowerShell remoting, as you or as `user` with
  `password` (see :class:`RemoteTarget`). A failed connection raises :class:`RemoteConnectError`.

  `since` is `"12h"`-style or an ISO 8601 time (or a datetime). Every value is checked before anything
  runs. Channels that couldn't be read are listed in `result.failed` (or raise
  :class:`ChannelReadError` with `raise_on_channel_error=True`, after the others are stored).
- function `raise_for_channels(result)`: Raise :class:`ChannelReadError` if any channel in `result` couldn't be read.

### `cindertrace.errors`

- class `CollectError(message='', *, hint=None, code=None, query=None, **details)`: Collecting logs from a computer failed. `collector` names the collector (`"windows"`, `"linux"` or `"macos"`); nothing was stored unless the message says so. Details never carry event contents.
- class `CollectorUnavailableError(message='', *, hint=None, code=None, query=None, **details)`: The collector can't run here: the wrong operating system, or the shell, PowerShell or the script is missing.
- class `CollectorBlockedError(message='', *, hint=None, code=None, query=None, **details)`: Windows refused to run the collector script, usually because of the PowerShell execution policy. cindertrace never bypasses that policy.
- class `CollectTimeoutError(message='', *, hint=None, code=None, query=None, **details)`: The collector ran past its time limit and was stopped; nothing from that run was stored.
- class `CollectorOutputError(message='', *, hint=None, code=None, query=None, **details)`: The collector's output was cut short or isn't in the expected format; nothing was stored.
- class `ChannelReadError(message='', *, hint=None, code=None, query=None, **details)`: One or more channels couldn't be read (not found, access denied, turned off). Events from the other channels were stored. `channels` maps each failed channel to its status.
- class `RemoteConnectError(message='', *, hint=None, code=None, query=None, **details)`: Another computer couldn't be read: the connection, the sign-in or the session failed, and nothing from it was stored. `reason` is the short name PowerShell gives the failure, such as `ServerNotTrusted`.
- class `SourceReadError(message='', *, hint=None, code=None, query=None, **details)`: One or more sources on a Linux or macOS computer couldn't be read (the journal, a log file, the unified log or the process list). Rows from the other sources were stored. `sources` maps each failed source to its status.

### `cindertrace.known_functions`

- function `is_known_function(name)`: True for a function KQL has. Names starting with `_` (Sentinel's `_GetWatchlist`) always pass.
- function `similar_functions(name)`: Up to three real function names close to `name`, best first; empty when nothing is close.

### `cindertrace.schema`

- function `windows_registry()`: Registry of the Windows event tables (`WindowsEvent`).
- function `syslog_registry()`: Registry of the Linux and macOS log table (`Syslog`).

### `cindertrace.schema.syslog`

- class `Syslog(name=None)`: Log entries from Linux and macOS computers: one row per entry.

### `cindertrace.schema.windows`

- class `WindowsEvent(name=None)`: Windows event log records: one row per event, with the event's data fields in `EventData`.

## Appendix A: what the lab engine runs

The lab engine runs queries locally with Kusto's rules. It runs these functions; any other
function still renders correctly for the cloud engines, but the lab raises `LabUnsupportedError`.
The `series_*` anomaly functions are approximations (linear trend, Tukey fences).

**Scalar functions (189)**

|   |   |   |   |   |   |
|---|---|---|---|---|---|
| `abs` | `ago` | `array_concat` | `array_index_of` | `array_length` | `array_reverse` |
| `array_rotate_left` | `array_shift_left` | `array_slice` | `array_sort_asc` | `array_sort_desc` | `array_split` |
| `array_sum` | `bag_has_key` | `bag_keys` | `bag_merge` | `bag_pack` | `bag_remove_keys` |
| `bag_set_key` | `base64_decode_toarray` | `base64_decode_tostring` | `base64_encode_tostring` | `bin` | `binary_and` |
| `binary_not` | `binary_or` | `binary_xor` | `case` | `ceiling` | `coalesce` |
| `countof` | `datetime_add` | `datetime_diff` | `datetime_part` | `dayofmonth` | `dayofweek` |
| `dayofyear` | `dcount_hll` | `dynamic_to_json` | `endofday` | `endofmonth` | `endofweek` |
| `endofyear` | `exp` | `exp10` | `exp2` | `extract` | `extract_all` |
| `extract_json` | `extractjson` | `floor` | `format_datetime` | `format_ipv4` | `format_ipv4_mask` |
| `format_timespan` | `getmonth` | `gettype` | `getyear` | `has_any_ipv4` | `has_any_ipv4_prefix` |
| `has_ipv4` | `has_ipv4_prefix` | `hash_md5` | `hash_sha1` | `hash_sha256` | `hourofday` |
| `iff` | `iif` | `indexof` | `ipv4_compare` | `ipv4_is_in_any_range` | `ipv4_is_in_range` |
| `ipv4_is_match` | `ipv4_is_private` | `ipv4_netmask_suffix` | `ipv6_compare` | `ipv6_is_in_any_range` | `ipv6_is_in_range` |
| `ipv6_is_match` | `isarray` | `isascii` | `isempty` | `isfinite` | `isinf` |
| `isnan` | `isnotempty` | `isnotnull` | `isnull` | `isutf8` | `jaccard_index` |
| `log` | `log10` | `log2` | `make_datetime` | `make_timespan` | `max_of` |
| `min_of` | `monthofyear` | `new_guid` | `not` | `now` | `pack` |
| `pack_all` | `pack_array` | `parse_command_line` | `parse_csv` | `parse_ipv4` | `parse_ipv4_mask` |
| `parse_ipv6` | `parse_json` | `parse_path` | `parse_url` | `parse_version` | `percentile_array_tdigest` |
| `percentile_tdigest` | `pi` | `pow` | `rand` | `range` | `repeat` |
| `replace_regex` | `replace_string` | `reverse` | `round` | `series_add` | `series_decompose` |
| `series_decompose_anomalies` | `series_divide` | `series_fill_backward` | `series_fill_const` | `series_fill_forward` | `series_fill_linear` |
| `series_greater` | `series_less` | `series_multiply` | `series_outliers` | `series_stats_dynamic` | `series_subtract` |
| `set_difference` | `set_has_element` | `set_intersect` | `set_union` | `sign` | `split` |
| `sqrt` | `startofday` | `startofhour` | `startofmonth` | `startofweek` | `startofyear` |
| `strcat` | `strcat_array` | `strcat_delim` | `strcmp` | `string_size` | `strlen` |
| `strrep` | `substring` | `tobool` | `toboolean` | `todatetime` | `todecimal` |
| `todouble` | `todynamic` | `toguid` | `tohex` | `toint` | `tolong` |
| `tolower` | `toreal` | `toscalar` | `tostring` | `totime` | `totimespan` |
| `toupper` | `translate` | `trim` | `trim_end` | `trim_start` | `unixtime_microseconds_todatetime` |
| `unixtime_milliseconds_todatetime` | `unixtime_nanoseconds_todatetime` | `unixtime_seconds_todatetime` | `url_decode` | `url_encode` | `url_encode_component` |
| `week_of_year` | `weekofyear` | `zip` | | | |

**Aggregations (47)**

|   |   |   |   |   |   |
|---|---|---|---|---|---|
| `any` | `arg_max` | `arg_min` | `avg` | `avgif` | `binary_all_and` |
| `binary_all_or` | `binary_all_xor` | `count` | `count_distinct` | `count_distinctif` | `countif` |
| `dcount` | `dcountif` | `hll` | `hll_if` | `hll_merge` | `make_bag` |
| `make_bag_if` | `make_list` | `make_list_if` | `make_list_with_nulls` | `make_set` | `make_set_if` |
| `max` | `maxif` | `min` | `minif` | `percentile` | `percentiles` |
| `percentiles_array` | `percentilesw` | `percentilesw_array` | `percentilew` | `stdev` | `stdevif` |
| `stdevp` | `sum` | `sumif` | `take_any` | `take_anyif` | `tdigest` |
| `tdigest_merge` | `variance` | `varianceif` | `variancep` | `variancepif` | |

**Window functions (6)**

|   |   |   |   |   |   |
|---|---|---|---|---|---|
| `next` | `prev` | `row_cumsum` | `row_number` | `row_rank_dense` | `row_rank_min` |

**Operators:** every operator in section 4 runs in the lab, including `evaluate` with
`bag_unpack`, `pivot` and `narrow`. Other `evaluate` plugins, and `scan`, `fork`, `facet`,
`invoke` and `make-graph` (written as raw KQL), render for the cloud engines only.

## Appendix B: syntax-tree classes

What the functions above build. You rarely need these directly; they matter if you inspect
or transform queries. Each node has `render()` (its KQL) and `children()`.

### `cindertrace.chain`

- function `install`
- function `instance_method`
- function `install_all`: Called once from the package __init__, after every module has loaded.

### `cindertrace.engine.local`

- class `Frame`: Columns (ordered name -> type) plus rows (dicts).
- function `binary_value`

### `cindertrace.expr`

- class `Node`: Anything that appears in a query tree.
- class `Literal`: A scalar expression. Python operators on it build bigger expressions.
- class `Raw`: Verbatim KQL. The escape hatch for anything the DSL doesn't cover yet.
- class `Star`: `*` as used in `arg_max(Timestamp, *)` or `distinct *`.
- class `ColumnRef`: A reference to a column by name. Table columns are a subclass of this.
- class `JoinSideRef`: `$left.Column` / `$right.Column` inside a join condition.
- class `BinaryOp`: A scalar expression. Python operators on it build bigger expressions.
- class `UnaryMinus`: A scalar expression. Python operators on it build bigger expressions.
- class `FuncCall`: `name(arg, ...)`. Aggregations are FuncCalls whose name is in AGGREGATES.
- class `Index`: Dynamic property / array access: `AdditionalFields["Command"]`, `Arr[0]`.
- class `InList`: `x in (...)`, `x has_any (...)` and friends.
- class `Between`: A scalar expression. Python operators on it build bigger expressions.
- class `Alias`: `Name = expr`. Only valid where KQL accepts assignments (project/extend/summarize).
- class `MultiAlias`: `(A, B, C) = expr` for functions that return several values.
- class `SortKey`: Anything that appears in a query tree.
- function `first_column`
- function `infer_name`: The column name KQL gives an unnamed expression in project/extend/summarize.
- function `percentile_columns`: The column each percentile of an unnamed `percentiles()` or `percentilesw()` comes back in.
- function `collect`
- function `coerce_time`: Accept '7d' style strings where a timespan is expected.

### `cindertrace.lab.sqlite`

- class `SqlColumn`: How a stored SQL column maps onto a table column.
- function `encode`: Python value -> what cindertrace stores in SQLite.
- function `decode`: SQLite value -> Python value, using the column's type and conversion.

### `cindertrace.operators`

- class `Operator`: Anything that appears in a query tree.
- class `RawOperator`: Anything that appears in a query tree.
- class `Where`: Anything that appears in a query tree.
- class `Project`: Anything that appears in a query tree.
- class `ColumnListOp`: project-away / project-keep / project-reorder: column names with optional wildcards.
- class `ProjectRename`: Anything that appears in a query tree.
- class `Extend`: Anything that appears in a query tree.
- class `Summarize`: Anything that appears in a query tree.
- class `Sort`: Anything that appears in a query tree.
- class `Top`: Anything that appears in a query tree.
- class `Take`: Anything that appears in a query tree.
- class `Distinct`: Anything that appears in a query tree.
- class `Count`: Anything that appears in a query tree.
- class `Keyword`: Anything that appears in a query tree.
- class `Serialize`: Anything that appears in a query tree.
- class `JoinKey`
- class `Join`: Anything that appears in a query tree.
- class `Union`: `union` works both as a pipeline start and after a pipe.
- class `MvExpand`: Anything that appears in a query tree.
- class `Parse`: Anything that appears in a query tree.
- class `MakeSeries`: Anything that appears in a query tree.
- class `Render`: Anything that appears in a query tree.
- class `As`: Anything that appears in a query tree.
- class `MvApply`: Anything that appears in a query tree.
- class `Partition`: Anything that appears in a query tree.
- class `NestedLevel`
- class `TopNested`: Anything that appears in a query tree.
- class `SampleDistinct`: Anything that appears in a query tree.
- class `Evaluate`: Anything that appears in a query tree.
- class `Search`: `search "term"` / `search in (T1, T2) Col has "x"`. Works as a start or after a pipe.
- class `Find`: `find in (T1, T2) where SHA256 == "..." [project A, B]`: one condition across tables.
- class `TopHitters`: Anything that appears in a query tree.

### `cindertrace.query`

- class `Source`: Where a pipeline starts.
- class `TableSource`: Where a pipeline starts.
- class `RawSource`: Where a pipeline starts.
- class `LetRef`: Mixin for let-bound names. The definition is hoisted to the top of the query.
- class `ScalarLet`: Mixin for let-bound names. The definition is hoisted to the top of the query.
- class `TabularLet`: Mixin for let-bound names. The definition is hoisted to the top of the query.
- class `Datatable`: Where a pipeline starts.
- class `PrintSource`: Where a pipeline starts.
- class `RangeSource`: Where a pipeline starts.
- class `UdfCall`: A call to a scalar :class:`FunctionLet`.
- class `UdfSource`: A call to a tabular :class:`FunctionLet`, used as a pipeline start.

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/api.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
