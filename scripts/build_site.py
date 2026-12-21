"""Build the cindertrace website from the Markdown docs.

    python scripts/build_site.py                 # write the site to _site/
    python scripts/build_site.py --out DIR       # write it somewhere else
    python scripts/build_site.py --check         # build into a temporary folder and fail on broken links

Standard library only, like the package. The site is plain HTML, CSS and a little JavaScript:
open _site/index.html in a browser, or serve the folder with `python -m http.server -d _site`.

Pages come from README.md, CHANGELOG.md and docs/*.md (see PAGES); the landing page is
site/home.html. Links between docs are rewritten to the matching pages, links to other files in the
repository go to GitHub, and every internal link and #anchor is checked at the end of the build.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import tarfile
import urllib.request
import zipfile
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE_SRC = ROOT / "site"
REPO = "https://github.com/EthicSyber/cindertrace"
PYPI = "https://pypi.org/project/cindertrace/"
SITE_URL = "https://ethicsyber.github.io/cindertrace/"

# The lab terminal's Python: a WebAssembly build of CPython, taken from its npm release at a pinned
# version and checked against the release's published hash. Only the files below are served.
RUNTIME_VERSION = "314.0.8"
RUNTIME_URL = f"https://registry.npmjs.org/pyodide/-/pyodide-{RUNTIME_VERSION}.tgz"
RUNTIME_SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
RUNTIME_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json",
                 "package.json"]
RUNTIME_NOTICE = f"""The lab terminal runs Python in the browser with Pyodide {RUNTIME_VERSION}
(https://pyodide.org), a WebAssembly build of CPython by the Pyodide contributors.

Pyodide is released under the Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). The files in
this folder are unmodified copies from its npm release:
{RUNTIME_URL}
Source code: https://github.com/pyodide/pyodide/tree/{RUNTIME_VERSION}

CPython, which Pyodide contains, is under the Python Software Foundation License
(https://docs.python.org/3/license.html).
"""
CACHE = ROOT / ".cache" / "site"

# (section, [(slug, source file, title in the sidebar), ...]); order is the sidebar's order.
PAGES = [
    ("Start", [
        ("overview", "README.md", "Overview"),
        ("quickstart", "docs/QUICKSTART.md", "Quick start"),
        ("setup", "docs/SETUP.md", "Setup"),
    ]),
    ("Guides", [
        ("cookbook", "docs/COOKBOOK.md", "Cookbook"),
        ("reference", "docs/REFERENCE.md", "How it works"),
        ("collect", "docs/COLLECT.md", "Host collection"),
        ("testing", "docs/TESTING.md", "Testing"),
    ]),
    ("Reference", [
        ("api", "docs/API.md", "Library API"),
        ("cli", "docs/CLI.md", "Command line"),
        ("schema", "docs/SCHEMA.md", "Tables and columns"),
    ]),
    ("Project", [
        ("changelog", "CHANGELOG.md", "Changelog"),
    ]),
]
SOURCE_TO_SLUG = {src: slug for _, items in PAGES for slug, src, _ in items}
MISSING: list[str] = []  # links to repository files that don't exist, found while rewriting
IMAGES = ["icon-64.png", "icon-512.png", "mark.png", "banner-dark.png", "social-preview.png"]


# --------------------------------------------------------------------------------------------
# Headings and anchors
# --------------------------------------------------------------------------------------------

def slugify(text: str) -> str:
    """The anchor GitHub gives a heading, so links written for GitHub work on the site too."""
    text = re.sub(r"<[^>]+>", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


class Anchors:
    def __init__(self) -> None:
        self.seen: dict[str, int] = {}

    def make(self, text: str) -> str:
        base = slugify(text)
        n = self.seen.get(base, 0)
        self.seen[base] = n + 1
        return base if n == 0 else f"{base}-{n}"


# --------------------------------------------------------------------------------------------
# Syntax highlighting
# --------------------------------------------------------------------------------------------

PY_KW = ("and as assert async await break class continue def del elif else except finally for from "
         "global if import in is lambda nonlocal not or pass raise return try while with yield "
         "None True False").split()
SH_KW = ("if then else elif fi for while do done case esac in function return export source "
         "set unset local").split()
PS_KW = ("if else elseif foreach for while do function param return try catch finally throw "
         "switch in").split()
KQL_KW = ("where project extend summarize by join kind on let take limit top sort order asc desc "
          "count distinct union render mv-expand parse evaluate datatable print range and or not "
          "in has contains startswith endswith between ago now").split()

TOKEN_RES = {
    "python": [
        ("cm", r"#[^\n]*"),
        ("st", r'[rbfuRBFU]{0,2}"""[\s\S]*?"""|[rbfuRBFU]{0,2}\'\'\'[\s\S]*?\'\'\''
               r'|[rbfuRBFU]{0,2}"(?:\\.|[^"\\\n])*"|[rbfuRBFU]{0,2}\'(?:\\.|[^\'\\\n])*\''),
        ("dc", r"@[\w.]+"),
        ("nu", r"\b\d+(?:\.\d+)?\b"),
        ("kw", r"\b(?:" + "|".join(PY_KW) + r")\b"),
        ("fn", r"\b[A-Za-z_]\w*(?=\()"),
        ("op", r"[|&~]"),
    ],
    "bash": [
        ("cm", r"(?<![\w$])#[^\n]*"),
        ("st", r'"(?:\\.|[^"\\])*"|\'[^\']*\''),
        ("va", r"\$\{?\w+\}?"),
        ("kw", r"\b(?:" + "|".join(SH_KW) + r")\b"),
        ("fn", r"(?:(?<=^)|(?<=\n)|(?<=&& )|(?<=\| ))[\w.\-/]+"),
        ("fl", r"(?<=\s)--?[\w\-]+"),
    ],
    "powershell": [
        ("cm", r"#[^\n]*"),
        ("st", r'"(?:`.|[^"`])*"|\'[^\']*\''),
        ("va", r"\$[\w:]+"),
        ("kw", r"\b(?:" + "|".join(PS_KW) + r")\b"),
        ("fn", r"\b[A-Z][a-z]+-[A-Za-z]+\b|(?:(?<=^)|(?<=\n))[\w.\-\\]+"),
        ("fl", r"(?<=\s)-[A-Za-z]\w*"),
    ],
    "kql": [
        ("cm", r"//[^\n]*"),
        ("st", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
        ("nu", r"\b\d+(?:\.\d+)?[dhms]?\b"),
        ("op", r"\|"),
        ("kw", r"(?<![\w-])(?:" + "|".join(re.escape(k) for k in KQL_KW) + r")(?![\w-])"),
        ("fn", r"\b[A-Za-z_]\w*(?=\()"),
        ("ty", r"(?:(?<=^)|(?<=\n))[A-Z]\w+"),
    ],
}
LANG_ALIASES = {"py": "python", "sh": "bash", "shell": "bash", "zsh": "bash", "console": "bash",
                "ps1": "powershell", "pwsh": "powershell", "kusto": "kql"}
LANG_LABELS = {"python": "Python", "bash": "Shell", "powershell": "PowerShell", "kql": "KQL"}
_COMPILED = {lang: re.compile("|".join(f"(?P<{name}>{rx})" for name, rx in parts))
             for lang, parts in TOKEN_RES.items()}


def highlight(code: str, lang: str) -> str:
    lang = LANG_ALIASES.get(lang, lang)
    rx = _COMPILED.get(lang)
    if rx is None:
        return html.escape(code, quote=False)
    out, pos = [], 0
    for m in rx.finditer(code):
        if m.start() == m.end():
            continue
        out.append(html.escape(code[pos:m.start()], quote=False))
        out.append(f'<span class="t-{m.lastgroup}">{html.escape(m.group(), quote=False)}</span>')
        pos = m.end()
    out.append(html.escape(code[pos:], quote=False))
    return "".join(out)


def code_block(code: str, lang: str) -> str:
    lang = LANG_ALIASES.get(lang.lower(), lang.lower())
    label = LANG_LABELS.get(lang, "Output" if not lang else lang)
    kind = "output" if not lang else lang
    return (f'<div class="code" data-lang="{html.escape(kind)}">'
            f'<div class="code-bar"><span>{html.escape(label)}</span>'
            f'<button class="copy" type="button" aria-label="Copy code">Copy</button></div>'
            f'<pre><code>{highlight(code, lang)}</code></pre></div>')


# --------------------------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------------------------

ALLOWED_TAGS = re.compile(r"&lt;(/?)(sub|sup|b|i|em|strong|kbd|br)\s*/?&gt;")
CALLOUTS = {"NOTE": "Note", "TIP": "Tip", "IMPORTANT": "Important", "WARNING": "Warning",
            "CAUTION": "Caution"}


class Page:
    """One rendered Markdown file: its HTML, title, table of contents and anchors."""

    def __init__(self, slug: str, source: str, rewrite) -> None:
        self.slug, self.source, self.rewrite = slug, source, rewrite
        self.anchors = Anchors()
        self.ids: set[str] = set()
        self.toc: list[tuple[int, str, str]] = []
        self.sections: list[dict] = []
        self.title = ""
        self.links: list[str] = []

    # ---- inline ----

    def inline(self, text: str) -> str:
        codes: list[str] = []

        def stash_code(m: re.Match) -> str:
            codes.append(f"<code>{html.escape(m.group(2).strip() if m.group(1) != '`' else m.group(2), quote=False)}</code>")
            return f"\x00{len(codes) - 1}\x00"

        text = re.sub(r"(`+)(.+?)\1", stash_code, text)
        text = html.escape(text, quote=False)
        text = ALLOWED_TAGS.sub(r"<\1\2>", text)

        def image(m: re.Match) -> str:
            alt, src = m.group(1), m.group(2)
            return f'<img src="{html.escape(self.rewrite(src, self), quote=True)}" alt="{alt}">'

        def link(m: re.Match) -> str:
            label, href = m.group(1), m.group(2)
            target = self.rewrite(href, self)
            self.links.append(target)
            ext = ' target="_blank" rel="noopener"' if target.startswith("http") else ""
            return f'<a href="{html.escape(target, quote=True)}"{ext}>{label}</a>'

        text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", image, text)
        text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+)\)", link, text)
        text = re.sub(r"\*\*([\s\S]+?)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", text)
        text = re.sub(r"(?<![\w])_(?!\s)([^_]+?)(?<!\s)_(?![\w])", r"<em>\1</em>", text)
        text = text.replace(" \u2192 ", " &rarr; ")
        return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)

    # ---- blocks ----

    def render(self, md: str) -> str:
        return "\n".join(self.blocks(md.replace("\t", "    ").split("\n")))

    def heading(self, level: int, raw: str) -> str:
        inner = self.inline(raw.strip().rstrip("#").strip())
        plain = html.unescape(re.sub(r"<[^>]+>", "", inner))
        hid = self.anchors.make(plain)
        self.ids.add(hid)
        if level == 1 and not self.title:
            self.title = plain
            return f'<h1 id="{hid}">{inner}</h1>'
        if level in (2, 3):
            self.toc.append((level, hid, inner))
        self.sections.append({"t": plain, "id": hid, "x": ""})
        return (f'<h{level} id="{hid}">{inner}'
                f'<a class="anchor" href="#{hid}" aria-label="Link to this section">#</a></h{level}>')

    def note_text(self, text: str) -> None:
        if self.sections and len(self.sections[-1]["x"]) < 180:
            plain = html.unescape(re.sub(r"<[^>]+>", "", text))
            self.sections[-1]["x"] = (self.sections[-1]["x"] + " " + plain).strip()[:180]

    def blocks(self, lines: list[str]) -> list[str]:
        out: list[str] = []
        i, n = 0, len(lines)
        while i < n:
            line = lines[i]
            stripped = line.strip()
            if not stripped:
                i += 1
                continue

            fence = re.match(r"^(\s*)(```+|~~~+)\s*([\w+-]*)", line)
            if fence:
                indent, mark, lang = len(fence.group(1)), fence.group(2), fence.group(3)
                body: list[str] = []
                i += 1
                while i < n and not lines[i].strip().startswith(mark):
                    body.append(lines[i][indent:] if lines[i][:indent].strip() == "" else lines[i])
                    i += 1
                i += 1
                out.append(code_block("\n".join(body), lang))
                continue

            h = re.match(r"^(#{1,6})\s+(.*)$", line)
            if h:
                out.append(self.heading(len(h.group(1)), h.group(2)))
                i += 1
                continue

            if re.match(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$", line):
                out.append("<hr>")
                i += 1
                continue

            if line.startswith("    "):
                body = []
                while i < n and (lines[i].startswith("    ") or not lines[i].strip()):
                    body.append(lines[i][4:])
                    i += 1
                while body and not body[-1].strip():
                    body.pop()
                first = body[0] if body else ""
                out.append(code_block("\n".join(body), "python" if re.search(r"[=(]", first) else ""))
                continue

            if stripped.startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1]):
                rows = []
                while i < n and lines[i].strip().startswith("|"):
                    rows.append(lines[i])
                    i += 1
                out.append(self.table(rows))
                continue

            if stripped.startswith(">"):
                quoted = []
                while i < n and lines[i].strip().startswith(">"):
                    quoted.append(re.sub(r"^\s*>\s?", "", lines[i]))
                    i += 1
                out.append(self.quote(quoted))
                continue

            if re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", line):
                i, rendered = self.list_block(lines, i)
                out.append(rendered)
                continue

            if re.match(r"^\s*<(?:p|div|picture|details|summary|table)\b", line, re.I):
                block = []
                while i < n and lines[i].strip():
                    block.append(lines[i])
                    i += 1
                out.append(self.html_block("\n".join(block)))
                continue

            para = []
            while i < n and lines[i].strip() and not self.starts_block(lines, i):
                para.append(lines[i].strip())
                i += 1
            text = self.inline("\n".join(para))
            text = re.sub(r"(?:\\|  )\n", "<br>\n", text)
            self.note_text(text)
            out.append(f"<p>{text}</p>")
        return out

    def starts_block(self, lines: list[str], i: int) -> bool:
        line = lines[i]
        s = line.strip()
        return bool(
            re.match(r"^(#{1,6})\s", line) or s.startswith("```") or s.startswith("~~~")
            or s.startswith(">") or re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", line)
            or (s.startswith("|") and i + 1 < len(lines) and "-" in lines[i + 1] and lines[i + 1].strip().startswith("|"))
            or re.match(r"^\s*(?:-{3,}|\*{3,})\s*$", line)
        )

    def html_block(self, block: str) -> str:
        """Raw HTML from the README: keep it, but send its links through the same rewriting."""
        def fix(m: re.Match) -> str:
            target = self.rewrite(m.group(2), self)
            if m.group(1) == "href":
                self.links.append(target)
            return f'{m.group(1)}="{html.escape(target, quote=True)}"'
        return re.sub(r'(href|src|srcset)="([^"]+)"', fix, block)

    def split_row(self, row: str) -> list[str]:
        row = row.strip()
        if row.startswith("|"):
            row = row[1:]
        if row.endswith("|") and not row.endswith("\\|"):
            row = row[:-1]
        return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)]

    def table(self, rows: list[str]) -> str:
        head = self.split_row(rows[0])
        aligns = []
        for spec in self.split_row(rows[1]):
            left, right = spec.startswith(":"), spec.endswith(":")
            aligns.append("center" if left and right else "right" if right else "")
        def cell(tag: str, text: str, k: int) -> str:
            a = aligns[k] if k < len(aligns) and aligns[k] else ""
            style = f' style="text-align:{a}"' if a else ""
            return f"<{tag}{style}>{self.inline(text)}</{tag}>"
        th = "".join(cell("th", c, k) for k, c in enumerate(head))
        body = []
        for r in rows[2:]:
            cells = self.split_row(r)
            body.append("<tr>" + "".join(cell("td", c, k) for k, c in enumerate(cells)) + "</tr>")
            self.note_text(" ".join(cells))
        return (f'<div class="table-wrap"><table><thead><tr>{th}</tr></thead>'
                f'<tbody>{"".join(body)}</tbody></table></div>')

    def quote(self, quoted: list[str]) -> str:
        m = re.match(r"^\[!(\w+)\]\s*$", quoted[0].strip()) if quoted else None
        if m and m.group(1).upper() in CALLOUTS:
            kind = m.group(1).upper()
            inner = "\n".join(self.blocks(quoted[1:]))
            return (f'<div class="callout callout-{kind.lower()}">'
                    f'<div class="callout-title">{CALLOUTS[kind]}</div>{inner}</div>')
        return f"<blockquote>{''.join(self.blocks(quoted))}</blockquote>"

    def list_block(self, lines: list[str], i: int) -> tuple[int, str]:
        first = re.match(r"^(\s*)([-*+]|\d+[.)])\s+", lines[i])
        base = len(first.group(1))
        ordered = first.group(2)[0].isdigit()
        start = int(re.match(r"\d+", first.group(2)).group()) if ordered else 1
        items: list[list[str]] = []
        loose = False
        n = len(lines)
        while i < n:
            line = lines[i]
            m = re.match(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$", line)
            if m and len(m.group(1)) == base and (m.group(2)[0].isdigit() == ordered):
                content_indent = len(line) - len(m.group(3))
                items.append([m.group(3)])
                i += 1
                while i < n:
                    nxt = lines[i]
                    if not nxt.strip():
                        # a blank line continues the item only if indented content follows
                        j = i + 1
                        while j < n and not lines[j].strip():
                            j += 1
                        if j < n and (len(lines[j]) - len(lines[j].lstrip())) > base:
                            items[-1].extend([""] * (j - i))
                            loose = loose or not re.match(r"^\s*(?:[-*+]|\d+[.)])\s", lines[j])
                            i = j
                            continue
                        if j < n and re.match(r"^(\s*)([-*+]|\d+[.)])\s", lines[j]) and \
                                len(lines[j]) - len(lines[j].lstrip()) == base:
                            i = j
                            loose = True
                        break
                    indent = len(nxt) - len(nxt.lstrip())
                    if indent <= base and (re.match(r"^\s*(?:[-*+]|\d+[.)])\s", nxt) or self.starts_block(lines, i)):
                        break
                    cut = min(indent, content_indent)
                    items[-1].append(nxt[cut:] if indent > base else nxt.strip())
                    i += 1
                if i < n and not lines[i].strip():
                    break
            else:
                break
        tag = "ol" if ordered else "ul"
        attr = f' start="{start}"' if ordered and start != 1 else ""
        html_items = []
        for item in items:
            inner = self.blocks(item)
            if not loose and inner and inner[0].startswith("<p>"):
                inner[0] = inner[0][3:-4]
            html_items.append("<li>" + "\n".join(inner) + "</li>")
        return i, f"<{tag}{attr}>" + "".join(html_items) + f"</{tag}>"


# --------------------------------------------------------------------------------------------
# Links
# --------------------------------------------------------------------------------------------

def make_rewriter(prefix: str = ""):
    """Map a link written for GitHub to its place on the site."""
    def rewrite(href: str, page: Page | None) -> str:
        if re.match(r"^[a-z]+:", href) or href.startswith("#"):
            return href
        path, _, frag = href.partition("#")
        frag = f"#{frag}" if frag else ""
        base = Path(page.source).parent if page else Path(".")
        resolved = (base / path).as_posix()
        parts = []
        for p in resolved.split("/"):
            if p == "..":
                parts and parts.pop()
            elif p not in ("", "."):
                parts.append(p)
        resolved = "/".join(parts)
        if resolved in SOURCE_TO_SLUG:
            return f"{prefix}{SOURCE_TO_SLUG[resolved]}.html{frag}"
        if resolved.startswith("docs/images/"):
            return f"{prefix}assets/img/{resolved.rsplit('/', 1)[1]}"
        if not (ROOT / resolved).exists():
            MISSING.append(f"{page.source if page else '?'}: {href} (no such file in the repository)")
        kind = "tree" if resolved in ("src", "tests", "examples", "scripts", "docs") or resolved.endswith("/") else "blob"
        return f"{REPO}/{kind}/main/{resolved}{frag}"
    return rewrite


# --------------------------------------------------------------------------------------------
# Page shell
# --------------------------------------------------------------------------------------------

GITHUB_SVG = ('<svg viewBox="0 0 16 16" width="18" height="18" aria-hidden="true"><path fill="currentColor" '
              'd="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49'
              '-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 '
              '1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82'
              '-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 '
              '2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73'
              '.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>')


def topbar(active: str, version: str) -> str:
    def nav(href: str, label: str, key: str) -> str:
        cur = ' aria-current="page"' if key == active else ""
        return f'<a href="{href}"{cur}>{label}</a>'
    return f"""<header class="topbar">
  <div class="topbar-inner">
    <button class="menu-toggle" type="button" aria-label="Open the docs menu" aria-controls="sidebar" aria-expanded="false"><span></span><span></span><span></span></button>
    <a class="brand" href="index.html" aria-label="cindertrace home">
      <img src="assets/img/icon-64.png" alt="" width="30" height="30">
      <span class="brand-word"><span class="brand-cinder">cinder</span><span class="brand-trace">trace</span></span>
    </a>
    <nav class="mainnav" aria-label="Main">
      {nav("index.html", "Home", "home")}
      {nav("quickstart.html", "Docs", "docs")}
      {nav("api.html", "API", "api")}
      {nav("play.html", "Lab", "lab")}
      <a href="{REPO}" target="_blank" rel="noopener" class="gh">{GITHUB_SVG}<span>GitHub</span></a>
    </nav>
    <button class="search-open" type="button" aria-label="Search the docs"><span>Search</span><kbd>/</kbd></button>
    <a class="version" href="changelog.html" title="Changelog">v{version}</a>
  </div>
  <div class="trace-line" aria-hidden="true"></div>
</header>"""


def search_dialog() -> str:
    return """<div class="search" role="dialog" aria-modal="true" aria-label="Search" hidden>
  <div class="search-box">
    <input type="search" placeholder="Search the docs: tables, functions, commands..." aria-label="Search" autocomplete="off" spellcheck="false">
    <ol class="search-results"></ol>
    <p class="search-hint"><kbd>&uarr;</kbd><kbd>&darr;</kbd> to move, <kbd>Enter</kbd> to open, <kbd>Esc</kbd> to close</p>
  </div>
</div>"""


def footer(version: str) -> str:
    return f"""<footer class="footer">
  <div class="footer-inner">
    <div class="footer-brand"><img src="assets/img/icon-64.png" alt="" width="26" height="26"><span><b>cindertrace</b> &middot; Follow the trace.</span></div>
    <nav aria-label="Footer">
      <a href="index.html">Home</a><a href="quickstart.html">Docs</a><a href="api.html">API</a><a href="play.html">Lab terminal</a>
      <a href="changelog.html">Changelog</a><a href="{REPO}" target="_blank" rel="noopener">GitHub</a>
      <a href="{PYPI}" target="_blank" rel="noopener">PyPI</a>
    </nav>
    <p>Version {version}. Created and maintained by <a href="https://github.com/EthicSyber" target="_blank" rel="noopener">EthicSyber</a>. Released under the <a href="{REPO}/blob/main/LICENSE" target="_blank" rel="noopener">MIT licence</a>.</p>
  </div>
</footer>"""


def head(title: str, description: str, page: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(description, quote=True)}">
<meta name="theme-color" content="#03060d">
<meta property="og:title" content="{html.escape(title, quote=True)}">
<meta property="og:description" content="{html.escape(description, quote=True)}">
<meta property="og:image" content="{SITE_URL}assets/img/social-preview.png">
<meta property="og:url" content="{SITE_URL}{page}">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/png" href="assets/img/icon-64.png">
<link rel="apple-touch-icon" href="assets/img/icon-512.png">
<link rel="stylesheet" href="assets/style.css">
<script src="assets/site.js" defer></script>
<script src="assets/search-index.js" defer></script>
</head>"""


def sidebar(active_slug: str) -> str:
    groups = []
    for section, items in PAGES:
        links = []
        for slug, _, label in items:
            cur = ' aria-current="page"' if slug == active_slug else ""
            links.append(f'<li><a href="{slug}.html"{cur}>{label}</a></li>')
        groups.append(f'<div class="side-group"><p class="side-title">{section}</p><ul>{"".join(links)}</ul></div>')
    return f'<aside class="sidebar" id="sidebar" aria-label="Docs">{"".join(groups)}</aside>'


def doc_page(page: Page, body: str, version: str, section: str, label: str) -> str:
    entries = page.toc
    if len(entries) > 60:  # the generated references: list only their sections
        entries = [e for e in entries if e[0] == 2]
    toc = "".join(
        f'<li class="toc-l{lvl}"><a href="#{hid}">{text}</a></li>' for lvl, hid, text in entries
    )
    toc_html = (f'<nav class="toc" aria-label="On this page"><p class="side-title">On this page</p>'
                f'<ol>{toc}</ol></nav>') if page.toc else '<nav class="toc"></nav>'
    active = "api" if page.slug == "api" else "docs"
    edit = f"{REPO}/blob/main/{page.source}"
    generated = page.slug in ("api", "cli", "schema")
    note = ("Generated from the code" if generated else "Edit this page")
    desc = page.sections[0]["x"] if page.sections and page.sections[0]["x"] else page.title
    return f"""{head(f"{label} · cindertrace", desc or page.title, f"{page.slug}.html")}
<body class="doc">
{topbar(active, version)}
<div class="layout">
{sidebar(page.slug)}
<main class="content" id="main">
  <p class="crumbs"><span>{section}</span><span class="sep">/</span><span>{label}</span></p>
  <article class="prose">
{body}
  </article>
  <p class="edit"><a href="{edit}" target="_blank" rel="noopener">{GITHUB_SVG}{note} on GitHub</a></p>
  {pager(page.slug)}
</main>
{toc_html}
</div>
<div class="scrim" hidden></div>
{search_dialog()}
{footer(version)}
</body>
</html>
"""


def pager(slug: str) -> str:
    flat = [(s, label) for _, items in PAGES for s, _, label in items]
    k = [s for s, _ in flat].index(slug)
    prev = (f'<a class="prev" href="{flat[k-1][0]}.html"><small>Previous</small>{flat[k-1][1]}</a>'
            if k > 0 else "<span></span>")
    nxt = (f'<a class="next" href="{flat[k+1][0]}.html"><small>Next</small>{flat[k+1][1]}</a>'
           if k + 1 < len(flat) else "<span></span>")
    return f'<nav class="pager" aria-label="Pages">{prev}{nxt}</nav>'


# --------------------------------------------------------------------------------------------
# Landing page
# --------------------------------------------------------------------------------------------

HOME_PYTHON = '''from cindertrace import F, where, summarize
from cindertrace.schema.defender import DeviceProcessEvents as P

office = ("winword.exe", "excel.exe")
shells = ("powershell.exe", "cmd.exe")

hunt = (P
    | where(P.Timestamp > F.ago("7d"),
            P.InitiatingProcessFileName.in_(*office),
            P.FileName.in_(*shells))
    | summarize(Launches=F.count(),
                by=[P.DeviceName, P.FileName]))

print(hunt.kql())'''

HOME_LAB = """pip install cindertrace
cindertrace hunts
cindertrace show office_spawning_shell
cindertrace lab office_spawning_shell --scenario phishing"""

HOME_KQL = '''DeviceProcessEvents
| where Timestamp > ago(7d) and InitiatingProcessFileName in ("winword.exe", "excel.exe") and FileName in ("powershell.exe", "cmd.exe")
| summarize Launches = count() by DeviceName, FileName'''


def home_page(version: str) -> str:
    template = (SITE_SRC / "home.html").read_text(encoding="utf-8")
    body = (template.replace("{{version}}", version)
            .replace("{{python_sample}}", code_block(HOME_PYTHON, "python"))
            .replace("{{kql_sample}}", code_block(HOME_KQL, "kql"))
            .replace("{{lab_sample}}", code_block(HOME_LAB, "bash")))
    return f"""{head("cindertrace · Follow the trace", "Write KQL threat hunts in Python, prove them against planted attacks, then run them on Kusto and Defender.", "")}
<body class="home">
<canvas class="embers" aria-hidden="true"></canvas>
{topbar("home", version)}
{body}
{search_dialog()}
{footer(version)}
</body>
</html>
"""


def play_page(version: str) -> str:
    body = (SITE_SRC / "play.html").read_text(encoding="utf-8").replace("{{version}}", version)
    return f"""{head("Lab terminal · cindertrace", "Practise cindertrace in your browser: pipe-style KQL hunts over fake Defender data with planted attacks.", "play.html")}
<body class="home play-page">
<canvas class="embers" aria-hidden="true"></canvas>
{topbar("lab", version)}
{body}
{search_dialog()}
{footer(version)}
<script src="assets/play/ui.js" defer></script>
</body>
</html>
"""


def package_zip() -> bytes:
    """src/cindertrace as a zip for the lab terminal (fixed timestamps, so the same code gives the same file)."""
    buf = io.BytesIO()
    src = ROOT / "src"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted((src / "cindertrace").rglob("*")):
            if path.is_dir() or "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            info = zipfile.ZipInfo(path.relative_to(src).as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, path.read_bytes())
    return buf.getvalue()


def fetch_runtime() -> Path:
    """The runtime's release archive: from the cache, or downloaded once and checked against its hash."""
    CACHE.mkdir(parents=True, exist_ok=True)
    tgz = CACHE / f"pyodide-{RUNTIME_VERSION}.tgz"
    if not tgz.exists():
        print(f"downloading {RUNTIME_URL}")
        with urllib.request.urlopen(RUNTIME_URL, timeout=120) as resp:  # noqa: S310  (fixed https URL)
            data = resp.read()
        tmp = tgz.with_suffix(".part")
        tmp.write_bytes(data)
        tmp.replace(tgz)
    digest = base64.b64encode(hashlib.sha512(tgz.read_bytes()).digest()).decode()
    if digest != RUNTIME_SHA512:
        tgz.unlink()
        raise SystemExit(f"{RUNTIME_URL} doesn't match its published hash; not using it")
    return tgz


def install_runtime(dest: Path) -> None:
    with tarfile.open(fetch_runtime(), "r:gz") as tf:
        for name in RUNTIME_FILES:
            member = tf.getmember(f"package/{name}")
            data = tf.extractfile(member).read()
            (dest / name).write_bytes(data)


def not_found_page(version: str) -> str:
    return f"""{head("Lost the trace · cindertrace", "Page not found.", "404.html")}
<body class="home">
<canvas class="embers" aria-hidden="true"></canvas>
{topbar("", version)}
<main class="lost">
  <p class="eyebrow">404</p>
  <h1>The trace goes cold here.</h1>
  <p>This page doesn't exist, or it moved. Pick the trail back up from the docs.</p>
  <p class="cta"><a class="btn btn-primary" href="index.html">Home</a><a class="btn" href="quickstart.html">Quick start</a><a class="btn" href="api.html">API</a></p>
</main>
{search_dialog()}
{footer(version)}
</body>
</html>
"""


# --------------------------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------------------------

def read_version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else "0"


def load_markdown(source: str) -> str:
    text = re.sub(r"<!-- (cindertrace:(?:header|footer)) -->.*?<!-- /\1 -->\n*", "",
                  (ROOT / source).read_text(encoding="utf-8"), flags=re.S)
    if source == "README.md":
        # the README's centred banner and link row are replaced by the site's own header
        text = text[text.index("\n# ") + 1:]
    return text


def build(out: Path, runtime: bool = False) -> list[str]:
    version = read_version()
    MISSING.clear()
    if out.exists():
        shutil.rmtree(out)
    (out / "assets" / "img").mkdir(parents=True)
    for name in ("style.css", "site.js"):
        shutil.copy(SITE_SRC / name, out / "assets" / name)
    for name in IMAGES:
        shutil.copy(ROOT / "docs" / "images" / name, out / "assets" / "img" / name)

    play = out / "assets" / "play"
    (play / "runtime").mkdir(parents=True)
    for name in ("ui.js", "worker.js", "play.py"):
        shutil.copy(SITE_SRC / "play" / name, play / name)
    (play / "cindertrace.zip").write_bytes(package_zip())
    (play / "runtime" / "NOTICE.txt").write_text(RUNTIME_NOTICE, encoding="utf-8")
    if runtime:
        install_runtime(play / "runtime")

    rewrite = make_rewriter()
    pages: dict[str, Page] = {}
    search: list[dict] = []
    for section, items in PAGES:
        for slug, source, label in items:
            page = Page(slug, source, rewrite)
            body = page.render(load_markdown(source))
            pages[slug] = page
            (out / f"{slug}.html").write_text(doc_page(page, body, version, section, label), encoding="utf-8")
            search.append({"p": label, "t": label, "u": f"{slug}.html", "x": page.title})
            for s in page.sections:
                search.append({"p": label, "t": s["t"], "u": f"{slug}.html#{s['id']}", "x": s["x"]})

    home = Page("index", "README.md", rewrite)
    home_html = home_page(version)
    home.links = re.findall(r'href="([^"]+)"', home_html)
    (out / "index.html").write_text(home_html, encoding="utf-8")
    (out / "404.html").write_text(not_found_page(version), encoding="utf-8")
    play_html = play_page(version)
    (out / "play.html").write_text(play_html, encoding="utf-8")
    home.links += re.findall(r'href="([^"]+)"', play_html)
    search.insert(0, {"p": "Lab", "t": "Lab terminal", "u": "play.html",
                      "x": "Practise queries in the browser on fake data with planted attacks: six challenges."})
    (out / "assets" / "search-index.js").write_text(
        "window.CINDER_SEARCH=" + json.dumps(search, ensure_ascii=False, separators=(",", ":")) + ";\n",
        encoding="utf-8")

    # every internal link must land on a page, and every #anchor on a heading
    broken = list(dict.fromkeys(MISSING))
    for page in [*pages.values(), home]:
        for target in page.links:
            if re.match(r"^[a-z]+:", target):
                continue
            path, _, frag = target.partition("#")
            dest = page.slug if not path else path.removesuffix(".html")
            if path.startswith("assets/"):
                if not (out / path).exists():
                    broken.append(f"{page.source}: {target}")
                continue
            if dest in ("index", "play"):
                continue
            if dest not in pages:
                broken.append(f"{page.source}: {target} (no such page)")
            elif frag and frag not in pages[dest].ids:
                broken.append(f"{page.source}: {target} (no such heading)")
    return broken


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the cindertrace website.")
    ap.add_argument("--out", type=Path, default=ROOT / "_site", help="output folder (default: _site)")
    ap.add_argument("--check", action="store_true", help="build into a temporary folder; fail on broken links")
    ap.add_argument("--runtime", action="store_true",
                    help="include the lab terminal's Python runtime (downloaded once, about 6.5 MB, then cached in .cache/)")
    args = ap.parse_args(argv)
    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            broken = build(Path(tmp) / "site", args.runtime)
    else:
        broken = build(args.out, args.runtime)
    for b in broken:
        print(f"broken link: {b}", file=sys.stderr)
    if broken:
        return 1
    if not args.check:
        print(f"site written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
