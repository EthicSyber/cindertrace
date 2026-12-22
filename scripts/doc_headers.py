"""The blue-fire header and footer on every Markdown doc, and the README's badges, as GitHub shows them.

    python scripts/doc_headers.py            # write the header images and update the docs
    python scripts/doc_headers.py --check    # fail if a doc or image is out of date

GitHub doesn't let a Markdown file bring its own styles, so the theme travels as images: each doc
starts with a header strip (docs/images/headers/<page>.svg: the flame mark, the section and the
page, on the site's dark grid) and a row of links to the website, the docs, the API and GitHub, and
ends with a trace-line footer. Both sit between marker comments, so running this again replaces them
and the website build leaves them out (the site has its own header).

The flame mark is embedded in each SVG (from docs/images/headers/mark.b64, a small copy of
docs/images/mark.png), because GitHub shows SVGs as images and an image can't load another file. make_reference.py calls header() and footer() for the generated API, CLI and SCHEMA
pages, so regenerating them keeps the theme.

The README keeps its banner and gets a row of badges under it: the PyPI version and Python range
(read from pyproject.toml, so CI fails if a release forgets to regenerate them), no dependencies, the
licence and the website, drawn in the site's colours, then GitHub's own live badges for the tests and
the website deployment.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
HEADERS = DOCS / "images" / "headers"
SITE = "https://ethicsyber.github.io/cindertrace/"
REPO = "https://github.com/EthicSyber/cindertrace"

# source file -> (header image name, section, page title on the strip, page on the website)
PAGES = {
    "docs/QUICKSTART.md": ("quickstart", "Start", "Quick start", "quickstart.html"),
    "docs/SETUP.md": ("setup", "Start", "Setup", "setup.html"),
    "docs/COOKBOOK.md": ("cookbook", "Guide", "Cookbook", "cookbook.html"),
    "docs/REFERENCE.md": ("reference", "Guide", "How it works", "reference.html"),
    "docs/COLLECT.md": ("collect", "Guide", "Host collection", "collect.html"),
    "docs/TESTING.md": ("testing", "Guide", "Testing", "testing.html"),
    "docs/API.md": ("api", "Reference", "Library API", "api.html"),
    "docs/CLI.md": ("cli", "Reference", "Command line", "cli.html"),
    "docs/SCHEMA.md": ("schema", "Reference", "Tables and columns", "schema.html"),
    "docs/RELEASING.md": ("releasing", "Project", "Releasing", ""),
    "CHANGELOG.md": ("changelog", "Project", "Changelog", "changelog.html"),
}
GENERATED = {"docs/API.md", "docs/CLI.md", "docs/SCHEMA.md"}

HEADER_START, HEADER_END = "<!-- cindertrace:header -->", "<!-- /cindertrace:header -->"
FOOTER_START, FOOTER_END = "<!-- cindertrace:footer -->", "<!-- /cindertrace:footer -->"
BLOCK_RE = re.compile(r"<!-- (cindertrace:(?:header|footer)) -->.*?<!-- /\1 -->\n*", re.S)


def _rel(source: str, target: str) -> str:
    """A link from `source` to the repository file `target`."""
    return os.path.relpath(target, os.path.dirname(source) or ".").replace(os.sep, "/")


def svg(section: str, title: str, mark_b64: str) -> str:
    title_x = 196
    return f"""<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1280" height="168" viewBox="0 0 1280 168" role="img" aria-label="cindertrace: {section}, {title}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#03060d"/><stop offset="1" stop-color="#071326"/>
    </linearGradient>
    <radialGradient id="glow" cx="0.12" cy="0.5" r="0.5">
      <stop offset="0" stop-color="#2a86ff" stop-opacity="0.38"/><stop offset="1" stop-color="#2a86ff" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="flame" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#1546d6"/><stop offset="0.35" stop-color="#2a86ff"/>
      <stop offset="0.7" stop-color="#3fd2ff"/><stop offset="1" stop-color="#b8f1ff"/>
    </linearGradient>
    <linearGradient id="trace" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#3fd2ff" stop-opacity="0"/><stop offset="0.25" stop-color="#2a86ff"/>
      <stop offset="0.6" stop-color="#3fd2ff"/><stop offset="1" stop-color="#b8f1ff" stop-opacity="0"/>
    </linearGradient>
    <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
      <path d="M32 0H0V32" fill="none" stroke="#3fd2ff" stroke-opacity="0.07"/>
    </pattern>
    <filter id="blur" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3"/></filter>
    <clipPath id="card"><rect width="1280" height="168" rx="18"/></clipPath>
  </defs>
  <g clip-path="url(#card)">
    <rect width="1280" height="168" fill="url(#bg)"/>
    <rect width="1280" height="168" fill="url(#grid)"/>
    <rect width="1280" height="168" fill="url(#glow)"/>
    <g fill="#8fe3ff">
      <circle cx="1010" cy="38" r="2" opacity="0.8"/><circle cx="1088" cy="70" r="1.4" opacity="0.6"/>
      <circle cx="1170" cy="30" r="2.4" opacity="0.7"/><circle cx="1220" cy="96" r="1.6" opacity="0.5"/>
      <circle cx="930" cy="62" r="1.2" opacity="0.5"/><circle cx="150" cy="30" r="1.6" opacity="0.7"/>
      <circle cx="168" cy="58" r="1.1" opacity="0.5"/>
    </g>
    <g fill="#3fd2ff" filter="url(#blur)" opacity="0.8">
      <circle cx="1010" cy="38" r="5"/><circle cx="1170" cy="30" r="6"/>
    </g>
    <image x="58" y="20" width="72" height="130" xlink:href="data:image/png;base64,{mark_b64}"/>
    <text x="{title_x - 30}" y="64" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="17" font-weight="600" letter-spacing="3.5" fill="#3fd2ff">CINDERTRACE  /  {section.upper()}</text>
    <text x="{title_x - 30}" y="114" font-family="system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="44" font-weight="700" fill="url(#flame)">{title}</text>
    <path d="M166 138 H700 l14 -10 h120 l14 10 H1240" fill="none" stroke="url(#trace)" stroke-width="2"/>
    <circle cx="714" cy="128" r="4" fill="#b8f1ff"/><circle cx="834" cy="128" r="4" fill="#b8f1ff"/>
    <circle cx="714" cy="128" r="9" fill="#3fd2ff" opacity="0.5" filter="url(#blur)"/>
    <text x="1240" y="114" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="15" letter-spacing="2" fill="#5c7396">FOLLOW THE TRACE</text>
    <rect x="0.5" y="0.5" width="1279" height="167" rx="18" fill="none" stroke="#3fd2ff" stroke-opacity="0.28"/>
  </g>
</svg>
"""


def footer_svg() -> str:
    return """<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="24" viewBox="0 0 1280 24" role="img" aria-label="">
  <defs>
    <linearGradient id="t" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#3fd2ff" stop-opacity="0"/><stop offset="0.3" stop-color="#2a86ff"/>
      <stop offset="0.5" stop-color="#b8f1ff"/><stop offset="0.7" stop-color="#2a86ff"/>
      <stop offset="1" stop-color="#3fd2ff" stop-opacity="0"/>
    </linearGradient>
    <filter id="b" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3"/></filter>
  </defs>
  <path d="M40 12 H560 l10 -6 h140 l10 6 H1240" fill="none" stroke="url(#t)" stroke-width="2"/>
  <circle cx="640" cy="6" r="8" fill="#3fd2ff" opacity="0.6" filter="url(#b)"/>
  <circle cx="640" cy="6" r="3.5" fill="#e6fbff"/>
</svg>
"""


def header(source: str) -> str:
    name, section, title, _ = PAGES[source]
    img = _rel(source, f"docs/images/headers/{name}.svg")
    docs = _rel(source, "docs/QUICKSTART.md")
    api = _rel(source, "docs/API.md")
    return (f"{HEADER_START}\n"
            f'<p align="center"><a href="{SITE}"><img src="{img}" alt="cindertrace: {title}" width="100%"></a></p>\n'
            f'<p align="center"><a href="{SITE}"><b>Website</b></a> · <a href="{docs}">Docs</a> · '
            f'<a href="{api}">API</a> · <a href="{REPO}">GitHub</a></p>\n'
            f"{HEADER_END}\n\n")


def footer(source: str) -> str:
    name, _, title, page = PAGES[source]
    img = _rel(source, "docs/images/headers/footer.svg")
    on_site = f'<a href="{SITE}{page}">Read this page on the website</a> · ' if page else ""
    return (f"\n{FOOTER_START}\n"
            f'<p align="center"><img src="{img}" alt="" width="100%"></p>\n'
            f'<p align="center"><sub>{on_site}<b>cindertrace</b> · Follow the trace.</sub></p>\n'
            f"{FOOTER_END}\n")


def themed(source: str, text: str) -> str:
    """`text` with its header and footer blocks replaced by the current ones."""
    body = BLOCK_RE.sub("", text).strip("\n") + "\n"
    return header(source) + body + footer(source)


def strip(text: str) -> str:
    """`text` without the header and footer blocks (the website has its own)."""
    return BLOCK_RE.sub("", text)


def images() -> dict[Path, str]:
    mark = (HEADERS / "mark.b64").read_text(encoding="ascii").strip()
    files = {HEADERS / f"{name}.svg": svg(section, title, mark)
             for name, section, title, _ in PAGES.values()}
    files[HEADERS / "footer.svg"] = footer_svg()
    return files


# ---- README badges ----

BADGES = DOCS / "images" / "badges"
BADGES_START, BADGES_END = "<!-- cindertrace:badges -->", "<!-- /cindertrace:badges -->"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


def project_facts() -> dict[str, str]:
    """Version and Python range from pyproject.toml, so the badges can't drift from a release."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M).group(1)
    pythons = sorted({tuple(map(int, v.split("."))) for v in
                      re.findall(r'"Programming Language :: Python :: (3\.\d+)"', text)})
    lo, hi = pythons[0], pythons[-1]
    return {"version": version, "python": f"{lo[0]}.{lo[1]} – {hi[0]}.{hi[1]}"}


def badge_svg(label: str, value: str, glow: bool = False) -> str:
    """One badge in the site's colours: the label in steel blue, the value in the flame gradient."""
    cw = 7.2  # width of a character at 12px in the monospace stack, near enough for every platform
    lw = round(len(label) * cw * 0.92 + 22)
    vw = round(len(value) * cw + 22)
    w = lw + vw
    ring = '<circle cx="11" cy="14" r="3" fill="#3fd2ff"/><circle cx="11" cy="14" r="6" fill="#3fd2ff" opacity="0.25"/>' \
        if glow else ""
    pad = 10 if glow else 0
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w + pad}" height="28" viewBox="0 0 {w + pad} 28" role="img" aria-label="{label}: {value}">
  <title>{label}: {value}</title>
  <defs>
    <linearGradient id="f" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#5fb4ff"/><stop offset="0.55" stop-color="#3fd2ff"/><stop offset="1" stop-color="#b8f1ff"/>
    </linearGradient>
    <clipPath id="c"><rect width="{w + pad}" height="28" rx="7"/></clipPath>
  </defs>
  <g clip-path="url(#c)">
    <rect width="{w + pad}" height="28" fill="#060c19"/>
    <rect x="{lw + pad}" width="{vw}" height="28" fill="#0c1a33"/>
    <rect x="{lw + pad}" y="26" width="{vw}" height="2" fill="url(#f)" opacity="0.9"/>
  </g>
  <rect x="0.5" y="0.5" width="{w + pad - 1}" height="27" rx="6.5" fill="none" stroke="#3fd2ff" stroke-opacity="0.35"/>
  {ring}
  <text x="{pad + 11}" y="18" font-family="{MONO}" font-size="11" font-weight="600" letter-spacing="0.6" fill="#8ea6c9">{label.upper()}</text>
  <text x="{lw + pad + 11}" y="18" font-family="{MONO}" font-size="12" font-weight="700" fill="url(#f)">{value}</text>
</svg>
"""


def badges() -> tuple[dict[Path, str], str]:
    """The badge images, and the README block that shows them (with GitHub's live workflow badges)."""
    facts = project_facts()
    made = [  # (file, label, value, link, glow)
        ("pypi", "PyPI", f"v{facts['version']}", "https://pypi.org/project/cindertrace/", True),
        ("python", "Python", facts["python"], "https://pypi.org/project/cindertrace/", False),
        ("dependencies", "dependencies", "none", "#what-it-gives-you", False),
        ("licence", "licence", "MIT", "LICENSE", False),
        ("website", "website", "docs + lab", SITE, False),
    ]
    files = {BADGES / f"{name}.svg": badge_svg(label, value, glow) for name, label, value, _, glow in made}
    cells = [f'  <a href="{link}"><img alt="{label}: {value}" src="docs/images/badges/{name}.svg" height="28"></a>'
             for name, label, value, link, _ in made]
    live = []
    for workflow, alt in (("ci", "tests"), ("site", "website deployment")):
        url = f"{REPO}/actions/workflows/{workflow}.yml"
        live.append(f'  <a href="{url}"><img alt="{alt}" src="{url}/badge.svg?branch=main"></a>')
    block = (f'{BADGES_START}\n<p align="center">\n' + "\n".join(cells) + "\n</p>\n"
             '<p align="center">\n' + "\n".join(live) + f"\n</p>\n{BADGES_END}")
    return files, block


def readme_with_badges(text: str, block: str) -> str:
    """README.md with its badge block replaced, or added right under the banner the first time."""
    pattern = re.compile(re.escape(BADGES_START) + r".*?" + re.escape(BADGES_END), re.S)
    if pattern.search(text):
        return pattern.sub(lambda _: block, text, count=1)
    banner_end = text.index("</picture>\n</p>\n") + len("</picture>\n</p>\n")
    return text[:banner_end] + "\n" + block + "\n" + text[banner_end:]


def main(argv: list[str]) -> int:
    check = "--check" in argv
    files = images()
    badge_files, block = badges()
    files.update(badge_files)
    readme = ROOT / "README.md"
    files[readme] = readme_with_badges(readme.read_text(encoding="utf-8"), block)
    for source in PAGES:
        if source in GENERATED:
            continue  # make_reference.py writes these
        path = ROOT / source
        files[path] = themed(source, path.read_text(encoding="utf-8"))
    stale = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    if check:
        if stale:
            print("Out of date: " + ", ".join(str(p.relative_to(ROOT)) for p in stale)
                  + ". Run: python scripts/doc_headers.py")
            return 1
        print("Doc headers are up to date.")
        return 0
    for p in stale:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(files[p], encoding="utf-8")
        print(f"wrote {p.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
