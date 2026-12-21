"""The reference docs: generated files are current, and every link between docs resolves."""
import importlib.util
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _generator():
    return _script("make_reference")


def test_generated_docs_are_current():
    gen = _generator()
    for name, build in (("API.md", gen.build_api), ("SCHEMA.md", gen.build_schema), ("CLI.md", gen.build_cli)):
        assert (DOCS / name).read_text() == gen.themed(f"docs/{name}", build()), \
            f"docs/{name} is out of date: run python scripts/make_reference.py"


def test_doc_headers_are_current():
    assert _script("doc_headers").main(["--check"]) == 0, "run python scripts/doc_headers.py"


def test_website_builds_with_no_broken_links(tmp_path):
    assert _script("build_site").build(tmp_path / "site") == []


def _anchors(text: str) -> set[str]:
    """Heading anchors the way GitHub makes them (duplicates get -1, -2, ...)."""
    seen: dict[str, int] = {}
    out = set()
    in_code = False
    for line in text.split("\n"):
        if line.startswith("```"):
            in_code = not in_code
        if in_code or not line.startswith("#"):
            continue
        title = line.lstrip("#").strip().lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(slug if n == 0 else f"{slug}-{n}")
    return out


def test_links_between_docs_resolve():
    files = [ROOT / "README.md", *sorted(DOCS.glob("*.md"))]
    anchors = {p.resolve(): _anchors(p.read_text()) for p in files}
    broken = []
    for path in files:
        text = re.sub(r"```.*?```", "", path.read_text(), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            file_part, _, anchor = target.partition("#")
            dest = (path.parent / file_part).resolve() if file_part else path.resolve()
            if not dest.exists():
                broken.append(f"{path.name}: {target} (no such file)")
            elif anchor and dest in anchors and anchor not in anchors[dest]:
                broken.append(f"{path.name}: {target} (no such heading)")
    assert not broken, "\n".join(broken)


def test_version_is_the_same_everywhere():
    import cindertrace

    # a regex rather than tomllib, which Python 3.10 doesn't have
    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
    assert cindertrace.__version__ == version, "update __version__ in src/cindertrace/__init__.py too"
