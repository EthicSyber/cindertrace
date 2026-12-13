# Releasing to PyPI (later)

The name `cindertrace` was free on PyPI on 2026-12-11. Nothing is published yet.

Before the first release:

1. **Licence: done.** MIT, `Copyright (c) 2026 EthicSyber`, in `LICENSE`; `pyproject.toml` lists the
   licence and the author, and the licence file ships in the sdist and the wheel.
2. **Check the package contents.** `python -m build`, then look inside `dist/*.whl`: no lab data,
   no notes you don't want public (the wheel has only the package; the sdist adds tests, examples and docs/TESTING.md, not your notes).
3. **Try TestPyPI first.** Upload there, `pip install` it in a fresh environment, run
   `cindertrace --version` and `cindertrace lab bruteforce --scenario bruteforce`.
4. **Publish from GitHub, without a stored password.** On PyPI, add a *trusted publisher* for the
   repository and a release workflow; tagging `v0.1.0` then publishes.

Versioning: `0.x` while the API can still change; bump the minor version for anything that breaks
existing hunts, and note it in `CHANGELOG.md`.
