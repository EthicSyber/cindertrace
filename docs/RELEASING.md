<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/releasing.svg" alt="cindertrace: Releasing" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Releasing

How cindertrace goes public and onto PyPI, and how later versions are released. The name
`cindertrace` was free on PyPI on 2026-12-12.

Publishing to PyPI is permanent: a version number can never be uploaded twice, even after deleting
it. The checks below exist so the first upload is right.

## 1. Before making the repository public

Everything in the git history becomes public, not just the current files. From the repository root:

```bash
git status --short
git ls-files | grep -iE '\.env|\.db$|\.csv$|lab_|snapshot|play'
git log --all -p | grep -inE 'client_secret|password|BEGIN .*PRIVATE KEY|\.kusto\.windows\.net' | head
git log --all -p | grep -ic 'tenant_id='
```

- `git status --short` should print nothing (everything committed).
- The `ls-files` line should print only test fixtures (`tests/...csv`), if anything.
- The first `log` line should print only documentation placeholders such as
  `<name>.<region>.kusto.windows.net`, never a real cluster address, secret or key.
- For the last count, look at any matches and make sure no real tenant ID appears.

If something private is in the history, stop: removing it means rewriting history
(`git filter-repo`) before going public, and treating any secret as leaked (rotate it).

## 2. Make it public

On GitHub: the repository → **Settings** → **General** → **Danger Zone** → **Change repository
visibility** → **Public**.

Public repositories get GitHub Actions minutes for free, so the `tests` workflow runs again on every
push to `main` and every pull request. Its checks: pyflakes, the tests, the generated docs being
current, the package building, and the README rendering on PyPI.

Also worth setting once: **Settings → General → Social preview** → upload
`docs/images/social-preview.png`.

## 3. One-time PyPI setup (trusted publishing)

Releases are published by `.github/workflows/release.yml`. PyPI trusts that workflow directly, so no
password or API token is stored anywhere.

1. Create an account on https://pypi.org and turn on two-factor authentication.
2. On PyPI: your account → **Publishing** → **Add a new pending publisher** → **GitHub**, and fill in:

   | Field | Value |
   |---|---|
   | PyPI project name | `cindertrace` |
   | Owner | `EthicSyber` |
   | Repository name | `cindertrace` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

   A *pending* publisher also reserves the name until the first upload.
3. On GitHub: **Settings** → **Environments** → **New environment** → `pypi`. Optionally add
   yourself under **Required reviewers**, so every release waits for your click.

## 4. Check the package locally

```bash
pip install build twine
rm -rf dist
python -m build
twine check --strict dist/*
```

Both files should say `PASSED`. To try the package exactly as people will get it, install the wheel
in a throwaway environment:

```bash
python3 -m venv /tmp/ct-try
/tmp/ct-try/bin/pip install dist/cindertrace-*.whl
/tmp/ct-try/bin/cindertrace --version
/tmp/ct-try/bin/cindertrace lab bruteforce --scenario bruteforce
```

The README shown on PyPI is made at build time from `README.md`, with relative links and images
turned into GitHub addresses (the `fancy-pypi-readme` settings in `pyproject.toml`). Those addresses
only work once the repository is public, which is why step 2 comes first.

## 5. Release

1. Make sure `CHANGELOG.md` describes the release, and that the version in `pyproject.toml` and
   `src/cindertrace/__init__.py` is the one you want (a test fails if they differ). Then run
   `python scripts/make_reference.py` (the version in `API.md` and `CLI.md`) and
   `python scripts/doc_headers.py` (the README's PyPI badge), update the version under **Status** in
   the README, and commit. CI fails until the generated files are current.
2. Tag and push:

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. Watch **Actions** → **release**. The workflow checks that the tag matches the version, runs the
   tests, builds, checks the README, then publishes. If you added a required reviewer, approve the
   `pypi` step.
4. The package appears at https://pypi.org/project/cindertrace/ a minute later.

If the workflow fails before publishing, nothing was uploaded: fix the problem, then delete and
re-push the tag (`git tag -d v0.1.0 && git push origin :v0.1.0`, then tag again).

## 6. Install it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install cindertrace
cindertrace --version
```

On a work machine:

- **No other packages are needed,** so only `cindertrace` itself has to be allowed through.
- **If pip can't reach PyPI directly,** use the company's proxy (`pip install --proxy
  http://proxy:port cindertrace`) or its package mirror (`pip install --index-url <mirror> cindertrace`).
- **If PyPI isn't allowed at all,** copy the wheel from `dist/` and run `pip install
  cindertrace-0.1.0-py3-none-any.whl`.

Signing in to the work tenant needs the app registration described in
[TESTING.md](TESTING.md#stage-2-live-tenant-defender-xdr).

## Later releases

- **Versions:** `0.x` while the API can still change. Bump the patch number (`0.1.1`) for fixes, and
  the minor number (`0.2.0`) for new features or anything that changes how existing hunts behave.
- **Steps:** update the version in both places and the changelog, commit, then tag and push as in
  step 5.

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
