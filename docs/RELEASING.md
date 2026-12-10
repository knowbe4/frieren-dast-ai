# Releasing

For maintainers. A release is a git tag `vX.Y.Z` plus a GitHub Release whose notes come
from [CHANGELOG](CHANGELOG.md). Work lands on `develop`; `main` holds released code.

## Version rule

Semantic versioning. Since 1.0.0, breaking any of these needs a new major version:

- `.env` variables: renamed, removed, or a changed default or meaning
- `dast-ai` commands and their flags
- `make` targets and their variables
- API routes used by the dashboard, the desktop app or the MCP server

New features that keep them working: minor. Fixes only: patch.

## Steps

```bash
git checkout develop && git pull --ff-only
git checkout -b release/X.Y.Z
make bump-version VERSION=X.Y.Z    # pyproject, package.json, docs, both lock files
```

In `docs/CHANGELOG.md` move the `[Unreleased]` entries under `## [X.Y.Z] - YYYY-MM-DD`,
leave an empty `## [Unreleased]` above it and update the comparison links at the bottom.
`make ci` checks the version sites, the lock files and the dated section.

Open a pull request from `release/X.Y.Z` into `main` and merge it with a merge commit.
Tag the merge commit and publish the notes:

```bash
git checkout main && git pull --ff-only
git tag -a vX.Y.Z -m "Frieren DAST-AI X.Y.Z"
git push origin vX.Y.Z
make release-notes VERSION=X.Y.Z | gh release create vX.Y.Z --verify-tag --title vX.Y.Z --notes-file -
```

GitHub rejects notes over 125,000 characters. For a section that long (1.0.0 was), publish
a short summary that links to the changelog instead.

Merge `main` back so `develop` carries the bump:

```bash
git checkout develop && git pull --ff-only
git merge --no-ff main
git push origin develop
```
