---
description: Install repo-guard automation - GitHub Actions workflow (SARIF to Code Scanning) and/or a local git pre-commit hook
argument-hint: "[github|pre-commit|both] [path]"
allowed-tools: Bash(python:*), Bash(python3:*), Bash(git:*), Read, Write, Edit
---

# repo-guard: CI & git hook integration

Request: `$ARGUMENTS` (default `both`, target `.`).

- **github**: copy `${CLAUDE_PLUGIN_ROOT}/scripts/scan.py` to `<repo>/.github/repo-guard/scan.py`
  and `${CLAUDE_PLUGIN_ROOT}/templates/github-workflow.yml` to
  `<repo>/.github/workflows/repo-guard.yml`. It runs on push/PR, uploads SARIF to GitHub Code
  Scanning (free for public repos; private repos need GitHub Advanced Security - tell the user),
  and fails on high findings. For private repos you can drop the SARIF upload step and keep the
  artifact upload only.
- **pre-commit**: copy `${CLAUDE_PLUGIN_ROOT}/templates/pre-commit` to `<repo>/.git/hooks/pre-commit`
  (if one exists, append a call instead of overwriting, after asking), replacing `{{SCANNER_PATH}}`
  with the absolute path of the scanner. It points at the scanner in
  this plugin; if the user prefers a self-contained hook, copy `scan.py` to
  `<repo>/.repo-guard/scan.py` and adjust the path.
- If the repo uses the `pre-commit` framework (`.pre-commit-config.yaml`), offer a `local` hook
  entry instead.

Show the user the files you will add before writing them. Do not commit or push unless asked.
