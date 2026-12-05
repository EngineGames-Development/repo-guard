---
description: Security-only scan - hard-coded secrets, sensitive files, risky code, repo hygiene
argument-hint: "[path] [--staged]"
allowed-tools: Bash(python:*), Bash(python3:*), Bash(git:*), Read, Grep, Glob, Task
---

# repo-guard: security scan

Target: `$ARGUMENTS` (default `.`). `--staged` = only files staged for commit.

1. Run (offline, secrets are masked):
   ```
   python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" <path> --mode security --format json [--staged]
   ```
2. Hand the JSON to the `security-auditor` agent to verify findings and look for logic issues the
   regexes cannot see (auth, input validation, client-trusting server code, unsafe deserialization,
   dependency pinning, CI secrets exposure).
3. For each confirmed **secret**: tell the user to **rotate it first**, then remove it, then purge
   history if it was pushed (`git filter-repo` / BFG). Never print the secret.
4. Reply with a severity-ordered table (severity, file:line, issue, fix) and the disclaimer line
   *"Automated review, not a security certification."*
