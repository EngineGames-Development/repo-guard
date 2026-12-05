---
description: License & EULA check - project license, dependency licenses, copyleft risk, bundled code, fonts/assets, notices
argument-hint: "[path] [--private|--public]"
allowed-tools: Bash(python:*), Bash(python3:*), Bash(git:*), Read, Grep, Glob, Task
---

# repo-guard: license & EULA check

Target: `$ARGUMENTS` (default `.`).

1. Run:
   ```
   python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" <path> --mode license --visibility <auto|private|public> --format json
   ```
2. Give the JSON to the `compliance-auditor` agent (license focus). It must:
   - confirm the project's own license / EULA and whether manifests agree with it;
   - judge every dependency and bundled component against the project's distribution model
     (private/proprietary, permissive OSS, copyleft OSS, SaaS-only);
   - resolve unknown dependency licenses from local files only (node_modules, site-packages,
     vendored LICENSE files). If the user agrees, it may use a local tool such as
     `license-checker` or `pip-licenses`;
   - check attribution duties (NOTICE file, keeping copyright headers, Apache NOTICE propagation);
   - flag purchased/marketplace assets (Unity Asset Store, Roblox Creator Store, fonts, audio,
     models) whose EULA may forbid redistribution in source form.
3. Reply with a compatibility table (component, license, risk, why, action) and the line
   *"Automated review, not legal advice."*
