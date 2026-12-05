---
description: Draft missing legal documents (EULA, privacy policy, terms, disclaimer, NOTICE, SECURITY.md) tailored to the project
argument-hint: "[eula|privacy|terms|disclaimer|notice|security|all] [path]"
allowed-tools: Bash(python:*), Bash(python3:*), Read, Grep, Glob, Write, Edit
---

# repo-guard: draft legal documents

Request: `$ARGUMENTS`.

1. Run the scanner in `--mode full --format json` on the target so the drafts reflect what the code
   actually does (data collected, platforms, dependencies, visibility).
2. Ask the user (one short message) for anything you cannot infer and that the document needs:
   legal owner name, contact email for privacy/security requests, jurisdiction/governing law,
   whether the product is free or paid, minimum user age. Do not guess these; leave
   `[[PLACEHOLDER]]` markers if the user prefers.
3. Start from the templates in `${CLAUDE_PLUGIN_ROOT}/templates/legal/` and tailor them:
   remove sections that do not apply, add the third parties actually detected.
4. Every drafted document starts with this banner, which the user removes after legal review:
   `> DRAFT generated with repo-guard. Not legal advice. Have a qualified lawyer review before publishing.`
5. Write files to the repo root (`EULA.md`, `PRIVACY.md`, `TERMS.md`, `DISCLAIMER.md`,
   `THIRD_PARTY_NOTICES.md`, `SECURITY.md`) only after showing the user the list of files you will
   create; never overwrite an existing document - propose edits instead.
