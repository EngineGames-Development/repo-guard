# repo-guard

**Offline security, license/EULA, privacy-policy and third-party-terms audits for Claude Code** —
for public repositories and private projects alike.

repo-guard adds slash commands, auditor agents and safety hooks to Claude Code. A
standard-library-only Python scanner does the deterministic work locally; Claude agents verify
the findings, look for what pattern matching misses, and write a professional report. The scanner
never sends anything over the network; see [Privacy and data flow](#privacy-and-data-flow) for what
the AI review and optional tools do.

> **Disclaimer.** repo-guard is an automated aid. Its output is not legal advice, not a security
> certification and not a guarantee of compliance. Automated scanning misses issues and reports
> false positives. Have a qualified lawyer review legal documents and a security professional
> review security-critical code. See [Disclaimer](#disclaimer).

## What it checks

| Area | Checks |
|---|---|
| **Security** | Hard-coded secrets (AWS, GitHub, GitLab, Anthropic, OpenAI, Google, Slack, Discord, Stripe, npm, PyPI, Roblox cookie, private keys, JWTs, credentialed URLs, generic `password=`), sensitive files (`.env`, keys, keystores, credential JSON) and whether git tracks them, risky code (eval/exec, `shell=True`, unsafe deserialization, disabled TLS checks, SQL string building, weak hashes, CORS `*`, Roblox `require(assetId)` backdoors, `loadstring`, client-trusting RemoteEvents), `.gitignore` hygiene, SECURITY.md |
| **Licenses & EULA** | Project LICENSE/EULA identification, manifest vs LICENSE mismatch, dependency licenses (npm, PyPI, Cargo, Go, NuGet, Maven/Gradle, Unity packages, Wally), bundled/vendored code, SPDX headers, GPL/AGPL/SSPL in proprietary or permissive projects, non-commercial/source-available licenses, missing NOTICE files, fonts without licenses |
| **Legal documents & privacy** | LICENSE, EULA, privacy policy, terms of service, notices, disclaimers; data collection in code (analytics, ads, telemetry, accounts, payments, location, device IDs, cookies, user content, AI/LLM APIs) vs what the privacy policy discloses; GDPR/CCPA basics; children's data (COPPA/GDPR-K); warranty disclaimers; affiliation/trademark disclaimers |
| **Third-party terms** | Detects Roblox, Unity, Unreal, Godot, Minecraft/Mojang, Discord, OpenAI, Anthropic, Google/Firebase, Steamworks, Apple, Google Play, Microsoft/PlayFab/GitHub, Twitch/YouTube/Spotify, Blender, fonts, and lists the terms that apply |

## Commands

| Command | Does |
|---|---|
| `/repo-guard:audit [path] [--private\|--public] [--deep] [--no-report]` | Full audit with both auditor agents; writes `.repo-guard/REPORT.md` |
| `/repo-guard:security [path] [--staged]` | Security only |
| `/repo-guard:license [path]` | Licenses, EULA, dependency and asset compatibility |
| `/repo-guard:legal [path]` | Privacy policy vs code, EULA/terms, disclaimers, trademarks, platform/API terms |
| `/repo-guard:legal-docs [eula\|privacy\|terms\|disclaimer\|notice\|security\|all]` | Drafts missing legal documents tailored to the project (clearly marked as drafts) |
| `/repo-guard:ci-setup [github\|pre-commit\|both]` | Installs a GitHub Actions workflow (SARIF to Code Scanning) and/or a git pre-commit hook |

Agents: `security-auditor`, `compliance-auditor`.

## Hooks (on by default)

- **Before `git commit` / `git push`** run by Claude: scans the files being committed or pushed;
  blocks on critical/high secrets or sensitive files.
- **After Claude writes or edits a file**: if the file now contains a hard-coded secret, Claude is
  told to move it into an environment variable.

Tune with environment variables: `REPO_GUARD_HOOKS=off` disables them,
`REPO_GUARD_BLOCK_ON=critical|high|medium` sets the threshold. The hooks fail open: an internal
error never blocks your work. They read the affected files locally and write nothing; when they
block, their message (with secrets masked) is shown to Claude.

## Integrations

- **GitHub Actions** workflow template with SARIF upload to GitHub Code Scanning (needs GitHub
  Advanced Security on private repos) and a Markdown report artifact.
- **git pre-commit hook** template.
- **Optional external tools** the audit command uses if installed: `gitleaks`, `semgrep`,
  `trivy`, `osv-scanner`, `npm audit`, `pip-audit`, `license-checker`. Tools that contact a
  registry or vulnerability database only run after you approve it, because they send dependency
  names out.

## Install

Requires Claude Code and Python 3.9+ on `PATH` (`python`).

In Claude Code:

```
/plugin marketplace add EngineGames-Development/repo-guard
/plugin install repo-guard@repo-guard-marketplace
```

Or try it from a local clone without installing:

```
claude --plugin-dir ./plugins/repo-guard
```

## Standalone scanner

```
python plugins/repo-guard/scripts/scan.py PATH [--mode full|security|license|legal]
       [--visibility auto|private|public] [--format json|md|sarif] [--out FILE]
       [--staged] [--files ...] [--fail-on critical|high|medium|low|none]
```

### Suppressing false positives

- Add `repo-guard: ignore` in a comment on the line (for example `# repo-guard: ignore`).
- Add `repo-guard: ignore-file` in the first lines of a file to skip it.
- List globs in a `.repo-guardignore` file at the project root (for example `tests/fixtures/*`).

If the folder you scan only wraps a single project folder (no project files of its own), the
scanner scans that project folder instead and says so; `--no-descend` turns this off.

Visibility `auto` treats a project as private when `package.json` has `"private": true`, the
license is proprietary or an EULA exists, or the git repo has no remote.

## Privacy and data flow

- **Scanner and hooks:** run locally, use only the Python standard library, and make no network
  calls.
- **AI review:** the commands and agents run inside Claude Code. Files Claude reads during a
  review are processed by the model provider your Claude Code is configured to use (Anthropic, or
  Amazon Bedrock / Google Vertex AI), under your agreement with that provider. repo-guard sends
  nothing anywhere itself.
- **Optional external tools** (npm audit, pip-audit, osv-scanner, trivy) contact package
  registries or vulnerability databases and send dependency names and versions. The audit only
  runs them after you approve.
- **CI template:** uploads findings (SARIF) to GitHub Code Scanning and a report artifact to your
  GitHub Actions run. Remove those steps if you do not want findings stored on GitHub.
- **Masking:** detected secret values are masked wherever the scanner prints them
  (`AKIA**************OP`), including inside quoted code lines. Masking is pattern-based, so an
  unusual secret format may not be recognized.
- **Files written:** the scanner writes only the `--out` file. Commands may write
  `.repo-guard/` (reports) and add it to `.gitignore` in git repos (`/repo-guard:audit`), write
  legal drafts to the project root after showing you the list (`/repo-guard:legal-docs`), and add
  a workflow or pre-commit hook (`/repo-guard:ci-setup`).

## Limitations

Pattern-based detection: expect false positives and false negatives. Dependency licenses are
resolved offline from installed packages (for example `node_modules`); others are reported as
unresolved. Third-party terms are summarized, not quoted; always read the current official
terms. Not a substitute for dynamic testing, penetration testing or legal review.

## Disclaimer

repo-guard and the reports, findings and document drafts it produces are provided "AS IS",
without warranty of any kind, as stated in the [MIT License](LICENSE). They are for
informational purposes only and do not constitute legal advice, create an attorney-client
relationship, certify security, or guarantee compliance with any license, agreement, law or
regulation. Drafted legal documents are starting points that must be reviewed by a qualified
lawyer in your jurisdiction before use.

repo-guard is an independent project and is not affiliated with, endorsed by, or sponsored by
Anthropic or any company, platform or product it mentions (including Roblox, Unity, Epic Games,
Mojang/Microsoft, Valve, Discord, OpenAI, Google, Apple or The Tetris Company). All trademarks are
the property of their respective owners and are used only to identify the products, services and
formats repo-guard detects or works with. Claude and Claude Code are trademarks of Anthropic.

## License

[MIT](LICENSE) © 2026 EngineGames-Development
