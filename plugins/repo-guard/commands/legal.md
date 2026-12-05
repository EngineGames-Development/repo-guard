---
description: Legal & privacy compliance - EULA, privacy policy vs actual data collection, terms, disclaimers, trademarks, platform/API terms
argument-hint: "[path] [--private|--public]"
allowed-tools: Bash(python:*), Bash(python3:*), Bash(git:*), Read, Grep, Glob, Task
---

# repo-guard: legal & privacy compliance

Target: `$ARGUMENTS` (default `.`).

1. Run:
   ```
   python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" <path> --mode legal --visibility <auto|private|public> --format json
   ```
2. Give the JSON to the `compliance-auditor` agent (legal focus). It must check:
   - **Privacy policy vs code**: every data-collection signal (analytics, ads, telemetry, accounts,
     payments, location, device IDs, cookies, AI/LLM APIs, user content) is disclosed; GDPR/CCPA
     basics (purpose, legal basis, retention, sharing, rights, contact, effective date);
     children's data (COPPA / GDPR-K) where the audience may include minors.
   - **EULA / Terms**: present when the product is distributed or has accounts/payments; contains
     license grant, restrictions, ownership, warranty disclaimer ("AS IS"), limitation of
     liability, termination, governing law.
   - **Disclaimers**: warranty disclaimer, "not affiliated with / not endorsed by" notices for
     third-party brands, trademark use in names and logos.
   - **Third-party terms**: for each platform/SDK/API detected (Roblox, Unity, Unreal, Minecraft,
     Steam, Discord, OpenAI, Anthropic, Google, app stores, ...) list the obligations that apply
     and whether the code appears to respect them. Cite the name of the governing document; do not
     invent clause numbers or quote terms you have not read.
3. Reply with a checklist (requirement, status: OK / Missing / Needs review, evidence, action) and
   end with *"Automated review, not legal advice. Have a qualified lawyer review your legal documents."*
