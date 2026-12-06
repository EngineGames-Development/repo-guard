# Security Policy

## Reporting a vulnerability
Please do not open a public issue. Use GitHub's **private vulnerability reporting**
(Security tab → "Report a vulnerability") on this repository. Include steps to reproduce,
impact, and the affected version.

We aim to acknowledge reports within 7 days. The repo-guard scanner and hooks make no network
calls (the AI review runs through your Claude Code model provider; see the README's data-flow
section). Reports about repo-guard leaking file contents, unmasked secrets, or findings outside
the local machine or the documented data flow are treated as high priority.

## False negatives
A secret or license problem that repo-guard misses is a detection gap, not a vulnerability in
repo-guard. Please open a normal issue with a **fake** sample value (never a real secret).
