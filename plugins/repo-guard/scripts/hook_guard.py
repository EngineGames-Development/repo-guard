#!/usr/bin/env python3
"""repo-guard Claude Code hook.

PreToolUse (Bash):  before `git commit` / `git push`, scan the files being committed
                    or pushed for secrets and sensitive files; block (exit 2) on
                    critical/high findings.
PostToolUse (Write|Edit|MultiEdit): scan the file Claude just wrote; if it now holds a
                    secret, tell Claude (exit 2) so it moves it to an env var.

Set REPO_GUARD_HOOKS=off to disable, REPO_GUARD_BLOCK_ON=critical|high|medium to tune.
Fails open: any internal error exits 0 so it never breaks your session.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan  # noqa: E402

GIT_COMMIT = re.compile(r"(^|[;&|(\s])git(\s+-C\s+\S+)?\s+commit\b")
GIT_PUSH = re.compile(r"(^|[;&|(\s])git(\s+-C\s+\S+)?\s+push\b")


def git(cwd, *args):
    r = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True, timeout=20,
                       encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else ""


def check(root: Path, files):
    files = [f for f in files if (root / f).is_file()]
    if not files:
        return []
    s = scan.Scanner(root, "security", "auto", [Path(f) for f in files])
    s.run()
    thr = scan.SEV_ORDER[os.environ.get("REPO_GUARD_BLOCK_ON", "high")]
    return [f for f in s.findings
            if f["category"] in {"secret", "sensitive-file"} and scan.SEV_ORDER[f["severity"]] >= thr]


def fmt(findings, header):
    lines = [header]
    for f in findings[:15]:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
        lines.append(f"  - [{f['severity'].upper()}] {f['title']} at {loc} {f['detail']}".rstrip())
    if len(findings) > 15:
        lines.append(f"  ... and {len(findings) - 15} more")
    lines.append("Move secrets to environment variables or a secret manager, add the file to .gitignore, "
                 "and rotate any credential that was ever committed. "
                 "If this is a false positive, tell the user and let them decide (they can set REPO_GUARD_HOOKS=off).")
    return "\n".join(lines)


def main():
    if os.environ.get("REPO_GUARD_HOOKS", "on").lower() in {"off", "0", "false"}:
        return 0
    data = json.load(sys.stdin)
    event = data.get("hook_event_name")
    tool = data.get("tool_name")
    ti = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()

    if event == "PreToolUse" and tool == "Bash":
        cmd = ti.get("command", "")
        is_commit, is_push = bool(GIT_COMMIT.search(cmd)), bool(GIT_PUSH.search(cmd))
        if not (is_commit or is_push):
            return 0
        top = git(cwd, "rev-parse", "--show-toplevel").strip()
        if not top:
            return 0
        root = Path(top)
        files = set()
        if is_commit:
            files |= set(git(top, "diff", "--cached", "--name-only", "--diff-filter=ACMR").split("\n"))
            if re.search(r"\scommit\b[^;&|]*\s-(a|am|-all)\b", cmd):
                files |= set(git(top, "diff", "--name-only", "--diff-filter=ACMR").split("\n"))
            if re.search(r"\bgit(\s+-C\s+\S+)?\s+add\b", cmd):
                # `git add ... && git commit`: the add has not run yet, so include what it will stage
                files |= set(git(top, "diff", "--name-only", "--diff-filter=ACMR").split("\n"))
                files |= set(git(top, "ls-files", "--others", "--exclude-standard").split("\n"))
        if is_push:
            files |= set(git(top, "log", "--name-only", "--format=", "--diff-filter=ACMR", "HEAD", "--not", "--remotes").split("\n"))
        bad = check(root, [f for f in files if f])
        if bad:
            what = "commit" if is_commit else "push"
            print(fmt(bad, f"repo-guard blocked this git {what}: possible secrets or sensitive files."), file=sys.stderr)
            return 2
        return 0

    if event == "PostToolUse" and tool in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        fp = ti.get("file_path") or ti.get("notebook_path")
        if not fp:
            return 0
        p = Path(fp)
        if not p.is_absolute():
            p = Path(cwd) / p
        if not p.is_file() or scan.ENV_EXAMPLE.search(p.name) or re.search(r"(^|[\\/])\.env(\.[^\\/]*)?$", str(p)):
            return 0  # .env files are the right place for secrets; the commit hook guards them
        bad = check(p.parent, [p.name])
        bad = [f for f in bad if f["category"] == "secret"]
        if bad:
            print(fmt(bad, f"repo-guard: {p.name} now appears to contain a hard-coded secret."), file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # fail open
        print(f"repo-guard hook error (ignored): {e}", file=sys.stderr)
        sys.exit(0)
