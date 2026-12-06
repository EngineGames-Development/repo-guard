#!/usr/bin/env python3
"""repo-guard scanner: offline security, license, EULA, privacy and third-party-terms audit.

repo-guard: ignore-file  (this file contains detection patterns, not real findings)

Standard library only. Never sends code or findings anywhere. Secret values the
scanner recognizes are masked in all output, including inside quoted code lines.

Usage:
  python scan.py [PATH] [--mode full|security|license|legal]
                 [--visibility auto|private|public]
                 [--format json|md|sarif] [--out FILE]
                 [--staged] [--files F1 F2 ...] [--fail-on high|medium|low|none]
"""
from __future__ import annotations

import argparse
import fnmatch
import datetime as _dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.2"

DISCLAIMER = (
    "This report was generated automatically by repo-guard and reviewed by an AI assistant. "
    "It is provided for informational purposes only and does not constitute legal advice, "
    "a security certification, or a guarantee of compliance. Automated scanning can miss "
    "issues and can flag false positives. License, EULA, privacy and regulatory questions "
    "(e.g. GDPR, CCPA, COPPA) depend on your jurisdiction, distribution model and contracts; "
    "consult a qualified lawyer or security professional before relying on these results."
)

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", "out", "target",
    ".next", ".nuxt", ".gradle", ".idea", ".vs", ".vscode", "Library", "Temp", "Obj", "obj",
    "bin", "Binaries", "Intermediate", "DerivedDataCache", "Saved", ".cache", "coverage",
}
MAX_FILE_BYTES = 2_000_000
TEXT_EXT_BLOCKLIST = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".psd", ".tga", ".exr", ".hdr",
    ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".mov", ".avi", ".webm", ".zip", ".7z", ".rar",
    ".gz", ".tar", ".exe", ".dll", ".so", ".dylib", ".pdb", ".class", ".jar", ".pyc", ".o",
    ".a", ".lib", ".bin", ".dat", ".pak", ".fbx", ".blend", ".obj", ".glb", ".gltf", ".rbxl",
    ".rbxm", ".uasset", ".umap", ".ttf", ".otf", ".woff", ".woff2", ".pdf", ".docx", ".xlsx",
}
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".adoc", ".html", ".htm"}
AI_ASSISTANT_FILES = re.compile(r"(^|/)(CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|copilot-instructions\.md|\.claude/.*|\.cursor/.*)$", re.I)
IGNORE_LINE = re.compile(r"repo-guard:\s*ignore(?!-file)")
IGNORE_FILE = re.compile(r"repo-guard:\s*ignore-file")
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# --------------------------------------------------------------------------- secrets
SECRET_RULES = [
    ("aws-access-key", "critical", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", "critical", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    ("github-fine-grained-pat", "critical", r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("gitlab-token", "critical", r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    ("anthropic-api-key", "critical", r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
    ("openai-api-key", "critical", r"\bsk-(proj-)?[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b|\bsk-proj-[A-Za-z0-9\-_]{40,}\b"),
    ("google-api-key", "high", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("slack-token", "critical", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("slack-webhook", "high", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    ("discord-webhook", "high", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}"),
    ("discord-bot-token", "critical", r"\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}\b"),
    ("stripe-secret-key", "critical", r"\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    ("twilio-api-key", "high", r"\bSK[0-9a-fA-F]{32}\b"),
    ("sendgrid-api-key", "critical", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("npm-token", "critical", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi-token", "critical", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}\b"),
    ("roblox-security-cookie", "critical", r"_\|WARNING:-DO-NOT-SHARE-THIS\.[^\s\"']{20,}"),
    ("private-key-block", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"),
    ("jwt", "medium", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("url-with-credentials", "high", r"\b[a-z][a-z0-9+\-.]*://[^\s:/@\"']{2,}:[^\s:/@\"']{3,}@[^\s\"']+"),
    ("generic-secret-assignment", "medium",
     r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"),
]
SECRET_PLACEHOLDER = re.compile(
    r"(?i)(example|placeholder|changeme|your[_-]?|xxxx|\*\*\*|<.*>|\$\{|\{\{|dummy|sample|test|fake|redacted|process\.env|os\.environ|getenv)"
)

SENSITIVE_FILE_PATTERNS = [
    (r"(^|/)\.env(\.[^/]*)?$", "high", "Environment file may contain secrets"),
    (r"\.(pem|key|p12|pfx|jks|keystore|ppk|asc)$", "high", "Private key / certificate store"),
    (r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", "critical", "SSH private key"),
    (r"(^|/)(credentials|service[-_]account|client_secret)[^/]*\.json$", "high", "Cloud credentials file"),
    (r"(^|/)\.(npmrc|pypirc|netrc|git-credentials|htpasswd)$", "medium", "Credential config file"),
    (r"\.(sqlite|sqlite3|db)$", "low", "Database file committed (may contain user data)"),
    (r"\.(kdbx|keychain)$", "critical", "Password database"),
]
ENV_EXAMPLE = re.compile(r"\.env\.(example|sample|template|dist)$", re.I)

# --------------------------------------------------------------------------- code risks
CODE_RULES = [
    ("py-eval-exec", "medium", r"\b(eval|exec)\s*\(", {".py"}, "Dynamic code execution; never pass untrusted input."),
    ("py-shell-true", "medium", r"subprocess\.\w+\([^)]*shell\s*=\s*True", {".py"}, "Shell injection risk; pass an argument list instead."),
    ("py-pickle", "medium", r"\bpickle\.loads?\(", {".py"}, "Unpickling untrusted data allows code execution."),
    ("py-yaml-load", "medium", r"\byaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)", {".py"}, "Use yaml.safe_load."),
    ("tls-verify-disabled", "high", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED", None, "TLS certificate verification disabled."),
    ("js-eval", "medium", r"(?<![\w.])eval\s*\(|new Function\s*\(", {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}, "Dynamic code execution."),
    ("js-inner-html", "low", r"\.innerHTML\s*=|dangerouslySetInnerHTML", {".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"}, "Possible XSS sink; sanitize input."),
    ("js-child-process", "medium", r"child_process\.(exec|execSync)\s*\(", {".js", ".ts", ".mjs", ".cjs"}, "Shell command execution; prefer execFile with arguments."),
    ("sql-concat", "medium", r"(?i)(execute|query|raw)\s*\(\s*[f]?[\"'](?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*(\+|%|\.format)|f[\"'](SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{", None, "SQL built from strings; use parameterized queries."),
    ("weak-hash", "low", r"(?i)\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)\(|createHash\([\"'](md5|sha1)[\"']\)", None, "Weak hash; never use for passwords or signatures."),
    ("insecure-http", "low", r"[\"']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|schemas\.|www\.w3\.org|json-schema)[^\"'\s]+", None, "Plain HTTP URL; prefer HTTPS."),
    ("cors-wildcard", "low", r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|origin\s*:\s*[\"']\*[\"']", None, "CORS allows any origin."),
    ("lua-loadstring", "medium", r"\bloadstring\s*\(", {".lua", ".luau"}, "Runtime code loading (Roblox: disabled by default, common backdoor vector)."),
    ("roblox-require-asset", "high", r"\brequire\s*\(\s*\d{6,}\s*\)", {".lua", ".luau"}, "require() of a remote asset id; common Roblox backdoor pattern."),
    ("roblox-remote-trust", "low", r"OnServerEvent:Connect\(", {".lua", ".luau"}, "Server trusts client RemoteEvent; validate every argument server-side."),
    ("cs-process-start", "low", r"Process\.Start\s*\(", {".cs"}, "Process execution; validate arguments."),
    ("cs-binaryformatter", "high", r"\bBinaryFormatter\b", {".cs"}, "BinaryFormatter deserialization is unsafe."),
    ("java-runtime-exec", "medium", r"Runtime\.getRuntime\(\)\.exec\(", {".java", ".kt"}, "Command execution."),
    ("debug-enabled", "low", r"(?i)\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True", {".py"}, "Debug mode enabled; never ship to production."),
]

# --------------------------------------------------------------------------- licenses
LICENSE_SIGNATURES = [
    ("AGPL-3.0", r"GNU AFFERO GENERAL PUBLIC LICENSE"),
    ("LGPL-3.0", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3"),
    ("LGPL-2.1", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1|GNU Library General Public License"),
    ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"),
    ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
    ("MPL-2.0", r"Mozilla Public License,? (version|Version) 2\.0"),
    ("Apache-2.0", r"Apache License,?\s+Version 2\.0"),
    ("MIT", r"Permission is hereby granted, free of charge, to any person obtaining a copy"),
    ("BSD-3-Clause", r"Neither the name of .{0,120} nor the names of (its|their) contributors"),
    ("BSD-2-Clause", r"Redistribution and use in source and binary forms, with or without\s+modification"),
    ("ISC", r"Permission to use, copy, modify, and/or distribute this software for any"),
    ("Unlicense", r"This is free and unencumbered software released into the public domain"),
    ("CC0-1.0", r"CC0 1\.0 Universal"),
    ("CC-BY-NC", r"Attribution-NonCommercial"),
    ("CC-BY-SA", r"Attribution-ShareAlike"),
    ("CC-BY", r"Creative Commons Attribution \d"),
    ("SSPL-1.0", r"Server Side Public License"),
    ("BUSL-1.1", r"Business Source License"),
    ("EUPL-1.2", r"European Union Public Licen[cs]e"),
    ("Zlib", r"This software is provided 'as-is', without any express or implied\s+warranty\.\s+In no event will the authors"),
    ("Proprietary", r"(?i)all rights reserved|proprietary and confidential|end[- ]user license agreement"),
]
COPYLEFT_STRONG = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0", "EUPL-1.2", "CC-BY-SA", "OSL-3.0"}
COPYLEFT_WEAK = {"LGPL-2.1", "LGPL-3.0", "MPL-2.0", "EPL-2.0", "CDDL-1.0"}
RESTRICTIVE = {"CC-BY-NC", "BUSL-1.1", "Commons-Clause", "Elastic-2.0", "SSPL-1.0"}
PERMISSIVE = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "Unlicense", "CC0-1.0", "Zlib", "0BSD", "BSL-1.0", "Python-2.0", "CC-BY"}

LEGAL_DOCS = {
    "license": re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)(\.[a-z]+)?$", re.I),
    "eula": re.compile(r"^(EULA|END[-_ ]?USER[-_ ]?LICEN[CS]E[-_ ]?AGREEMENT)(\.[a-z]+)?$", re.I),
    "privacy": re.compile(r"^(PRIVACY([-_ ]?POLICY)?|DATA[-_ ]?PROTECTION)(\.[a-z]+)?$", re.I),
    "terms": re.compile(r"^(TERMS([-_ ]?(OF[-_ ]?(SERVICE|USE)|AND[-_ ]?CONDITIONS))?|TOS)(\.[a-z]+)?$", re.I),
    "notice": re.compile(r"^(NOTICE|THIRD[-_ ]?PARTY[-_ ]?(NOTICES|LICEN[CS]ES)|ATTRIBUTIONS?|CREDITS|ACKNOWLEDG(E)?MENTS)(\.[a-z]+)?$", re.I),
    "security": re.compile(r"^SECURITY(\.[a-z]+)?$", re.I),
    "disclaimer": re.compile(r"^DISCLAIMER(\.[a-z]+)?$", re.I),
}

# --------------------------------------------------------------------------- privacy / data collection
DATA_COLLECTION = [
    ("analytics", r"(?i)google-analytics|gtag\(|googletagmanager|firebase/analytics|firebase_analytics|mixpanel|amplitude|segment\.(io|com)|@segment/|posthog|plausible|matomo|hotjar|AnalyticsService|GameAnalytics|unity\.services\.analytics|appsflyer|adjust\.com"),
    ("crash-reporting/telemetry", r"(?i)sentry(_sdk|\.init|/browser|/node)|bugsnag|crashlytics|datadog|newrelic|applicationinsights|telemetry"),
    ("advertising", r"(?i)admob|google-mobile-ads|unityads|UnityEngine\.Advertisements|ironsource|applovin|facebook-(sdk|pixel)|fbq\(|AdService"),
    ("cookies/local tracking", r"(?i)document\.cookie|set-cookie|res\.cookie\(|localStorage\.setItem|js-cookie"),
    ("personal data fields", r"(?i)\b(email|e_mail|phone(number)?|date_?of_?birth|dob|birthdate|address|first_?name|last_?name|full_?name|ssn|passport)\b\s*[:=]"),
    ("location", r"(?i)navigator\.geolocation|CLLocationManager|ACCESS_FINE_LOCATION|LocationServices|LocalizationService:GetCountryRegionForPlayerAsync"),
    ("device identifiers", r"(?i)advertisingIdentifier|IDFA|getAdvertisingIdInfo|SystemInfo\.deviceUniqueIdentifier|ANDROID_ID|machine_?id|hwid|MAC address"),
    ("user accounts/auth", r"(?i)\b(signup|sign_up|register|createUser|passport\.authenticate|next-auth|firebase/auth|supabase\.auth|bcrypt|argon2)\b"),
    ("payments", r"(?i)stripe|paypal|braintree|MarketplaceService|ProcessReceipt|in_app_purchase|StoreKit|BillingClient"),
    ("chat/user content", r"(?i)TextChatService|TextService:FilterStringAsync|user[-_ ]generated|upload(File|Image)|multer|formidable"),
    ("children/age", r"(?i)\b(age_?gate|parental|under ?13|coppa|child(ren)?)\b"),
    ("ai/llm third-party processing", r"(?i)api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis|@anthropic-ai/sdk|\bopenai\b|\banthropic\b"),
]

# --------------------------------------------------------------------------- third-party terms
THIRD_PARTY_TERMS = [
    ("Roblox", r"(?i)\b(game:GetService|RemoteEvent|DataStoreService|rbxasset|roblox)\b|\.rbxlx?$|default\.project\.json|wally\.toml",
     "Roblox Terms of Use, Community Standards and creator/developer terms. Many players are minors: check the age guidelines, text filtering of user text (TextService), restrictions on directing users off-platform, and monetization rules."),
    ("Unity", r"(?i)UnityEngine|ProjectSettings/ProjectVersion\.txt|Packages/manifest\.json",
     "Unity Editor Software Terms / Unity Terms of Service: check current plan eligibility and splash-screen terms for your Unity version, and the Asset Store EULA for purchased assets."),
    ("Unreal Engine", r"(?i)\.uproject$|UCLASS\(|UPROPERTY\(|Unreal Engine",
     "Unreal Engine EULA: royalties may apply to games and certain other products above a revenue threshold; there are notice requirements and limits on sharing engine source. Check the current EULA for your use case."),
    ("Godot", r"(?i)project\.godot|extends Node2D|extends Node3D", "Godot is MIT; include the Godot license and third-party notices with exports."),
    ("Minecraft / Mojang", r"(?i)net\.minecraft|net\.fabricmc|net\.minecraftforge|mixin|mojang|minecraft",
     "Minecraft EULA and Usage Guidelines: limits on distributing Mojang code/assets, monetization rules, no implied affiliation. Separately, individual servers set their own rules on modified clients."),
    ("Discord API", r"(?i)discord\.js|discord\.py|discordgo|JDA|discord\.com/api",
     "Discord Developer Terms of Service and Developer Policy: see them for data-use, privacy-policy and rate-limit requirements."),
    ("OpenAI API", r"(?i)api\.openai\.com|from openai import|require\(['\"]openai|\"openai\":",
     "OpenAI Terms of Use, Usage Policies and Services Agreement: content rules, data handling, and disclosing AI use where the policies require it."),
    ("Anthropic API", r"(?i)api\.anthropic\.com|@anthropic-ai/sdk|import anthropic|from anthropic",
     "Anthropic Usage Policy and Commercial/Consumer Terms (acceptable use, disclose AI interaction where required)."),
    ("Google APIs / Firebase", r"(?i)googleapis\.com|firebase|google-services\.json|GoogleService-Info\.plist",
     "Google APIs Terms of Service, Firebase terms, and Google API Services User Data Policy (limited use, privacy policy disclosure)."),
    ("Steamworks", r"(?i)steamworks|steam_api|Steamworks\.NET|steam_appid\.txt",
     "Steamworks SDK Access Agreement / Steam Distribution Agreement: limits on redistributing the SDK; some SDK materials may be confidential."),
    ("Apple App Store", r"(?i)Info\.plist|\.xcodeproj|StoreKit|NSUserTrackingUsageDescription",
     "Apple Developer Program License Agreement and App Store Review Guidelines: privacy labels, App Tracking Transparency, and in-app account deletion for apps that let users create accounts."),
    ("Google Play", r"(?i)AndroidManifest\.xml|com\.android\.billingclient|play-services",
     "Google Play Developer Distribution Agreement and Developer Program Policies (Data safety form, privacy policy link, Families policy)."),
    ("Microsoft / Xbox / GitHub", r"(?i)Microsoft\.Xbox|PlayFab|XboxLive|octokit|api\.github\.com",
     "Respective Microsoft / PlayFab / GitHub API terms and acceptable-use policies."),
    ("Twitch / YouTube / Spotify", r"(?i)api\.twitch\.tv|youtube/v3|googleapis\.com/youtube|api\.spotify\.com",
     "Platform developer agreements (branding, data retention and caching limits)."),
    ("Blender", r"(?i)\bimport bpy\b|bl_info\s*=",
     "Blender is GPL; per the Blender Foundation's licensing guidance, distributed add-ons that use bpy are generally treated as GPL-covered."),
    ("Fonts", r"(?i)\.(ttf|otf|woff2?)$", "Font files require a license that allows embedding/redistribution (check OFL, Apache or the vendor EULA)."),
]
TRADEMARK_NAMES = re.compile(
    r"(?i)\b(roblox|minecraft|mojang|unity|unreal|epic games|steam|valve|discord|nintendo|playstation|xbox|microsoft|google|apple|openai|anthropic|claude|chatgpt|twitch|youtube|spotify|tetris)\b"
)
DISCLAIMER_TEXT = re.compile(
    r"(?i)(provided [\"']?as is[\"']?|without warranty|warranty of any kind|not affiliated|no affiliation|not endorsed|trademarks? (are|is) (the )?property|limitation of liability|in no event shall)"
)


# =========================================================================== helpers
class Scanner:
    def __init__(self, root: Path, mode: str, visibility: str, only_files: list[Path] | None):
        self.root = root.resolve()
        self.mode = mode
        self.visibility_arg = visibility
        self.only_files = only_files
        self.findings: list[dict] = []
        self.inventory: dict = {
            "legal_docs": {k: [] for k in LEGAL_DOCS},
            "project_license": None,
            "dependencies": [],
            "data_collection": {},
            "third_party_platforms": {},
            "vendored": [],
            "assets_needing_license": [],
            "trademark_mentions": set(),
            "files_scanned": 0,
        }
        self.git_tracked = self._git_tracked()
        self.gitignore_text = self._read(self.root / ".gitignore") or ""
        ign = self._read(self.root / ".repo-guardignore") or ""
        self.ignore_globs = [l.strip() for l in ign.splitlines() if l.strip() and not l.startswith("#")]

    def ignored(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.rstrip("/") + "/*") for g in self.ignore_globs)

    # ------------------------------------------------------------------ utils
    def _git(self, *args) -> str | None:
        try:
            r = subprocess.run(["git", "-C", str(self.root), *args], capture_output=True, text=True,
                               timeout=30, encoding="utf-8", errors="replace")
            return r.stdout if r.returncode == 0 else None
        except Exception:
            return None

    def _git_tracked(self) -> set[str] | None:
        out = self._git("ls-files", "-z")
        if out is None:
            return None
        return {p for p in out.split("\0") if p}

    @staticmethod
    def _read(p: Path) -> str | None:
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                return None
            data = p.read_bytes()
            if b"\0" in data[:4096]:
                return None
            return data.decode("utf-8", errors="replace")
        except Exception:
            return None

    def rel(self, p: Path) -> str:
        try:
            return p.resolve().relative_to(self.root).as_posix()
        except Exception:
            return p.as_posix()

    def add(self, category, severity, title, file=None, line=None, detail="", recommendation="", rule=None):
        self.findings.append({
            "category": category, "severity": severity, "title": title, "file": file, "line": line,
            # redact: never let a raw secret through, whatever the rule
            "detail": redact(detail), "recommendation": recommendation, "rule": rule or category,
        })

    def want(self, area: str) -> bool:
        return self.mode == "full" or self.mode == area

    def iter_files(self):
        if self.only_files is not None:
            for p in self.only_files:
                p = (self.root / p) if not p.is_absolute() else p
                if p.is_file():
                    yield p
            return
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
            for fn in filenames:
                yield Path(dirpath) / fn

    # ------------------------------------------------------------------ visibility
    def detect_visibility(self) -> str:
        if self.visibility_arg != "auto":
            return self.visibility_arg
        pkg = self._read(self.root / "package.json")
        if pkg:
            try:
                if json.loads(pkg).get("private") is True:
                    return "private"
            except Exception:
                pass
        if self.inventory["project_license"] == "Proprietary" or self.inventory["legal_docs"]["eula"]:
            return "private"
        remotes = self._git("remote", "-v") or ""
        if not remotes.strip():
            return "private"
        return "unknown"

    # ------------------------------------------------------------------ main
    def run(self):
        for path in self.iter_files():
            rel = self.rel(path)
            if self.ignored(rel):
                continue
            name = path.name
            ext = path.suffix.lower()
            self.inventory["files_scanned"] += 1
            self.inventory.setdefault("file_names", set()).add(name)

            self._classify_legal(path, rel, name)

            if self.want("security"):
                self._sensitive_file(rel, name)
            if ext in {".ttf", ".otf", ".woff", ".woff2"}:
                self.inventory["assets_needing_license"].append(rel)
                self.inventory["third_party_platforms"].setdefault("Fonts", set()).add(rel)
            if ext in TEXT_EXT_BLOCKLIST:
                continue
            text = self._read(path)
            if text is None:
                continue
            if IGNORE_FILE.search(text[:2000]):
                continue
            lines = text.splitlines()
            is_doc = ext in DOC_EXT
            if self.want("security"):
                self._secrets(rel, lines)
                self._code_risks(rel, ext, lines)
            if self.want("legal") or self.want("license"):
                self._spdx_and_headers(rel, lines)
            if self.want("legal"):
                if not is_doc:  # docs describe things; code does them
                    self._privacy_signals(rel, text)
                    self._third_party(rel, text)
                # assistant config files (CLAUDE.md, AGENTS.md...) name tools, not your product branding
                for m in ([] if AI_ASSISTANT_FILES.search(rel) else TRADEMARK_NAMES.finditer(text[:200_000])):
                    self.inventory["trademark_mentions"].add(m.group(1).lower())
            if self.want("license"):
                self._manifest(path, rel, name, text)

        if self.only_files is None:
            self._vendored()
            if self.want("license"):
                self._installed_node_licenses()
        self.visibility = self.detect_visibility()
        if self.only_files is None and self.want("security"):
            self._gitignore_checks()
        if self.want("license"):
            self._license_policy()
        if self.want("legal"):
            self._legal_policy()

    # ------------------------------------------------------------------ legal docs
    def _classify_legal(self, path, rel, name):
        depth = rel.count("/")
        top = rel.split("/")[0].lower() if depth else ""
        for kind, rx in LEGAL_DOCS.items():
            if rx.match(name):
                # project-level docs: repo root, or one level down in docs/legal/.github folders
                if depth > 1 or (depth == 1 and top not in {"docs", "doc", "legal", ".github", "policies"}):
                    continue
                self.inventory["legal_docs"][kind].append(rel)
                if kind == "license" and depth == 0 and not self.inventory["project_license"]:
                    self.inventory["project_license"] = self.identify_license(self._read(path) or "") or "Unknown"

    @staticmethod
    def identify_license(text: str) -> str | None:
        for spdx, rx in LICENSE_SIGNATURES:
            if re.search(rx, text[:20000]):
                return spdx
        return None

    # ------------------------------------------------------------------ security
    def _sensitive_file(self, rel, name):
        if ENV_EXAMPLE.search(name):
            return
        for rx, sev, desc in SENSITIVE_FILE_PATTERNS:
            if re.search(rx, rel, re.I):
                tracked = self.git_tracked is not None and rel in self.git_tracked
                if self.git_tracked is not None and not tracked:
                    sev = "info"
                    desc += " (present locally, not tracked by git)"
                elif tracked:
                    desc += " (tracked by git: it is in history)"
                self.add("sensitive-file", sev, desc, rel,
                         recommendation="Remove from the repo, add to .gitignore, rotate any credentials it held; "
                                        "if already pushed, purge history (git filter-repo) and rotate.",
                         rule="sensitive-file")
                return

    def _secrets(self, rel, lines):
        for i, line in enumerate(lines, 1):
            if IGNORE_LINE.search(line):
                continue
            if len(line) > 4000:
                line = line[:4000]
            for rule, sev, rx in SECRET_RULES:
                for m in re.finditer(rx, line):
                    val = m.group(1) if m.groups() and m.group(1) and rule == "generic-secret-assignment" else m.group(0)
                    if rule in {"generic-secret-assignment", "url-with-credentials", "jwt"} and SECRET_PLACEHOLDER.search(line):
                        continue
                    if rule == "private-key-block" and re.search(r"(?i)example|test", rel):
                        sev = "medium"
                    self.add("secret", sev, f"Possible secret: {rule}", rel, i,
                             detail=f"value: {mask(val)}",
                             recommendation="Revoke/rotate the credential now, move it to environment variables or a secret manager, "
                                            "and purge it from git history if it was committed.",
                             rule=rule)

    def _code_risks(self, rel, ext, lines):
        if ext in DOC_EXT - {".html", ".htm"}:
            return
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if IGNORE_LINE.search(line):
                continue
            if not s or s.startswith(("#", "//", "--", "*")) and "http://" not in s:
                continue
            for rule, sev, rx, exts, rec in CODE_RULES:
                if exts and ext not in exts:
                    continue
                if re.search(rx, line):
                    self.add("code-risk", sev, f"Risky pattern: {rule}", rel, i,
                             detail=s[:160], recommendation=rec, rule=rule)

    def _gitignore_checks(self):
        if self.git_tracked is None:
            self.add("repo-hygiene", "info", "Not a git repository (history checks skipped)")
            return
        if not self.gitignore_text:
            self.add("repo-hygiene", "low", "No .gitignore at repo root", recommendation="Add one that excludes .env, keys, build output.")
        elif ".env" not in self.gitignore_text:
            self.add("repo-hygiene", "low", ".gitignore does not exclude .env files", ".gitignore",
                     recommendation="Add `.env` and `.env.*` (keep `!.env.example`).")
        if not self.inventory["legal_docs"]["security"] and self.visibility != "private":
            self.add("repo-hygiene", "info", "No SECURITY.md (vulnerability disclosure policy)",
                     recommendation="Public repos should explain how to report vulnerabilities.")

    # ------------------------------------------------------------------ licenses
    def _spdx_and_headers(self, rel, lines):
        head = "\n".join(lines[:40])
        m = re.search(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+ ()]+)", head)
        if m:
            spdx = m.group(1).strip()
            self.inventory.setdefault("spdx_headers", {}).setdefault(spdx, []).append(rel)
        cm = re.search(r"(?i)copyright\s*(?:\(c\)|©)?\s*(\d{4}(?:\s*[-,]\s*\d{4})?)?\s*([^\n*/#]{3,80})", head)
        if cm and re.search(r"(?i)\b(gnu|gpl|lgpl|agpl|mozilla public)\b", head):
            lic = self.identify_license(head) or ("GPL-family" if re.search(r"(?i)\bgpl\b", head) else "copyleft")
            self.inventory["vendored"].append({"path": rel, "license": lic, "via": "file header"})

    def _manifest(self, path, rel, name, text):
        deps = self.inventory["dependencies"]
        try:
            if name == "package.json" and "node_modules" not in rel:
                data = json.loads(text)
                if rel == "package.json":
                    lic = data.get("license")
                    if lic:
                        self.inventory["declared_license"] = lic
                for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for dep, ver in (data.get(sec) or {}).items():
                        deps.append({"ecosystem": "npm", "name": dep, "version": str(ver), "scope": sec, "manifest": rel, "license": None})
            elif name in {"requirements.txt", "requirements-dev.txt"} or re.match(r"requirements.*\.txt$", name):
                for ln in text.splitlines():
                    ln = ln.split("#")[0].strip()
                    if ln and not ln.startswith("-"):
                        nm = re.split(r"[<>=!~\[; ]", ln)[0]
                        deps.append({"ecosystem": "pypi", "name": nm, "version": ln[len(nm):].strip(), "scope": "runtime", "manifest": rel, "license": None})
            elif name == "pyproject.toml":
                lic = re.search(r'(?m)^license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"', text)
                if lic and rel == "pyproject.toml":
                    self.inventory["declared_license"] = lic.group(1)
                block = re.search(r"(?s)dependencies\s*=\s*\[(.*?)\]", text)
                if block:
                    for d in re.findall(r'"([^"]+)"', block.group(1)):
                        nm = re.split(r"[<>=!~\[; ]", d)[0]
                        deps.append({"ecosystem": "pypi", "name": nm, "version": d[len(nm):], "scope": "runtime", "manifest": rel, "license": None})
            elif name == "Cargo.toml":
                for sec in re.findall(r"(?s)\[(?:dev-)?dependencies\](.*?)(?:\n\[|\Z)", text):
                    for nm, ver in re.findall(r'(?m)^([A-Za-z0-9_\-]+)\s*=\s*(.+)$', sec):
                        deps.append({"ecosystem": "cargo", "name": nm, "version": ver.strip(), "scope": "runtime", "manifest": rel, "license": None})
            elif name == "go.mod":
                for nm, ver in re.findall(r"(?m)^\s*([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", text):
                    deps.append({"ecosystem": "go", "name": nm, "version": ver, "scope": "runtime", "manifest": rel, "license": None})
            elif name.endswith((".csproj", ".fsproj")) or name == "Directory.Packages.props":
                for nm, ver in re.findall(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text):
                    deps.append({"ecosystem": "nuget", "name": nm, "version": ver, "scope": "runtime", "manifest": rel, "license": None})
            elif rel.endswith("Packages/manifest.json"):
                data = json.loads(text)
                for nm, ver in (data.get("dependencies") or {}).items():
                    deps.append({"ecosystem": "unity", "name": nm, "version": str(ver), "scope": "runtime", "manifest": rel, "license": None})
            elif name == "wally.toml":
                for nm, ver in re.findall(r'(?m)^([A-Za-z0-9_]+)\s*=\s*"([^"]+)"', text):
                    if "/" in ver:
                        deps.append({"ecosystem": "wally", "name": ver.split("@")[0], "version": ver, "scope": "runtime", "manifest": rel, "license": None})
            elif name in {"build.gradle", "build.gradle.kts"}:
                for coord in re.findall(r"""(?:implementation|api|compileOnly|runtimeOnly|modImplementation|include)\s*\(?\s*["']([^"':]+:[^"':]+:[^"']+)["']""", text):
                    g, a, v = coord.split(":", 2)
                    deps.append({"ecosystem": "maven", "name": f"{g}:{a}", "version": v, "scope": "runtime", "manifest": rel, "license": None})
        except Exception as e:  # malformed manifest
            self.add("license", "info", f"Could not parse manifest: {e.__class__.__name__}", rel)

    def _installed_node_licenses(self):
        nm = self.root / "node_modules"
        if not nm.is_dir():
            return
        by_name = {d["name"]: d for d in self.inventory["dependencies"] if d["ecosystem"] == "npm"}
        for d in by_name.values():
            pj = nm / d["name"] / "package.json"
            txt = self._read(pj)
            if not txt:
                continue
            try:
                data = json.loads(txt)
                lic = data.get("license")
                if isinstance(lic, dict):
                    lic = lic.get("type")
                if not lic and isinstance(data.get("licenses"), list):
                    lic = " OR ".join(x.get("type", "?") for x in data["licenses"] if isinstance(x, dict))
                d["license"] = lic or "UNKNOWN"
                d["installed_version"] = data.get("version")
            except Exception:
                pass

    def _vendored(self):
        root_lic = next(((self._read(self.root / f) or "").strip() for f in self.inventory["legal_docs"]["license"] if "/" not in f), "")
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            p = Path(dirpath)
            if p == self.root:
                continue
            if self.ignored(self.rel(p)):
                continue
            for fn in filenames:
                if not re.match(r"^(LICEN[CS]E|COPYING|License|Licen[cs]e)([.\-_][A-Za-z0-9]+)?$", fn):
                    continue  # e.g. skips a lowercase `license.md` command/doc page
                txt = self._read(p / fn) or ""
                if root_lic and txt.strip() == root_lic:
                    break  # same license as the project (e.g. a sub-package of this repo)
                lic = self.identify_license(txt) or "Unknown"
                self.inventory["vendored"].append({"path": self.rel(p), "license": lic, "via": fn})
                break

    @staticmethod
    def classify(spdx: str | None) -> str:
        if not spdx:
            return "unknown"
        s = spdx.upper()
        if any(x in s for x in ("AGPL", "SSPL")):
            return "network-copyleft"
        if any(x.upper() in s for x in RESTRICTIVE):
            return "restrictive"
        if "LGPL" in s or any(x.upper() in s for x in COPYLEFT_WEAK):
            return "weak-copyleft"
        if "GPL" in s or any(x.upper() in s for x in COPYLEFT_STRONG):
            return "strong-copyleft"
        if " OR " in s and any(p.upper() in s for p in PERMISSIVE):
            return "permissive"
        if any(p.upper() in s for p in PERMISSIVE):
            return "permissive"
        if "UNKNOWN" in s or "UNLICENSED" in s or "SEE LICENSE" in s:
            return "unknown"
        if "PROPRIETARY" in s:
            return "proprietary"
        return "unknown"

    def _license_policy(self):
        inv = self.inventory
        private = self.visibility == "private"
        proj = inv["project_license"] or inv.get("declared_license")
        if not inv["legal_docs"]["license"] and not inv["legal_docs"]["eula"]:
            if private:
                self.add("license", "medium", "Private project has no LICENSE/EULA file",
                         recommendation="Add a proprietary notice (\"Copyright (c) YEAR OWNER. All rights reserved.\") "
                                        "and, if you distribute binaries, an EULA.")
            else:
                self.add("license", "high", "No LICENSE file: code is 'all rights reserved' by default",
                         recommendation="Pick an open-source license (e.g. MIT, Apache-2.0, GPL-3.0) or state that it is proprietary.")
        if inv.get("declared_license") and inv["project_license"] and inv["project_license"] not in {"Unknown"}:
            if inv["project_license"].split("-")[0].upper() not in str(inv["declared_license"]).upper() and inv["project_license"] != "Proprietary":
                self.add("license", "medium", "Declared license differs from LICENSE file",
                         detail=f"manifest says {inv['declared_license']}, LICENSE file looks like {inv['project_license']}",
                         recommendation="Make the manifest's license field match the LICENSE file.")
        proj_class = self.classify(proj) if proj else "unknown"
        closed = private or proj_class in {"proprietary", "permissive"}

        def judge(name, lic, where, scope="runtime"):
            cls = self.classify(lic)
            dev_only = scope == "devDependencies"
            if cls in {"strong-copyleft", "network-copyleft"} and closed:
                sev = "low" if dev_only else ("critical" if cls == "network-copyleft" else "high")
                self.add("dependency-license", sev, f"{cls} component in a {'private/proprietary' if private else 'permissively licensed'} project: {name}",
                         where, detail=f"license: {lic}" + (" (dev-only)" if dev_only else ""),
                         recommendation="Copyleft terms may require releasing your source if you distribute (AGPL/SSPL: even over a network). "
                                        "Replace it, isolate it, obtain a commercial license, or get legal review.")
            elif cls == "weak-copyleft" and closed and not dev_only:
                self.add("dependency-license", "medium", f"Weak-copyleft component: {name}", where, detail=f"license: {lic}",
                         recommendation="Usually OK if dynamically linked/unmodified; modifications to it must be released and its notice kept.")
            elif cls == "restrictive":
                self.add("dependency-license", "high", f"Restrictive license (non-commercial / source-available): {name}", where,
                         detail=f"license: {lic}", recommendation="Check whether your use (commercial, SaaS, distribution) is permitted.")
            elif cls == "unknown" and lic is not None:
                self.add("dependency-license", "low", f"Unknown license: {name}", where, detail=f"license: {lic}",
                         recommendation="Find the component's license before distributing.")

        for d in inv["dependencies"]:
            if d.get("license"):
                judge(d["name"], d["license"], d["manifest"], d["scope"])
        for v in inv["vendored"]:
            judge(v["path"], v["license"], v["path"])
        if inv["vendored"] and not inv["legal_docs"]["notice"]:
            self.add("license", "medium", "Third-party code is bundled but there is no NOTICE / THIRD_PARTY_NOTICES file",
                     recommendation="Most licenses (MIT, BSD, Apache) require keeping their copyright notice when you redistribute.")
        if inv["assets_needing_license"] and not (inv["legal_docs"]["notice"] or any(
                "font" in p.lower() and "licen" in p.lower() for p in inv["legal_docs"]["license"])):
            self.add("license", "medium", f"{len(inv['assets_needing_license'])} font file(s) with no visible license/attribution",
                     inv["assets_needing_license"][0], recommendation="Keep each font's license (OFL.txt etc.) next to it and confirm embedding rights.")
        if any(d["license"] is None for d in inv["dependencies"]):
            unresolved = sum(1 for d in inv["dependencies"] if d["license"] is None)
            self.add("dependency-license", "info", f"{unresolved} dependencies have no license resolved offline",
                     recommendation="Install dependencies locally (node_modules / venv) or run an optional license tool to resolve them.")

    # ------------------------------------------------------------------ privacy / terms
    def _privacy_signals(self, rel, text):
        for kind, rx in DATA_COLLECTION:
            m = re.search(rx, text)
            if m:
                self.inventory["data_collection"].setdefault(kind, set()).add(rel)

    def _third_party(self, rel, text):
        for platform, rx, _ in THIRD_PARTY_TERMS:
            if re.search(rx, rel) or re.search(rx, text[:200_000]):
                self.inventory["third_party_platforms"].setdefault(platform, set()).add(rel)

    def _doc_text(self, kind) -> str:
        return "\n".join(self._read(self.root / p) or "" for p in self.inventory["legal_docs"][kind])

    def _legal_policy(self):
        inv = self.inventory
        dc = inv["data_collection"]
        user_facing = any(k in dc for k in ("analytics", "advertising", "user accounts/auth", "payments", "location",
                                            "device identifiers", "cookies/local tracking", "chat/user content",
                                            "crash-reporting/telemetry", "ai/llm third-party processing"))
        privacy = self._doc_text("privacy")
        readme = self._read(self.root / "README.md") or ""
        if user_facing and not privacy:
            self.add("privacy", "high", "Code collects or processes user data but there is no privacy policy",
                     detail="signals: " + ", ".join(sorted(dc)),
                     recommendation="Publish a privacy policy (what is collected, why, legal basis, retention, third parties, "
                                    "user rights, contact). Commonly required: GDPR transparency duties, CCPA for covered businesses, "
                                    "app-store and platform rules.")
        elif privacy:
            checks = {
                "analytics": r"(?i)analytic",
                "advertising": r"(?i)advertis",
                "crash-reporting/telemetry": r"(?i)crash|telemetry|diagnostic",
                "cookies/local tracking": r"(?i)cookie|local storage",
                "location": r"(?i)location",
                "payments": r"(?i)payment|purchase",
                "ai/llm third-party processing": r"(?i)\bAI\b|artificial intelligence|language model|openai|anthropic",
                "device identifiers": r"(?i)device (id|identifier)|advertising id",
            }
            for kind, rx in checks.items():
                if kind in dc and not re.search(rx, privacy):
                    self.add("privacy", "medium", f"Privacy policy does not mention {kind}",
                             inv["legal_docs"]["privacy"][0], detail="code uses it in: " + ", ".join(sorted(dc[kind])[:3]),
                             recommendation="Disclose this processing and the third parties involved.")
            for need, rx in [("data retention", r"(?i)retain|retention|delete"), ("user rights / contact", r"(?i)contact|request|rights"),
                             ("third-party sharing", r"(?i)third[- ]part|share|processor"), ("effective date", r"(?i)effective|last updated|\b20\d\d\b")]:
                if not re.search(rx, privacy):
                    self.add("privacy", "low", f"Privacy policy seems to lack: {need}", inv["legal_docs"]["privacy"][0])
        if "children/age" in dc or "Roblox" in inv["third_party_platforms"]:
            self.add("privacy", "medium", "Audience may include children (COPPA / GDPR-K / platform age rules)",
                     detail="signals: " + ", ".join(sorted(dc.get("children/age", set()) | inv["third_party_platforms"].get("Roblox", set()))[:3]),
                     recommendation="Avoid collecting personal data from under-13s, rely on platform-provided chat filtering, "
                                    "and follow the platform's age guidelines.")
        if ("user accounts/auth" in dc or "payments" in dc) and not inv["legal_docs"]["terms"]:
            self.add("legal-doc", "medium", "Accounts or payments detected but no Terms of Service",
                     recommendation="Add terms covering acceptable use, termination, refunds, liability and governing law.")
        distributed = any(p in inv["third_party_platforms"] for p in ("Unity", "Unreal Engine", "Steamworks", "Apple App Store", "Google Play", "Godot"))
        if self.visibility == "private" and distributed and not inv["legal_docs"]["eula"]:
            self.add("legal-doc", "medium", "Distributed proprietary app/game has no EULA",
                     recommendation="Add an EULA (license grant, restrictions, ownership, warranty disclaimer, limitation of liability, termination). "
                                    "Storefronts like Steam allow a custom EULA.")
        all_legal = self._doc_text("license") + self._doc_text("eula") + self._doc_text("terms") + self._doc_text("disclaimer") + readme
        if (inv["legal_docs"]["eula"] or inv["legal_docs"]["terms"] or self.visibility == "private") and not re.search(
                r"(?i)as is|without warranty|warranty of any kind", all_legal):
            ships = bool(inv["legal_docs"]["eula"] or inv["legal_docs"]["terms"] or distributed or self.visibility != "private")
            self.add("legal-doc", "medium" if ships else "low", "No warranty disclaimer found",
                     recommendation="Add an \"AS IS\" / no-warranty clause and a limitation of liability to your LICENSE/EULA/terms.")
        tms = inv["trademark_mentions"] & {k.lower() for k in ("roblox", "minecraft", "mojang", "unity", "unreal", "steam", "discord",
                                                                 "nintendo", "playstation", "xbox", "tetris", "openai", "anthropic", "claude", "chatgpt")}
        if tms and not re.search(r"(?i)not affiliated|no affiliation|not endorsed|trademarks? (are|is)", all_legal):
            self.add("legal-doc", "low", "Third-party brand names used without an affiliation/trademark disclaimer",
                     detail="names: " + ", ".join(sorted(tms)),
                     recommendation="Add e.g. \"Not affiliated with or endorsed by X. X is a trademark of its owner.\" "
                                    "Avoid using third-party names or logos in your product name.")
            if "tetris" in tms:
                in_name = "tetris" in self.root.name.lower() or any("tetris" in p.lower() for p in self.inventory.get("file_names", ()))
                self.add("third-party-terms", "medium" if in_name else "low",
                         "\"Tetris\" is a trademark" + (" used in the project or file names" if in_name else " (mentioned)"),
                         recommendation="Its owner/licensor actively enforces the name and the game's look and feel. "
                                        "Do not use the name, logo or distinctive look in a distributed game without a license.")
        for platform, files in inv["third_party_platforms"].items():
            note = next(n for p, _, n in THIRD_PARTY_TERMS if p == platform)
            self.add("third-party-terms", "info", f"Uses {platform}: review its terms", sorted(files)[0],
                     detail=f"{len(files)} file(s)",
                     recommendation=note + " (Summary only; read the current official terms.)")

    # ------------------------------------------------------------------ output
    def result(self) -> dict:
        inv = dict(self.inventory)
        inv["trademark_mentions"] = sorted(inv["trademark_mentions"])
        inv.pop("file_names", None)
        inv["data_collection"] = {k: sorted(v)[:10] for k, v in inv["data_collection"].items()}
        inv["third_party_platforms"] = {k: sorted(v)[:10] for k, v in inv["third_party_platforms"].items()}
        findings = sorted(self.findings, key=lambda f: (-SEV_ORDER[f["severity"]], f["category"], f["file"] or "", f["line"] or 0))
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
        return {
            "tool": "repo-guard", "version": VERSION,
            "generated": _dt.datetime.now().isoformat(timespec="seconds"),
            "root": self.root.name, "mode": self.mode, "visibility": getattr(self, "visibility", "unknown"),
            "summary": counts, "findings": findings, "inventory": inv, "disclaimer": DISCLAIMER,
        }


def redact(text: str) -> str:
    """Mask every secret-looking value inside free text (e.g. a code line quoted as evidence)."""
    if not text:
        return text
    for rule, _sev, rx in SECRET_RULES:
        if rule == "generic-secret-assignment":
            text = re.sub(rx, lambda m: m.group(0).replace(m.group(1), mask(m.group(1))), text)
        else:
            text = re.sub(rx, lambda m: m.group(0) if "*" * 4 in m.group(0) else mask(m.group(0)), text)
    # bearer/basic tokens in headers that match no specific rule
    text = re.sub(r"(?i)\b(bearer|basic|token)\s+([A-Za-z0-9._~+/=\-]{12,})",
                  lambda m: f"{m.group(1)} {mask(m.group(2))}", text)
    return text


def mask(v: str) -> str:
    v = v.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return v[:4] + "*" * min(len(v) - 6, 24) + v[-2:]


def to_markdown(r: dict) -> str:
    out = [f"# repo-guard report: {r['root']}", "",
           f"_Generated {r['generated']} · mode `{r['mode']}` · visibility `{r['visibility']}` · repo-guard {r['version']}_", "",
           "> **Disclaimer.** " + r["disclaimer"], "", "## Summary", "",
           "| Severity | Count |", "|---|---|"]
    out += [f"| {s} | {n} |" for s, n in r["summary"].items()]
    inv = r["inventory"]
    out += ["", "## Legal documents found", ""]
    for k, v in inv["legal_docs"].items():
        out.append(f"- **{k}**: {', '.join(v) if v else '_none_'}")
    out.append(f"- **project license (detected)**: {inv.get('project_license') or '_none_'}"
               + (f" · manifest declares `{inv['declared_license']}`" if inv.get("declared_license") else ""))
    if inv["data_collection"]:
        out += ["", "## Data collection signals", ""]
        out += [f"- **{k}**: {', '.join(v[:3])}" for k, v in inv["data_collection"].items()]
    if inv["third_party_platforms"]:
        out += ["", "## Third-party platforms / SDKs", ""]
        out += [f"- **{k}** ({len(v)} file(s))" for k, v in inv["third_party_platforms"].items()]
    out += ["", f"Dependencies inventoried: {len(inv['dependencies'])} · bundled third-party components: {len(inv['vendored'])} · files scanned: {inv['files_scanned']}",
            "", "## Findings", ""]
    if not r["findings"]:
        out.append("_No findings._")
    for f in r["findings"]:
        loc = f" — `{f['file']}{':' + str(f['line']) if f['line'] else ''}`" if f["file"] else ""
        out.append(f"- **[{f['severity'].upper()}] {f['title']}**{loc}")
        if f["detail"]:
            out.append(f"  - {f['detail']}")
        if f["recommendation"]:
            out.append(f"  - _Fix:_ {f['recommendation']}")
    return "\n".join(out) + "\n"


def to_sarif(r: dict) -> dict:
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, results = {}, []
    for f in r["findings"]:
        rid = f"{f['category']}/{f['rule']}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f["title"][:120]},
                               "help": {"text": f["recommendation"] or f["title"]}})
        res = {"ruleId": rid, "level": lvl[f["severity"]],
               "message": {"text": f"{f['title']}. {f['detail']} {f['recommendation']}".strip()}}
        if f["file"]:
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            res["locations"] = [loc]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "repo-guard", "version": r["version"],
                                          "informationUri": "https://github.com/EngineGames-Development/repo-guard",
                                          "rules": list(rules.values())}},
                      "results": results, "properties": {"disclaimer": r["disclaimer"]}}]}


PROJECT_MARKERS = re.compile(r"^(LICEN[CS]E.*|COPYING.*|EULA.*|README.*|package\.json|pyproject\.toml|setup\.py|requirements.*\.txt|"
                             r"Cargo\.toml|go\.mod|.*\.(csproj|sln|uproject)|project\.godot|default\.project\.json|build\.gradle.*|Makefile|CMakeLists\.txt)$", re.I)


def descend_wrapper(root: Path) -> Path:
    """If `root` only wraps one project folder (no project files of its own, one visible subfolder),
    scan that folder instead, so its LICENSE/README count as the project's legal documents."""
    root = root.resolve()
    try:
        entries = list(root.iterdir())
    except OSError:
        return root
    if (root / ".git").exists():
        return root
    dirs = [e for e in entries if e.is_dir() and not e.name.startswith(".") and e.name not in SKIP_DIRS]
    files = [e for e in entries if e.is_file()]
    if len(dirs) == 1 and not any(PROJECT_MARKERS.match(f.name) for f in files) \
            and not any(f.suffix.lower() not in DOC_EXT for f in files):
        print(f"repo-guard: {root.name} only wraps one project folder; scanning {dirs[0].name} "
              f"(use --no-descend to scan the wrapper itself)", file=sys.stderr)
        return dirs[0]
    return root


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="repo-guard offline security / license / legal scanner")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--mode", choices=["full", "security", "license", "legal"], default="full")
    ap.add_argument("--visibility", choices=["auto", "private", "public"], default="auto")
    ap.add_argument("--format", choices=["json", "md", "sarif"], default="json")
    ap.add_argument("--out")
    ap.add_argument("--staged", action="store_true", help="scan only git-staged files (security checks)")
    ap.add_argument("--files", nargs="*", help="scan only these files")
    ap.add_argument("--no-descend", action="store_true",
                    help="do not auto-scan the single project folder inside a wrapper folder")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none")
    a = ap.parse_args(argv)

    root = Path(a.path)
    if not root.is_dir():
        print(f"repo-guard: not a directory: {root}", file=sys.stderr)
        return 2
    if not (a.staged or a.files or a.no_descend):
        root = descend_wrapper(root)
    only = None
    if a.staged:
        out = subprocess.run(["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
                             capture_output=True, text=True)
        only = [Path(p) for p in out.stdout.split("\0") if p]
    elif a.files:
        only = [Path(p) for p in a.files]

    s = Scanner(root, a.mode, a.visibility, only)
    s.run()
    r = s.result()
    if a.format == "json":
        text = json.dumps(r, indent=2)
    elif a.format == "md":
        text = to_markdown(r)
    else:
        text = json.dumps(to_sarif(r), indent=2)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"repo-guard: wrote {a.out} ({sum(r['summary'].values())} findings)")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(text)
    if a.fail_on != "none":
        thr = SEV_ORDER[a.fail_on]
        if any(SEV_ORDER[f["severity"]] >= thr for f in r["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
