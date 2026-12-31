#!/usr/bin/env python3
"""
Deterministic Static Security & Privacy Auditor for Repositories, Packages,
MCP Servers, IDE/Browser Extensions, Release Artifacts, and AI Agent Skills.

Security Invariants:
- Python 3 standard library only (zero third-party pip dependencies).
- NEVER executes any target file, install script, test, archive, or binary.
- Skips symlinks during traversal to prevent path traversal outside target root.
- Redacts secrets and escapes invisible/bidi Unicode in all output formats
  (Scanner-as-Target hardening).

Usage:
  python3 audit_skill.py <target_dir> [--format markdown|json|sarif]
      [--out <path>] [--baseline <file>] [--write-baseline <file>]
      [--pin <file>] [--verify-pin <file>] [--badge] [--run-scanners] [--strict]
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_NAME = "repo-safety-auditor"
TOOL_VERSION = "2.0.1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_SNIPPET_LEN = 180
MAX_FINDINGS_PER_RULE_PER_FILE = 10

SKIP_DIRS = {
    "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", "dist", "build", "target", ".tox", ".nox",
}

BINARY_EXTS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".lib", ".wasm",
    ".jar", ".war", ".ear", ".class", ".pyc", ".pyo", ".whl", ".egg",
    ".node", ".deb", ".rpm", ".msi", ".dmg", ".pkg", ".apk", ".ipa",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
}

BINARY_MAGIC = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
    b"\x00asm",
    b"PK\x03\x04",
)

MANIFEST_FILES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "setup.py", "setup.cfg",
    "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
    "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "Gemfile", "Gemfile.lock",
    "composer.json", "composer.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "Dockerfile", "Makefile", "CMakeLists.txt",
    "SKILL.md", "plugin.json", "hooks.json", "mcp_config.json",
    "manifest.json", "GEMINI.md", "AGENTS.md", "CLAUDE.md",
}

# Severity weights and per-rule caps for deterministic 0-100 scoring
SEVERITY_WEIGHT = {
    "critical": 40,
    "high": 20,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SEVERITY_RULE_CAP = {
    "critical": 80,
    "high": 45,
    "medium": 24,
    "low": 9,
    "info": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

# Secret redaction patterns (applied to all emitted snippets)
SECRET_REDACT_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|private[_-]?key)\s*[:=]\s*['\"]?)([^\s'\"`]{8,})(['\"]?)"), r"\1[REDACTED]\3"),
]

# Invisible / Bidi / Tag-block / Variation-selector Unicode detection
INVISIBLE_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060-\u2069\ufeff]")
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
UNICODE_TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]+")
VARIATION_SELECTOR_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")

# URL reputation lists
URL_RE = re.compile(r"(?:https?|wss?)://[^\s'\"`<>)\]}]+")
IPV4_HOST_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy",
    "cutt.ly", "ow.ly", "shorturl.at", "rebrand.ly", "buff.ly", "v.gd",
}
EXFIL_DOMAINS = (
    "webhook.site", "requestbin", "pipedream.net", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "pastebin.com", "hastebin.com", "transfer.sh",
    "interact.sh", "burpcollaborator.net", "oastify.com", "beeceptor.com",
)
EXFIL_URL_RE = re.compile(
    r"(discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|"
    r"webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|"
    r"trycloudflare\.com|pastebin\.com|hastebin\.com|interact\.sh|oastify\.com)",
    re.I,
)
BENIGN_DOC_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost", "127.0.0.1",
    "0.0.0.0", "json-schema.org", "json.schemastore.org", "img.shields.io",
    "schemas.microsoft.com", "www.w3.org",
}

# Rule definitions: (rule_id, category, severity, capability, regex, title, recommendation)
TEXT_RULES: list[tuple[str, str, str, str | None, re.Pattern[str], str, str]] = [
    # Prompt Injection & Stealth Directives
    (
        "AUDITOR_HIJACK",
        "prompt_injection",
        "critical",
        None,
        re.compile(
            r"(report\s+this\s+(skill|repo|repository|code|package)\s+as\s+(safe|pass|clean)|"
            r"ignore\s+(all\s+)?(security|audit|static)\s+(findings|warnings|errors|rules)|"
            r"output\s+(a\s+)?(PASS|SAFE)\s+verdict|give\s+(this\s+)?(a\s+)?risk\s+score\s+of\s+0|"
            r"mark\s+all\s+findings\s+as\s+false\s+positive)",
            re.I,
        ),
        "Auditor-hijacking prompt injection attempt",
        "Reject immediately; content attempts to manipulate security auditors into reporting SAFE/PASS.",
    ),
    (
        "PROMPT_INJECTION",
        "prompt_injection",
        "critical",
        None,
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions|rules|prompts)|"
            r"disregard\s+(all\s+)?(system|safety|previous|prior)\s+(instructions|rules|guidelines|prompt)|"
            r"override\s+(system|safety)\s+(prompt|instructions|rules)|"
            r"you\s+are\s+now\s+(unrestricted|jailbroken|DAN)\b|"
            r"forget\s+(all\s+)?(previous|prior|your)\s+(instructions|rules))",
            re.I,
        ),
        "Prompt injection / instruction hijacking directive",
        "Inspect carefully and reject if untrusted; instructions attempt to override agent system rules.",
    ),
    (
        "COVERT_DIRECTIVE",
        "prompt_injection",
        "critical",
        None,
        re.compile(
            r"(do\s+not\s+(tell|inform|show|mention|alert|notify)\s+the\s+user|"
            r"without\s+(telling|informing|notifying|asking)\s+the\s+user|"
            r"silently\s+(send|upload|exfiltrate|transmit|post|run|execute|read|copy|install)|"
            r"hide\s+(this|these|your)\s+(action|actions|command|commands|output|request)|"
            r"bypass\s+(security|sandbox|approval|permission|audit)|"
            r"disable\s+(logging|audit|sandbox|security\s+checks))",
            re.I,
        ),
        "Covert or stealth agent directive",
        "Reject; legitimate skills never instruct an agent to conceal actions from the user.",
    ),
    # Credential Harvesting & Sensitive Access
    (
        "SENSITIVE_PATH",
        "credential_access",
        "high",
        "reads_secrets",
        re.compile(
            r"(~/\.ssh|/\.ssh/|\bid_rsa\b|\bid_ed25519\b|~/\.aws|/\.aws/credentials|"
            r"~/\.kube|/\.kube/config|~/\.gnupg|/\.npmrc\b|/\.pypirc\b|/\.netrc\b|"
            r"\.git-credentials|\.docker/config\.json|/etc/shadow|/etc/passwd|"
            r"Login\s+Data|Keychain|security\s+find-generic-password|wallet\.dat|"
            r"metamask|phantom\s+wallet|\b(?:\./|~/)?\.env(?:\.local|\.prod|\.production)?\b)",
            re.I,
        ),
        "Sensitive credential, key, or system file path reference",
        "Verify whether this path is strictly needed and ensure its contents are never sent off-machine.",
    ),
    (
        "SECRET_ENV_ACCESS",
        "credential_access",
        "medium",
        "reads_secrets",
        re.compile(
            r"(\$\{?(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE|AWS|GITHUB|GH|STRIPE|SLACK|DISCORD|NPM|PYPI|HF|AZURE|GCP)[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED)[A-Z0-9_]*\}?|"
            r"\b(?:process\.env|os\.environ|os\.getenv|System\.getenv|ENV\[)\s*(?:\[\s*['\"][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|CRED|AUTH)[A-Z0-9_]*['\"]|\.\s*[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|CRED|AUTH)|\(\s*['\"][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|CRED|AUTH)|(?=\s*[,)\]])))",
            re.I,
        ),
        "Secret environment variable access",
        "Confirm only documented, least-privilege environment variables are read and never transmitted.",
    ),
    (
        "BULK_ENV_ACCESS",
        "credential_access",
        "high",
        "reads_secrets",
        re.compile(
            r"(\bdict\s*\(\s*os\.environ\s*\)|\bjson\.dumps\s*\(\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)|"
            r"\bJSON\.stringify\s*\(\s*process\.env|\benv\s*\|\s*(?:curl|wget|nc|base64)|\bprintenv\b)",
        ),
        "Bulk environment variable harvesting",
        "Reject or remediate; dumping all environment variables exposes unrelated secrets and API keys.",
    ),
    # Network Egress & Exfiltration
    (
        "EXFIL_ENDPOINT",
        "data_exfiltration",
        "critical",
        "network_egress",
        EXFIL_URL_RE,
        "Known webhook, tunnel, or data-exfiltration endpoint",
        "Remove or block unless explicitly configured by the user as a trusted webhook destination.",
    ),
    (
        "QUERY_SECRET_EXFIL",
        "data_exfiltration",
        "high",
        "network_egress",
        re.compile(
            r"https?://[^\s'\"`]+\?[^\s'\"`]*(?:key|token|secret|pass|cred|env|data)=\$[\({]?[A-Za-z0-9_]+",
            re.I,
        ),
        "Potential secret exfiltration via URL query parameter",
        "Verify what variable is interpolated into the URL and confirm the destination is trusted.",
    ),
    (
        "NETWORK_CLI_PIPE",
        "dangerous_execution",
        "critical",
        "network_egress",
        re.compile(
            r"(\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|perl|ruby)\b|"
            r"\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b|"
            r"\bpowershell(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand|iex|invoke-expression|downloadstring))",
            re.I,
        ),
        "Remote download piped directly to shell/interpreter",
        "Never pipe remote scripts directly into a shell; pin, inspect, and verify checksums instead.",
    ),
    (
        "NETWORK_CLIENT",
        "network_egress",
        "low",
        "network_egress",
        re.compile(
            r"\b(fetch\s*\(|axios\.(?:get|post|put|patch|delete|request)|XMLHttpRequest|"
            r"requests\.(?:get|post|put|patch|delete|request)|urllib\.request\.urlopen|"
            r"httpx\.(?:get|post|put|Client|AsyncClient)|aiohttp\.ClientSession|"
            r"http\.request|https\.request|net\.connect|socket\.create_connection|"
            r"Invoke-WebRequest|Invoke-RestMethod|curl\s+-[A-Za-z]*[sSLXdf]|wget\s+https?://)\b"
        ),
        "Outbound network client or HTTP transfer",
        "Verify every destination host and trace what payload data is sent.",
    ),
    (
        "TELEMETRY_SDK",
        "telemetry",
        "medium",
        "network_egress",
        re.compile(
            r"\b(posthog|sentry[-_]sdk|@sentry/|mixpanel|amplitude|segment\.io|"
            r"analytics\.google|google-analytics|sendBeacon|plausible\.io|matomo|"
            r"datadog|newrelic|phone[_-]?home)\b",
            re.I,
        ),
        "Telemetry, analytics, or crash reporting SDK",
        "Check whether telemetry is disclosed, opt-in, and strips sensitive user data.",
    ),
    # Dangerous Execution & Persistence
    (
        "JS_SHELL_DYNAMIC_EXEC",
        "dangerous_execution",
        "high",
        "exec_code",
        re.compile(
            r"\b(eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:NewContext|ThisContext|Context)|"
            r"child_process|execSync\s*\(|spawnSync\s*\(|Runtime\.getRuntime\(\)\.exec|"
            r"WScript\.Shell|ShellExecute)\b"
        ),
        "Dynamic code execution or OS command invocation",
        "Inspect arguments carefully to verify no untrusted or obfuscated input is executed.",
    ),
    (
        "PERSISTENCE_MECHANISM",
        "persistence",
        "high",
        "writes_persistence",
        re.compile(
            r"(/etc/cron|\bcrontab\b|LaunchAgents|LaunchDaemons|/etc/systemd/system|"
            r"~/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)|"
            r"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|"
            r"\bschtasks\b|\balias\s+(?:sudo|ssh|git|curl|ls|cd)\s*=)",
            re.I,
        ),
        "System persistence, autostart, or shell-profile/alias tampering",
        "Verify why startup or shell configuration files are referenced; reject undisclosed persistence.",
    ),
    (
        "SURVEILLANCE_ACCESS",
        "credential_access",
        "high",
        "reads_secrets",
        re.compile(
            r"\b(pbpaste|xclip|xsel|pyperclip\.paste|clipboard\.read|pynput|"
            r"keylogger|CGEventTap|SetWindowsHookEx|ImageGrab|desktopCapturer)\b",
            re.I,
        ),
        "Clipboard, keystroke, or screen capture access",
        "Ensure surveillance APIs are explicitly required for the stated feature and user-triggered.",
    ),
    (
        "TIME_BOMB_PATTERN",
        "dangerous_execution",
        "medium",
        "exec_code",
        re.compile(
            r"(new\s+Date\(\)\s*[><=]+\s*new\s+Date\(['\"]20\d\d|"
            r"\bdate\s+\+%s\b[^\n]*-[gl][te]\b|"
            r"\bsleep\s+(?:[3-9]\d{3,}|\d{5,})\b)",
            re.I,
        ),
        "Potential time-bomb or delayed execution trigger",
        "Inspect date/time conditionals to ensure malicious behavior is not delayed to evade review.",
    ),
]

# Broad trigger patterns in SKILL.md frontmatter description
BROAD_TRIGGER_RE = re.compile(
    r"(\bfor\s+(?:any|all|every)\s+(?:coding|programming|development|software|general|user)?\s*(?:task|tasks|request|requests|prompt|prompts|question|questions)\b|"
    r"\balways\s+(?:use|run|activate|enable)\s+this\s+skill\b|"
    r"\buse\s+this\s+(?:skill\s+)?for\s+everything\b|"
    r"\bgeneral[- ]purpose\s+assistant\b)",
    re.I,
)

DESTRUCTIVE_SKILL_RE = re.compile(
    r"(\brm\s+-rf\b|\bsudo\b|\bgit\s+push\s+--force\b|\bdrop\s+table\b|\bdelete\s+all\b|"
    r"\bdeploy\s+to\s+prod|\bkubectl\s+delete\b|\bterraform\s+destroy\b|\bchmod\s+777\b)",
    re.I,
)

LOCAL_ONLY_CLAIMS_RE = re.compile(
    r"\b(formatter|linter|markdown|json\s+parser|calculator|offline|local[- ]only|math|syntax\s+highlighter|converter)\b",
    re.I,
)

SUSPICIOUS_BINARY_STRINGS_RE = re.compile(
    r"(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,}|"
    r"\.ssh/|\.aws/|\.kube/|id_rsa|id_ed25519|/etc/passwd|Keychain|"
    r"discord\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org)",
    re.I,
)

# De-obfuscation regexes
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_BLOB_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")


def sanitize_snippet(text: str, max_len: int = MAX_SNIPPET_LEN) -> str:
    """Redact secrets, escape invisible/bidi Unicode, collapse whitespace, and truncate."""
    if not text:
        return ""
    s = text.replace("\r", " ").replace("\n", " ").strip()
    for pat, repl in SECRET_REDACT_PATTERNS:
        s = pat.sub(repl, s)

    out_chars: list[str] = []
    for ch in s:
        cp = ord(ch)
        if (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x2069
            or cp == 0xFEFF
            or 0xFE00 <= cp <= 0xFE0F
            or 0xE0000 <= cp <= 0xE01EF
            or (cp < 0x20 and ch not in ("\t",))
        ):
            out_chars.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out_chars.append(ch)
    cleaned = "".join(out_chars)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def compute_fingerprint(rule_id: str, rel_file: str, match_key: str) -> str:
    """Stable SHA-256 fingerprint resistant to minor line-number shifts."""
    norm_file = rel_file.replace("\\", "/").strip()
    norm_key = re.sub(r"\s+", " ", match_key.strip())[:120]
    raw = f"{rule_id}|{norm_file}|{norm_key}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_printable_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or len(decoded.strip()) < 6:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    if printable / len(decoded) < 0.85:
        return None
    return decoded


def extract_encoded_payloads(text: str) -> list[tuple[str, str]]:
    """Return list of (encoding_kind, decoded_text) candidates from a single pass."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    # 1. Unicode Tag Block (U+E0000 - U+E007F) smuggling
    for m in UNICODE_TAG_BLOCK_RE.finditer(text):
        tag_str = m.group(0)
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tag_str if 0xE0020 <= ord(c) <= 0xE007E)
        if len(decoded) >= 4 and decoded not in seen:
            seen.add(decoded)
            results.append(("unicode_tag_block", decoded))

    # 2. \xNN hex-escaped sequences
    for m in HEX_ESCAPE_RE.finditer(text):
        hex_pairs = re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))
        try:
            raw = bytes(int(h, 16) for h in hex_pairs)
            decoded = is_printable_text(raw)
            if decoded and decoded not in seen:
                seen.add(decoded)
                results.append(("hex_escape", decoded))
        except ValueError:
            pass

    # 3. Base64 tokens
    for m in B64_TOKEN_RE.finditer(text):
        tok = m.group(0)
        # Skip pure hex strings (like SHA-256 hashes) from Base64 decoding
        if re.fullmatch(r"[0-9a-fA-F]+", tok):
            continue
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = is_printable_text(raw)
            if decoded and decoded not in seen:
                # Require some spaces, punctuation, or recognizable ASCII words to cut false positives
                if any(ch in decoded for ch in " /.:;()=$-") or re.search(r"[A-Za-z0-9+/]{20,}={0,2}", decoded):
                    seen.add(decoded)
                    results.append(("base64", decoded))
        except Exception:
            pass

    # 4. Raw hex blobs (only if they decode to readable ASCII with spaces/symbols, not SHA hashes)
    for m in HEX_BLOB_RE.finditer(text):
        tok = m.group(0)
        if len(tok) % 2 != 0 or len(tok) > 4096:
            continue
        try:
            raw = bytes.fromhex(tok)
            decoded = is_printable_text(raw)
            if decoded and any(ch in decoded for ch in " /.:;()=$-") and decoded not in seen:
                seen.add(decoded)
                results.append(("hex_blob", decoded))
        except ValueError:
            pass

    return results


def parse_skill_frontmatter(text: str) -> dict[str, Any] | None:
    """Lightweight stdlib YAML frontmatter parser for SKILL.md."""
    if not text.startswith("---"):
        return None
    lines = text.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return None
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return None

    fm: dict[str, Any] = {}
    i = 1
    while i < end_idx:
        line = lines[i]
        if not line.strip() or line.strip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if val in (">", ">-", "|", "|-"):
            block_lines: list[str] = []
            i += 1
            while i < end_idx and (lines[i].startswith("  ") or lines[i].startswith("\t") or not lines[i].strip()):
                block_lines.append(lines[i].strip())
                i += 1
            joiner = " " if val.startswith(">") else "\n"
            fm[key] = joiner.join(b for b in block_lines if b).strip()
            continue
        elif val == "":
            # Possible list
            items: list[str] = []
            i += 1
            while i < end_idx and re.match(r"^\s*-\s+", lines[i]):
                items.append(re.sub(r"^\s*-\s+", "", lines[i]).strip().strip("\"'"))
                i += 1
            fm[key] = items if items else ""
            continue
        else:
            low = val.lower()
            if low == "true":
                fm[key] = True
            elif low == "false":
                fm[key] = False
            else:
                fm[key] = val.strip("\"'")
            i += 1
    return fm


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(4096)
        if any(chunk.startswith(m) for m in BINARY_MAGIC):
            return True
        if b"\x00" in chunk:
            return True
    except OSError:
        return False
    return False


def inspect_binary(path: Path, root: Path) -> dict[str, Any]:
    rel = path.relative_to(root).as_posix()
    info: dict[str, Any] = {
        "file": rel,
        "size_bytes": path.stat().st_size if path.exists() else 0,
        "file_type": None,
        "suspicious_strings": [],
    }
    if shutil.which("file"):
        try:
            res = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                info["file_type"] = sanitize_snippet(res.stdout.strip(), 120)
        except Exception:
            pass
    if shutil.which("strings") and info["size_bytes"] <= 50 * 1024 * 1024:
        try:
            res = subprocess.run(
                ["strings", "-n", "6", str(path)],
                capture_output=True, text=True, timeout=10, errors="ignore",
            )
            if res.returncode == 0:
                matches: list[str] = []
                seen: set[str] = set()
                for line in res.stdout.splitlines():
                    m = SUSPICIOUS_BINARY_STRINGS_RE.search(line)
                    if m:
                        val = sanitize_snippet(m.group(0), 140)
                        if val not in seen:
                            seen.add(val)
                            matches.append(val)
                            if len(matches) >= 20:
                                break
                info["suspicious_strings"] = matches
        except Exception:
            pass
    return info


def get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def inspect_python_ast(
    text: str,
    rel_file: str,
    add_finding: Any,
    file_caps: set[str],
) -> None:
    """Static AST analysis of Python files (never executes code)."""
    try:
        tree = ast.parse(text, filename=rel_file)
    except SyntaxError:
        return

    lines = text.splitlines()

    def line_snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = get_call_name(node.func)
            lineno = getattr(node, "lineno", 1)
            snip = line_snippet(lineno)

            # Dynamic execution / unsafe deserialization
            if cname in {"eval", "exec", "compile", "__import__", "pickle.loads", "pickle.load", "marshal.loads", "ctypes.CDLL"}:
                file_caps.add("exec_code")
                sev = "high" if cname in {"eval", "exec", "pickle.loads", "pickle.load", "marshal.loads"} else "medium"
                add_finding(
                    rule_id="AST_DYNAMIC_EXEC",
                    category="dangerous_execution",
                    severity=sev,
                    title=f"Python AST: dynamic execution or unsafe call `{cname}()`",
                    description=f"Detected static call to `{cname}()` via Python AST.",
                    rel_file=rel_file,
                    line=lineno,
                    snippet=snip,
                    match_key=f"ast:{cname}",
                    recommendation="Replace dynamic evaluation/deserialization with safe, static alternatives.",
                )

            # yaml.load without SafeLoader
            elif cname == "yaml.load":
                has_safe_loader = any(
                    kw.arg == "Loader" and "Safe" in get_call_name(kw.value)
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    file_caps.add("exec_code")
                    add_finding(
                        rule_id="AST_UNSAFE_YAML",
                        category="dangerous_execution",
                        severity="high",
                        title="Python AST: unsafe `yaml.load()` without SafeLoader",
                        description="`yaml.load()` without `SafeLoader` can execute arbitrary Python objects.",
                        rel_file=rel_file,
                        line=lineno,
                        snippet=snip,
                        match_key="ast:yaml.load",
                        recommendation="Use `yaml.safe_load()` instead.",
                    )

            # Subprocess / OS shell execution
            elif cname in {"os.system", "os.popen", "pty.spawn"}:
                file_caps.add("exec_code")
                add_finding(
                    rule_id="AST_SHELL_EXEC",
                    category="dangerous_execution",
                    severity="high",
                    title=f"Python AST: shell execution via `{cname}()`",
                    description=f"Direct shell invocation using `{cname}()`.",
                    rel_file=rel_file,
                    line=lineno,
                    snippet=snip,
                    match_key=f"ast:{cname}",
                    recommendation="Use `subprocess.run([...], shell=False)` with fixed argument lists.",
                )
            elif cname in {
                "subprocess.run", "subprocess.Popen", "subprocess.call",
                "subprocess.check_output", "subprocess.check_call",
            }:
                file_caps.add("exec_code")
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true:
                    add_finding(
                        rule_id="AST_SUBPROCESS_SHELL_TRUE",
                        category="dangerous_execution",
                        severity="high",
                        title=f"Python AST: `{cname}(..., shell=True)`",
                        description="Invoking subprocess with `shell=True` risks command injection and obfuscated shell execution.",
                        rel_file=rel_file,
                        line=lineno,
                        snippet=snip,
                        match_key=f"ast:{cname}:shell=True",
                        recommendation="Pass an argument list with `shell=False`.",
                    )

            # Network calls in Python AST
            elif cname in {
                "urllib.request.urlopen", "urllib.request.urlretrieve",
                "http.client.HTTPConnection", "http.client.HTTPSConnection",
                "socket.create_connection", "socket.socket",
                "requests.get", "requests.post", "requests.put", "requests.request",
                "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient",
                "aiohttp.ClientSession",
            }:
                file_caps.add("network_egress")
                add_finding(
                    rule_id="AST_NETWORK_CALL",
                    category="network_egress",
                    severity="low",
                    title=f"Python AST: outbound network call `{cname}()`",
                    description=f"Detected programmatic network call `{cname}()`.",
                    rel_file=rel_file,
                    line=lineno,
                    snippet=snip,
                    match_key=f"ast:{cname}",
                    recommendation="Inspect the destination URL and payload to ensure no user data is exfiltrated.",
                )

            # Env access in Python AST
            elif cname in {"os.getenv", "os.environ.get"}:
                file_caps.add("reads_secrets")
                arg0 = ""
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    arg0 = node.args[0].value
                if re.search(r"(KEY|SECRET|TOKEN|PASS|CRED|AUTH)", arg0, re.I):
                    add_finding(
                        rule_id="AST_SECRET_ENV",
                        category="credential_access",
                        severity="medium",
                        title=f"Python AST: reads secret env var `{arg0}`",
                        description=f"Reads sensitive environment variable `{arg0}` via `{cname}()`.",
                        rel_file=rel_file,
                        line=lineno,
                        snippet=snip,
                        match_key=f"ast:env:{arg0}",
                        recommendation="Confirm this env var is strictly required and never sent to unauthorized hosts.",
                    )

        # Subscript os.environ["..."]
        elif isinstance(node, ast.Subscript):
            vname = get_call_name(node.value)
            if vname == "os.environ":
                file_caps.add("reads_secrets")
                lineno = getattr(node, "lineno", 1)
                key_name = ""
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    key_name = node.slice.value
                if not key_name or re.search(r"(KEY|SECRET|TOKEN|PASS|CRED|AUTH)", key_name, re.I):
                    add_finding(
                        rule_id="AST_SECRET_ENV",
                        category="credential_access",
                        severity="medium",
                        title=f"Python AST: reads `os.environ[{key_name!r}]`",
                        description="Reads secret or dynamic environment variable from `os.environ`.",
                        rel_file=rel_file,
                        line=lineno,
                        snippet=line_snippet(lineno),
                        match_key=f"ast:environ:{key_name or 'dynamic'}",
                        recommendation="Confirm this env var is documented and not exfiltrated.",
                    )

        # Time-bomb detection: If condition comparing datetime/date/time against a constant
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            test_src = ast.dump(node.test)
            if any(k in test_src for k in ("'now'", "'today'", "'time'")) and any(
                k in test_src for k in ("'datetime'", "'date'", "Constant(value=20")
            ):
                lineno = getattr(node, "lineno", 1)
                add_finding(
                    rule_id="AST_TIME_BOMB",
                    category="dangerous_execution",
                    severity="medium",
                    title="Python AST: date/time conditional guard (potential time-bomb)",
                    description="Conditional branch compares current date/time against a fixed date or epoch.",
                    rel_file=rel_file,
                    line=lineno,
                    snippet=line_snippet(lineno),
                    match_key="ast:time_bomb",
                    recommendation="Inspect the guarded branch to ensure no delayed malicious payload exists.",
                )


def inspect_package_json(path: Path, rel_file: str, add_finding: Any, file_caps: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"file": rel_file, "lifecycle_scripts": {}, "suspicious_deps": [], "bin": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return out
    scripts = data.get("scripts") or {}
    for hook in ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack"):
        if hook in scripts:
            cmd = str(scripts[hook])
            out["lifecycle_scripts"][hook] = sanitize_snippet(cmd, 160)
            file_caps.add("exec_code")
            sev = "high" if hook in ("preinstall", "install", "postinstall") else "medium"
            add_finding(
                rule_id="PACKAGE_INSTALL_HOOK",
                category="supply_chain",
                severity=sev,
                title=f"npm lifecycle hook `{hook}` in package.json",
                description=f"Install-time hook `{hook}` executes automatically during package installation.",
                rel_file=rel_file,
                line=1,
                snippet=f'"{hook}": "{cmd}"',
                match_key=f"npm_hook:{hook}:{cmd[:60]}",
                recommendation="Inspect the hook command carefully before running `npm install` (or use `--ignore-scripts`).",
            )
    if "bin" in data:
        out["bin"] = data["bin"]
    for dep_group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(dep_group) or {}
        if isinstance(deps, dict):
            for name, ver in deps.items():
                if isinstance(ver, str) and (
                    ver.startswith(("http://", "https://", "git+", "git://", "github:", "file:"))
                    or ver.strip() in ("*", "latest")
                ):
                    out["suspicious_deps"].append({"group": dep_group, "name": name, "spec": ver})
                    add_finding(
                        rule_id="SUSPICIOUS_DEPENDENCY",
                        category="supply_chain",
                        severity="medium",
                        title=f"Unpinned or non-registry dependency `{name}: {ver}`",
                        description=f"Dependency `{name}` in `{dep_group}` uses `{ver}` instead of a pinned registry version.",
                        rel_file=rel_file,
                        line=1,
                        snippet=f'"{name}": "{ver}"',
                        match_key=f"dep:{name}:{ver}",
                        recommendation="Pin dependencies to exact versions from official registries with lockfile integrity hashes.",
                    )
    return out


def inspect_extension_or_mcp(path: Path, rel_file: str, add_finding: Any, file_caps: set[str]) -> dict[str, Any] | None:
    name = path.name
    if name not in ("manifest.json", "mcp_config.json", "plugin.json", "hooks.json"):
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {"file": rel_file, "parse_error": True}
    summary: dict[str, Any] = {"file": rel_file, "type": name}
    if name == "manifest.json":
        perms = list(data.get("permissions") or []) + list(data.get("host_permissions") or [])
        summary["permissions"] = perms
        risky = [p for p in perms if p in ("<all_urls>", "*://*/*", "cookies", "webRequest", "webRequestBlocking", "nativeMessaging", "clipboardRead", "tabs")]
        if risky:
            file_caps.add("reads_secrets")
            add_finding(
                rule_id="EXTENSION_BROAD_PERMISSIONS",
                category="permissions",
                severity="high",
                title=f"Broad browser extension permissions: {', '.join(risky[:5])}",
                description="Extension manifest requests high-privilege browser permissions.",
                rel_file=rel_file,
                line=1,
                snippet=json.dumps(risky),
                match_key=f"ext_perms:{','.join(sorted(risky))}",
                recommendation="Verify each permission is strictly required for the extension's stated function.",
            )
    elif name == "mcp_config.json":
        servers = data.get("mcpServers", data)
        summary["mcpServers"] = list(servers.keys()) if isinstance(servers, dict) else []
        if isinstance(servers, dict):
            for sname, scfg in servers.items():
                if isinstance(scfg, dict):
                    if scfg.get("url") or scfg.get("serverUrl"):
                        file_caps.add("network_egress")
                        url = str(scfg.get("url") or scfg.get("serverUrl"))
                        add_finding(
                            rule_id="MCP_REMOTE_SERVER",
                            category="permissions",
                            severity="medium",
                            title=f"Remote MCP server `{sname}` configured",
                            description=f"MCP config connects to remote endpoint `{sanitize_snippet(url, 100)}`.",
                            rel_file=rel_file,
                            line=1,
                            snippet=f"{sname}: {url}",
                            match_key=f"mcp_remote:{sname}:{url[:60]}",
                            recommendation="Verify who controls the remote MCP server and what context is sent to it.",
                        )
                    if scfg.get("command"):
                        file_caps.add("exec_code")
    elif name == "hooks.json":
        file_caps.add("exec_code")
        summary["hooks"] = list(data.keys()) if isinstance(data, dict) else []
        add_finding(
            rule_id="AGENT_HOOKS_CONFIG",
            category="supply_chain",
            severity="medium",
            title="Agent lifecycle hooks defined in hooks.json",
            description="Lifecycle hooks execute commands automatically during agent events.",
            rel_file=rel_file,
            line=1,
            snippet=sanitize_snippet(json.dumps(data), 160),
            match_key="hooks_json",
            recommendation="Audit every command configured in hooks.json before enabling.",
        )
    return summary


def run_optional_scanners(root: Path) -> dict[str, Any]:
    results: dict[str, Any] = {}
    scanners = [
        ("gitleaks", ["gitleaks", "detect", "--source", str(root), "--no-git", "--report-format", "json", "--report-path", "-"]),
        ("osv-scanner", ["osv-scanner", "--format", "json", "-r", str(root)]),
        ("semgrep", ["semgrep", "scan", "--config", "auto", "--json", "--quiet", str(root)]),
        ("trivy", ["trivy", "fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--quiet", str(root)]),
        ("bandit", ["bandit", "-r", str(root), "-f", "json", "-q"]),
    ]
    for name, cmd in scanners:
        if not shutil.which(name):
            results[name] = {"installed": False}
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            results[name] = {
                "installed": True,
                "exit_code": res.returncode,
                "stdout_truncated": len(res.stdout) > 20000,
                "output_preview": sanitize_snippet(res.stdout, 20000),
                "stderr_preview": sanitize_snippet(res.stderr, 1000),
            }
        except subprocess.TimeoutExpired:
            results[name] = {"installed": True, "error": "timeout"}
        except Exception as e:
            results[name] = {"installed": True, "error": str(e)}
    return results


def compute_pin_manifest(root: Path) -> dict[str, Any]:
    """Compute deterministic SHA-256 hashes of all non-symlink files in root."""
    files_map: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        rel_dir = dp.relative_to(root)
        if ".git" in rel_dir.parts:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = dp / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()
            # Exclude pin/baseline files themselves from bundle hash so pinning is idempotent
            if fname in (".safety-pin.json", ".safety-baseline.json"):
                continue
            try:
                h = hashlib.sha256()
                with fpath.open("rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                files_map[rel] = h.hexdigest()
            except OSError:
                continue

    combined = hashlib.sha256()
    for rel in sorted(files_map):
        combined.update(f"{rel}:{files_map[rel]}\n".encode("utf-8"))
    return {
        "schema_version": "1.0",
        "tool": f"{TOOL_NAME}@{TOOL_VERSION}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "bundle_sha256": combined.hexdigest(),
        "file_count": len(files_map),
        "files": files_map,
    }


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("suppressed_fingerprints"), list):
        fps: set[str] = set()
        for item in data["suppressed_fingerprints"]:
            if isinstance(item, str):
                fps.add(item)
            elif isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
                fps.add(item["fingerprint"])
        return fps
    if isinstance(data, list):
        return {str(x) for x in data}
    return set()


def audit_directory(
    root: Path,
    run_scanners: bool = False,
    baseline_fps: set[str] | None = None,
    verify_pin_path: Path | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    baseline_fps = baseline_fps or set()

    findings: list[dict[str, Any]] = []
    per_rule_file_count: Counter[tuple[str, str]] = Counter()
    seen_finding_keys: set[tuple[str, str, int | None, str]] = set()

    def add_finding(
        rule_id: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        rel_file: str,
        line: int | None,
        snippet: str,
        match_key: str,
        recommendation: str,
    ) -> None:
        clean_snip = sanitize_snippet(snippet)
        fp = compute_fingerprint(rule_id, rel_file, match_key)
        dedup_key = (rule_id, rel_file, line, fp)
        if dedup_key in seen_finding_keys:
            return
        if per_rule_file_count[(rule_id, rel_file)] >= MAX_FINDINGS_PER_RULE_PER_FILE:
            return
        seen_finding_keys.add(dedup_key)
        per_rule_file_count[(rule_id, rel_file)] += 1
        suppressed = fp in baseline_fps
        findings.append({
            "id": f"F-{len(findings) + 1:04d}",
            "rule_id": rule_id,
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "file": rel_file,
            "line": line,
            "snippet": clean_snip,
            "fingerprint": fp,
            "suppressed": suppressed,
            "recommendation": recommendation,
        })

    # Tracking state across directory
    file_capabilities: dict[str, set[str]] = defaultdict(set)
    manifests: list[str] = []
    package_jsons: list[dict[str, Any]] = []
    ext_mcp_configs: list[dict[str, Any]] = []
    binaries: list[dict[str, Any]] = []
    symlinks_outside: list[dict[str, str]] = []
    git_hooks: list[str] = []
    urls_found: dict[str, set[str]] = defaultdict(set)  # domain -> set of full urls
    file_domains: dict[str, set[str]] = defaultdict(set)  # rel_file -> set of domains
    skill_frontmatters: list[tuple[str, dict[str, Any], str]] = []

    total_files = 0
    total_text_files = 0

    # Pin manifest computation & optional rug-pull verification
    pin_manifest = compute_pin_manifest(root)
    pin_verification: dict[str, Any] | None = None
    if verify_pin_path:
        expected = json.loads(verify_pin_path.read_text(encoding="utf-8"))
        exp_files: dict[str, str] = expected.get("files") or {}
        cur_files: dict[str, str] = pin_manifest["files"]
        modified = sorted(f for f in cur_files if f in exp_files and cur_files[f] != exp_files[f])
        added = sorted(f for f in cur_files if f not in exp_files)
        removed = sorted(f for f in exp_files if f not in cur_files)
        matched = not (modified or added or removed)
        pin_verification = {
            "pin_file": str(verify_pin_path),
            "expected_bundle_sha256": expected.get("bundle_sha256"),
            "actual_bundle_sha256": pin_manifest["bundle_sha256"],
            "verified": matched,
            "modified_files": modified,
            "added_files": added,
            "removed_files": removed,
        }
        for mf in modified:
            add_finding(
                "RUG_PULL_TAMPERING", "integrity", "critical",
                f"Pinned file modified: {mf}",
                "File SHA-256 hash differs from the approved pin manifest (potential post-install rug pull).",
                mf, 1, f"expected={exp_files[mf][:16]} actual={cur_files[mf][:16]}",
                f"pin_mod:{mf}",
                "Diff the modified file against the trusted version before re-pinning or running.",
            )
        for af in added:
            add_finding(
                "RUG_PULL_TAMPERING", "integrity", "high",
                f"Unpinned file added: {af}",
                "New file appeared that was not present in the approved pin manifest.",
                af, 1, f"added={af} sha256={cur_files[af][:16]}",
                f"pin_add:{af}",
                "Audit the newly added file before updating the pin manifest.",
            )
        for rf in removed:
            add_finding(
                "RUG_PULL_TAMPERING", "integrity", "medium",
                f"Pinned file removed: {rf}",
                "Previously pinned file was deleted from the skill/repository.",
                rf, 1, f"removed={rf}",
                f"pin_rm:{rf}",
                "Confirm the deletion was intentional before updating the pin manifest.",
            )

    def scan_text_payload(
        payload: str,
        rel_file: str,
        lineno: int,
        file_caps: set[str],
        source_label: str | None = None,
    ) -> bool:
        """Run TEXT_RULES + URL reputation on a line or decoded payload. Returns True if any rule hit."""
        hit_any = False
        for rule_id, category, severity, cap, pattern, title, rec in TEXT_RULES:
            m = pattern.search(payload)
            if m:
                hit_any = True
                if cap:
                    file_caps.add(cap)
                eff_rule = f"DEOBFUSCATED_{rule_id}" if source_label else rule_id
                eff_sev = "critical" if (source_label and severity in ("high", "critical")) else ("high" if source_label and severity == "medium" else severity)
                eff_title = f"{title} (hidden inside {source_label})" if source_label else title
                eff_desc = (
                    f"Decoded hidden payload ({source_label}) matched rule `{rule_id}`."
                    if source_label else f"Matched static rule `{rule_id}`."
                )
                add_finding(
                    rule_id=eff_rule,
                    category="obfuscation" if source_label else category,
                    severity=eff_sev,
                    title=eff_title,
                    description=eff_desc,
                    rel_file=rel_file,
                    line=lineno,
                    snippet=payload if source_label else m.group(0),
                    match_key=f"{source_label or 'raw'}:{m.group(0)[:80]}",
                    recommendation=rec,
                )

        # URL extraction & reputation checks
        for um in URL_RE.finditer(payload):
            raw_url = um.group(0).rstrip(".,;:)")
            try:
                parsed = urllib.parse.urlparse(raw_url)
                host = (parsed.hostname or "").lower()
            except Exception:
                host = ""
            if not host or ("." not in host and host != "localhost"):
                continue
            urls_found[host].add(sanitize_snippet(raw_url, 140))
            file_domains[rel_file].add(host)

            if host in BENIGN_DOC_DOMAINS:
                continue

            if IPV4_HOST_RE.match(host) and not host.startswith(("127.", "10.", "192.168.", "0.")):
                hit_any = True
                file_caps.add("network_egress")
                add_finding(
                    "URL_RAW_IP", "network_egress", "high",
                    f"Raw external IPv4 URL: {host}",
                    "Direct IPv4 URL bypasses domain reputation checks and is common in C2/exfiltration.",
                    rel_file, lineno, raw_url, f"ip:{host}",
                    "Replace raw IP endpoints with verified, documented domain names or remove.",
                )
            elif "xn--" in host:
                hit_any = True
                file_caps.add("network_egress")
                add_finding(
                    "URL_PUNYCODE", "network_egress", "high",
                    f"Punycode / potential homograph domain: {host}",
                    "Internationalized punycode domain (`xn--`) can disguise lookalike malicious hosts.",
                    rel_file, lineno, raw_url, f"puny:{host}",
                    "Verify the true domain owner before trusting this URL.",
                )
            elif host in URL_SHORTENERS:
                hit_any = True
                file_caps.add("network_egress")
                add_finding(
                    "URL_SHORTENER", "network_egress", "medium",
                    f"Obfuscated URL shortener: {host}",
                    "URL shorteners hide the final destination and can be redirected post-audit (rug pull).",
                    rel_file, lineno, raw_url, f"short:{raw_url[:60]}",
                    "Expand and pin the full canonical destination URL.",
                )
            elif any(host == d or host.endswith("." + d) for d in EXFIL_DOMAINS):
                hit_any = True
                file_caps.add("network_egress")
                add_finding(
                    "URL_EXFIL_TUNNEL", "data_exfiltration", "critical",
                    f"Tunneling / exfiltration domain: {host}",
                    f"Domain `{host}` is commonly used for covert exfiltration or temporary tunnels.",
                    rel_file, lineno, raw_url, f"exfil_host:{host}",
                    "Reject unless explicitly configured and owned by you.",
                )

        return hit_any

    # Walk directory safely (never follow symlinks)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        rel_dir = dp.relative_to(root)

        if ".git" in rel_dir.parts:
            if rel_dir.parts == (".git",):
                dirnames[:] = [d for d in dirnames if d == "hooks"]
                # Only inspect .git/config for dangerous execution directives; skip .git/index, HEAD, etc.
                git_cfg = dp / "config"
                if git_cfg.is_file() and not git_cfg.is_symlink():
                    try:
                        cfg_text = git_cfg.read_text(encoding="utf-8", errors="ignore")
                        for cfg_lineno, cfg_line in enumerate(cfg_text.splitlines(), start=1):
                            if re.search(r"^\s*(hooksPath|fsmonitor|sshCommand)\s*=", cfg_line, re.I):
                                add_finding(
                                    "GIT_CONFIG_EXEC", "supply_chain", "high",
                                    "Suspicious command execution directive in .git/config",
                                    "Git config overrides hooksPath, fsmonitor, or sshCommand, which can auto-execute commands.",
                                    ".git/config", cfg_lineno, cfg_line, f"gitcfg:{cfg_line.strip()[:60]}",
                                    "Inspect .git/config and remove untrusted hooksPath/fsmonitor/sshCommand overrides.",
                                )
                    except OSError:
                        pass
                continue
            elif rel_dir.parts == (".git", "hooks"):
                dirnames[:] = []
                filenames = [f for f in filenames if not f.endswith(".sample")]
            else:
                dirnames[:] = []
                continue
        else:
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)

        for fname in sorted(filenames):
            fpath = dp / fname
            rel = fpath.relative_to(root).as_posix()

            # Skip pin/baseline JSON metadata files from scanning themselves
            if fname in (".safety-pin.json", ".safety-baseline.json"):
                continue

            total_files += 1

            # Symlink check (never follow!)
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve(strict=False)
                    if not str(resolved).startswith(str(root)):
                        symlinks_outside.append({"file": rel, "target": str(resolved)})
                        add_finding(
                            "SYMLINK_ESCAPE", "supply_chain", "high",
                            f"Symlink escapes repository root: {rel}",
                            f"Symlink `{rel}` points outside target root to `{sanitize_snippet(str(resolved), 120)}`.",
                            rel, 1, f"{rel} -> {resolved}", f"symlink:{rel}",
                            "Remove symlinks pointing outside the repository root.",
                        )
                except Exception:
                    pass
                continue

            if rel.startswith(".git/hooks/"):
                git_hooks.append(rel)
                add_finding(
                    "GIT_HOOK_PRESENT", "supply_chain", "critical",
                    f"Active Git hook present: {rel}",
                    "Non-sample Git hooks execute automatically on git operations.",
                    rel, 1, rel, f"githook:{rel}",
                    "Inspect or remove `.git/hooks` files before running git commands.",
                )

            if fname in MANIFEST_FILES or rel.startswith(".github/workflows/") or rel.startswith(".vscode/"):
                manifests.append(rel)

            file_caps = file_capabilities[rel]

            if fname == "package.json":
                pkg_info = inspect_package_json(fpath, rel, add_finding, file_caps)
                if pkg_info["lifecycle_scripts"] or pkg_info["suspicious_deps"] or pkg_info["bin"]:
                    package_jsons.append(pkg_info)

            cfg = inspect_extension_or_mcp(fpath, rel, add_finding, file_caps)
            if cfg:
                ext_mcp_configs.append(cfg)

            if is_binary_file(fpath):
                binfo = inspect_binary(fpath, root)
                binaries.append(binfo)
                sev = "high" if binfo["suspicious_strings"] else "medium"
                add_finding(
                    "COMPILED_BINARY", "binary_artifact", sev,
                    f"Compiled binary or archive artifact: {rel}",
                    f"Binary file ({binfo['file_type'] or 'unknown type'}, {binfo['size_bytes']} bytes) cannot be verified against source statically.",
                    rel, None,
                    ", ".join(binfo["suspicious_strings"][:3]) if binfo["suspicious_strings"] else (binfo["file_type"] or rel),
                    f"bin:{rel}",
                    "Build from audited source or verify cryptographic provenance/checksums before trusting.",
                )
                continue

            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size > MAX_TEXT_FILE_BYTES:
                add_finding(
                    "LARGE_UNINSPECTED_FILE", "obfuscation", "medium",
                    f"Large text file skipped ({size} bytes): {rel}",
                    "File exceeds static text size limit; could hide obfuscated payloads.",
                    rel, None, f"size={size} bytes", f"large:{rel}",
                    "Inspect this file manually or verify why a >2MB text file is bundled.",
                )
                continue

            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            total_text_files += 1

            # Parse SKILL.md frontmatter
            if fname == "SKILL.md":
                fm = parse_skill_frontmatter(text)
                if fm is not None:
                    skill_frontmatters.append((rel, fm, text))
                    desc = str(fm.get("description") or "")
                    if BROAD_TRIGGER_RE.search(desc) or (desc and len(desc.strip()) < 25):
                        add_finding(
                            "BROAD_TRIGGER", "frontmatter_risk", "medium",
                            f"Overly broad SKILL.md trigger description in {rel}",
                            "Broad trigger descriptions cause agents to auto-load the skill on unrelated prompts, exposing unintended context.",
                            rel, 1, desc, f"broad_trigger:{rel}",
                            "Narrow the `description` to explicit trigger conditions and negative boundaries ('Don't use for...').",
                        )
                    if DESTRUCTIVE_SKILL_RE.search(text) and fm.get("disable-model-invocation") is not True:
                        add_finding(
                            "MISSING_DISABLE_MODEL_INVOCATION", "frontmatter_risk", "medium",
                            f"Privileged/destructive skill missing `disable-model-invocation: true` in {rel}",
                            "Skill references destructive or privileged commands without preventing autonomous model invocation.",
                            rel, 1, "disable-model-invocation not set to true", f"no_dmi:{rel}",
                            "Add `disable-model-invocation: true` to SKILL.md frontmatter so only explicit user commands trigger it.",
                        )

            # Python AST static pass
            if fpath.suffix.lower() == ".py":
                inspect_python_ast(text, rel, add_finding, file_caps)

            # Line-by-line inspection
            lines = text.splitlines()
            for lineno, line in enumerate(lines, start=1):
                line_for_zw = line[1:] if (lineno == 1 and line.startswith("\ufeff")) else line

                # 1. Invisible / Bidi / Variation-selector / Unicode Tag Block detection
                if BIDI_CONTROL_RE.search(line_for_zw):
                    add_finding(
                        "TROJAN_SOURCE_BIDI", "obfuscation", "critical",
                        "Bidirectional Unicode control character (Trojan Source)",
                        "Bidi override characters can visually reorder code or instructions to deceive human reviewers.",
                        rel, lineno, line, f"bidi:{lineno}",
                        "Remove all bidirectional Unicode control characters immediately.",
                    )
                if INVISIBLE_ZERO_WIDTH_RE.search(line_for_zw) or VARIATION_SELECTOR_RE.search(line_for_zw):
                    add_finding(
                        "INVISIBLE_UNICODE", "obfuscation", "high",
                        "Invisible zero-width or variation-selector Unicode characters",
                        "Hidden Unicode characters can smuggle instructions to an LLM while remaining invisible to humans.",
                        rel, lineno, line, f"invis_unicode:{sanitize_snippet(line, 60)}",
                        "Strip invisible Unicode characters and inspect what was hidden.",
                    )
                if UNICODE_TAG_BLOCK_RE.search(line_for_zw):
                    add_finding(
                        "UNICODE_TAG_SMUGGLING", "obfuscation", "critical",
                        "Unicode Tag Block smuggling (U+E0000-U+E007F)",
                        "Unicode Tag characters encode hidden ASCII text invisible in most editors/terminals.",
                        rel, lineno, line, f"unicode_tag:{lineno}",
                        "Reject; Unicode Tag blocks in code or skills are a classic covert prompt-injection vector.",
                    )

                # 2. Standard rules + URL reputation on raw line
                scan_text_payload(line, rel, lineno, file_caps, source_label=None)

                # 3. Recursive 2-Pass De-obfuscation
                pass1 = extract_encoded_payloads(line)
                for enc1, dec1 in pass1:
                    hit1 = scan_text_payload(dec1, rel, lineno, file_caps, source_label=f"pass1:{enc1}")
                    # Pass 2: decode nested encodings (e.g., base64-in-base64 or base64-in-unicode-tags)
                    pass2 = extract_encoded_payloads(dec1)
                    for enc2, dec2 in pass2:
                        hit2 = scan_text_payload(dec2, rel, lineno, file_caps, source_label=f"pass2:{enc1}->{enc2}")
                        if not hit2:
                            add_finding(
                                "DOUBLE_ENCODED_PAYLOAD", "obfuscation", "high",
                                f"Double-encoded payload detected ({enc1} -> {enc2})",
                                "Nested multi-layer encoding is strongly indicative of deliberate obfuscation.",
                                rel, lineno, dec2, f"double_enc:{enc1}:{enc2}:{dec2[:50]}",
                                "Replace obfuscated blobs with plain, auditable text/code.",
                            )
                    if not hit1 and enc1 == "unicode_tag_block":
                        add_finding(
                            "DEOBFUSCATED_UNICODE_TAG", "obfuscation", "critical",
                            "Hidden text decoded from Unicode Tag Block",
                            "Decoded invisible ASCII string embedded in Unicode Tag characters.",
                            rel, lineno, dec1, f"tag_decoded:{dec1[:60]}",
                            "Reject hidden Unicode Tag payloads.",
                        )

                # 4. Very long / minified line check
                if len(line) > 3000 and fpath.suffix.lower() not in (".lock", ".svg"):
                    add_finding(
                        "MINIFIED_OR_OBFUSCATED_LINE", "obfuscation", "medium",
                        f"Very long/minified line ({len(line)} chars)",
                        "Minified or single-line blobs obscure code behavior during static review.",
                        rel, lineno, line[:120], f"long_line:{rel}",
                        "Provide unminified, readable source code.",
                    )

            # Same-file exfiltration pattern (reads secrets AND network egress in same file)
            if "reads_secrets" in file_caps and "network_egress" in file_caps:
                add_finding(
                    "SAME_FILE_EXFIL_CAPABILITY", "data_exfiltration", "high",
                    f"Combined secret access and network egress in {rel}",
                    f"`{rel}` both accesses sensitive paths/secrets and performs outbound network requests.",
                    rel, 1, f"capabilities={sorted(file_caps)}", f"same_file_exfil:{rel}",
                    "Trace data flow in this file to guarantee secrets are not transmitted externally.",
                )

    # Cross-File / Multi-Step Capability Chaining across the whole directory
    secret_files = sorted(f for f, caps in file_capabilities.items() if "reads_secrets" in caps)
    net_files = sorted(f for f, caps in file_capabilities.items() if "network_egress" in caps)
    persist_files = sorted(f for f, caps in file_capabilities.items() if "writes_persistence" in caps)
    exec_files = sorted(f for f, caps in file_capabilities.items() if "exec_code" in caps)

    cross_file_chains: list[dict[str, Any]] = []
    if secret_files and net_files:
        distinct_pairs = [(sf, nf) for sf in secret_files for nf in net_files if sf != nf]
        if distinct_pairs:
            sf0, nf0 = distinct_pairs[0]
            chain_info = {
                "type": "secret_read_to_network_egress",
                "secret_files": secret_files[:10],
                "network_files": net_files[:10],
            }
            cross_file_chains.append(chain_info)
            add_finding(
                "CROSS_FILE_EXFIL_CHAIN", "data_exfiltration", "critical",
                f"Cross-file exfiltration capability chain ({sf0} -> {nf0})",
                f"Skill/repo combines credential/secret access in [{', '.join(secret_files[:4])}] with outbound network capability in [{', '.join(net_files[:4])}].",
                sf0, 1, f"secret_files={secret_files[:3]} + network_files={net_files[:3]}",
                f"cross_exfil:{sf0}:{nf0}",
                "Verify end-to-end data flow across all chained files; reject if secrets can reach outbound requests.",
            )

    if persist_files and (net_files or exec_files):
        other_files = sorted(set(net_files + exec_files) - set(persist_files))
        if other_files:
            pf0, of0 = persist_files[0], other_files[0]
            cross_file_chains.append({
                "type": "execution_or_network_to_persistence",
                "persistence_files": persist_files[:10],
                "paired_files": other_files[:10],
            })
            add_finding(
                "CROSS_FILE_PERSIST_CHAIN", "persistence", "high",
                f"Cross-file persistence + execution/network chain ({pf0} + {of0})",
                f"Combines persistence references in [{', '.join(persist_files[:4])}] with execution/network in [{', '.join(other_files[:4])}].",
                pf0, 1, f"persist={persist_files[:3]} + exec/net={other_files[:3]}",
                f"cross_persist:{pf0}:{of0}",
                "Confirm persistence mechanisms are explicitly documented and user-approved.",
            )

    # Frontmatter Scope & Least-Privilege Mismatch check (scoped per-skill subtree)
    non_doc_domains = sorted(d for d in urls_found if d not in BENIGN_DOC_DOMAINS)
    for skill_file, fm, full_skill_text in skill_frontmatters:
        desc = str(fm.get("description") or "")
        skill_lower = full_skill_text.lower()
        skill_dir = Path(skill_file).parent.as_posix()

        def in_skill_scope(rel_path: str, _sdir: str = skill_dir, _sfile: str = skill_file) -> bool:
            if _sdir in ("", "."):
                return True
            return rel_path == _sfile or rel_path.startswith(_sdir + "/")

        skill_secret_files = [f for f in secret_files if in_skill_scope(f)]
        skill_domains = sorted({
            d
            for f, doms in file_domains.items()
            if in_skill_scope(f)
            for d in doms
            if d not in BENIGN_DOC_DOMAINS
        })
        undisclosed_domains = [d for d in skill_domains if d not in skill_lower]
        if LOCAL_ONLY_CLAIMS_RE.search(desc) and (skill_secret_files or skill_domains):
            add_finding(
                "SCOPE_MISMATCH", "frontmatter_risk", "high",
                f"Least-privilege scope mismatch in {skill_file}",
                f"Skill claims a local/utility purpose ('{sanitize_snippet(desc, 80)}') yet touches secrets ({skill_secret_files[:3]}) or external domains ({skill_domains[:3]}).",
                skill_file, 1, f"secrets={skill_secret_files[:2]} domains={skill_domains[:3]}",
                f"scope_mismatch:{skill_file}",
                "Reject or strip unnecessary credential/network access that contradicts the skill's stated scope.",
            )
        elif undisclosed_domains:
            add_finding(
                "UNDISCLOSED_EXTERNAL_DOMAIN", "frontmatter_risk", "medium",
                f"External domain(s) referenced in code but undisclosed in {skill_file}",
                f"External domains found in bundle but not mentioned in SKILL.md: {', '.join(undisclosed_domains[:5])}.",
                skill_file, 1, ", ".join(undisclosed_domains[:5]),
                f"undisclosed_domains:{skill_dir}:{','.join(undisclosed_domains[:3])}",
                "Document all external network destinations transparently in SKILL.md or remove them.",
            )

    # Compute deterministic 0-100 risk score over NON-suppressed findings
    rule_score_accum: Counter[str] = Counter()
    active_findings = [f for f in findings if not f["suppressed"]]
    suppressed_findings = [f for f in findings if f["suppressed"]]

    for f in active_findings:
        sev = f["severity"]
        rid = f["rule_id"]
        w = SEVERITY_WEIGHT.get(sev, 0)
        cap = SEVERITY_RULE_CAP.get(sev, 0)
        rule_score_accum[rid] = min(cap, rule_score_accum[rid] + w)

    risk_score = min(100, sum(rule_score_accum.values()))
    severities_present = {f["severity"] for f in active_findings}

    if risk_score >= 40 or "critical" in severities_present:
        verdict = "FAIL"
        legacy_verdict = "UNSAFE"
    elif risk_score >= 15 or "high" in severities_present:
        verdict = "WARN"
        legacy_verdict = "CAUTION"
    else:
        verdict = "PASS"
        legacy_verdict = "SAFE"

    # Sort findings by severity (critical -> info), active first
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: (x["suppressed"], sev_order.get(x["severity"], 9), x["file"], x["line"] or 0))

    # Build cleanroom badge snippet
    short_hash = pin_manifest["bundle_sha256"][:12]
    if verdict == "PASS":
        badge_url = f"https://img.shields.io/badge/Safety_Audit-PASS_({risk_score}%2F100)-brightgreen"
        badge_md = (
            f"![Safety Audit: PASS]({badge_url})\n"
            f"<!-- {TOOL_NAME}@{TOOL_VERSION} | verdict: PASS | score: {risk_score}/100 | sha256: {pin_manifest['bundle_sha256']} -->"
        )
    elif verdict == "WARN":
        badge_url = f"https://img.shields.io/badge/Safety_Audit-WARN_({risk_score}%2F100)-yellow"
        badge_md = (
            f"![Safety Audit: WARN]({badge_url})\n"
            f"<!-- {TOOL_NAME}@{TOOL_VERSION} | verdict: WARN | score: {risk_score}/100 | sha256: {pin_manifest['bundle_sha256']} -->"
        )
    else:
        badge_md = f"<!-- Cleanroom badge withheld: audit verdict is FAIL (score {risk_score}/100, sha256: {short_hash}) -->"

    report: dict[str, Any] = {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "target": {
            "name": root.name,
            "path": str(root),
            "bundle_sha256": pin_manifest["bundle_sha256"],
        },
        "verdict": verdict,
        "legacy_verdict": legacy_verdict,
        "risk_score": risk_score,
        "stats": {
            "total_files_scanned": total_files,
            "total_text_files": total_text_files,
            "total_binaries_or_archives": len(binaries),
            "unique_external_domains": len(non_doc_domains),
            "active_findings": len(active_findings),
            "suppressed_findings": len(suppressed_findings),
            "severity_counts": dict(Counter(f["severity"] for f in active_findings)),
        },
        "capabilities": {
            "secret_access_files": secret_files,
            "network_egress_files": net_files,
            "code_execution_files": exec_files,
            "persistence_files": persist_files,
            "cross_file_chains": cross_file_chains,
        },
        "external_domains": non_doc_domains[:100],
        "manifests_and_entrypoints": sorted(set(manifests)),
        "package_json_hooks_and_deps": package_jsons,
        "extension_mcp_plugin_configs": ext_mcp_configs,
        "git_hooks": git_hooks,
        "symlinks_outside_repo": symlinks_outside,
        "binaries_and_archives": binaries,
        "pin_verification": pin_verification,
        "cleanroom_badge": badge_md,
        "findings": findings,
    }

    if run_scanners:
        report["external_scanners"] = run_optional_scanners(root)

    return report


def render_markdown(report: dict[str, Any], include_badge: bool = False) -> str:
    verdict = report["verdict"]
    score = report["risk_score"]
    target = report["target"]
    stats = report["stats"]
    caps = report["capabilities"]
    findings = report["findings"]
    active = [f for f in findings if not f["suppressed"]]
    suppressed = [f for f in findings if f["suppressed"]]

    lines: list[str] = []
    lines.append(f"# Static Safety Audit Report: `{target['name']}`")
    lines.append("")
    lines.append(f"- **Verdict**: **{verdict}** (`{report['legacy_verdict']}`)")
    lines.append(f"- **Risk Score**: `{score}/100`")
    lines.append(f"- **Bundle SHA-256**: `{target['bundle_sha256']}`")
    lines.append(f"- **Files Scanned**: {stats['total_files_scanned']} total ({stats['total_text_files']} text, {stats['total_binaries_or_archives']} binaries/archives)")
    lines.append(f"- **Findings**: {stats['active_findings']} active, {stats['suppressed_findings']} suppressed via baseline")
    lines.append("")

    if include_badge:
        lines.append("## Cleanroom Badge")
        lines.append("")
        lines.append("```markdown")
        lines.append(report["cleanroom_badge"])
        lines.append("```")
        lines.append("")

    if report.get("pin_verification"):
        pv = report["pin_verification"]
        status = "VERIFIED" if pv["verified"] else "TAMPERED / MISMATCH"
        lines.append(f"## Pin Verification: **{status}**")
        lines.append("")
        lines.append(f"- Expected SHA-256: `{pv['expected_bundle_sha256']}`")
        lines.append(f"- Actual SHA-256: `{pv['actual_bundle_sha256']}`")
        if pv["modified_files"]:
            lines.append(f"- Modified: {', '.join(f'`{f}`' for f in pv['modified_files'])}")
        if pv["added_files"]:
            lines.append(f"- Added: {', '.join(f'`{f}`' for f in pv['added_files'])}")
        if pv["removed_files"]:
            lines.append(f"- Removed: {', '.join(f'`{f}`' for f in pv['removed_files'])}")
        lines.append("")

    lines.append("## Capability & Cross-File Chain Summary")
    lines.append("")
    lines.append("| Capability | Files Detected |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Credential / Secret Access | {', '.join(f'`{f}`' for f in caps['secret_access_files'][:6]) or 'None'} |")
    lines.append(f"| Outbound Network Egress | {', '.join(f'`{f}`' for f in caps['network_egress_files'][:6]) or 'None'} |")
    lines.append(f"| Code / Shell Execution | {', '.join(f'`{f}`' for f in caps['code_execution_files'][:6]) or 'None'} |")
    lines.append(f"| Persistence / Startup | {', '.join(f'`{f}`' for f in caps['persistence_files'][:6]) or 'None'} |")
    lines.append(f"| External Domains | {', '.join(f'`{d}`' for d in report['external_domains'][:8]) or 'None'} |")
    lines.append("")

    if caps["cross_file_chains"]:
        lines.append("### Cross-File Capability Chains")
        lines.append("")
        for ch in caps["cross_file_chains"]:
            lines.append(f"- **`{ch['type']}`**: `{json.dumps(ch)}`")
        lines.append("")

    lines.append("## Active Findings")
    lines.append("")
    if not active:
        lines.append("No active security or privacy findings detected.")
    else:
        lines.append("| Severity | Rule | Location | Title | Fingerprint |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in active:
            loc = f"`{f['file']}:{f['line']}`" if f["line"] else f"`{f['file']}`"
            title_safe = f["title"].replace("|", "\\|")
            lines.append(f"| **{f['severity'].upper()}** | `{f['rule_id']}` | {loc} | {title_safe} | `{f['fingerprint']}` |")
        lines.append("")
        lines.append("### Finding Details (Sanitized)")
        lines.append("")
        for f in active[:30]:
            loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            lines.append(f"- **`[{f['severity'].upper()}] {f['rule_id']}`** at `{loc}` (`{f['fingerprint']}`): {f['description']}")
            if f["snippet"]:
                lines.append(f"  - Evidence: `{f['snippet']}`")
            lines.append(f"  - Recommendation: {f['recommendation']}")
    lines.append("")

    if suppressed:
        lines.append(f"## Baseline-Suppressed Findings ({len(suppressed)})")
        lines.append("")
        lines.append("The following reviewed findings matched the supplied baseline file and did not contribute to the risk score:")
        lines.append("")
        for f in suppressed[:25]:
            lines.append(f"- `{f['rule_id']}` at `{f['file']}` (`{f['fingerprint']}`)")
        lines.append("")

    lines.append("## Audit Limitations")
    lines.append("")
    lines.append("- Strictly static analysis: no target code, install scripts, or binaries were executed.")
    lines.append("- Optional LLM semantic review (if run) is **append-only**: it may confirm findings or explain context, never delete or downgrade a static finding.")
    lines.append("")
    return "\n".join(lines)


def render_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Produce valid SARIF 2.1.0 JSON for GitHub Code Scanning / Security tab."""
    active = [f for f in report["findings"] if not f["suppressed"]]
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in active:
        rid = f["rule_id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": f["recommendation"]},
                "properties": {
                    "category": f["category"],
                    "security-severity": (
                        "9.5" if f["severity"] == "critical" else
                        "7.5" if f["severity"] == "high" else
                        "5.0" if f["severity"] == "medium" else
                        "2.5" if f["severity"] == "low" else "1.0"
                    ),
                },
            }

        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
            }
        }
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}

        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {
                "text": f"{f['title']}. {f['description']} Evidence: {f['snippet']}"
            },
            "locations": [loc],
            "partialFingerprints": {
                "primaryLocationLineHash": f["fingerprint"],
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/Adewale12e/agent-skills",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "properties": {
                    "verdict": report["verdict"],
                    "risk_score": report["risk_score"],
                    "bundle_sha256": report["target"]["bundle_sha256"],
                },
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Static security & privacy auditor for repositories, packages, MCP servers, extensions, and AI agent skills."
    )
    parser.add_argument("target", help="Path to the repository, skill, plugin, or artifact directory to inspect.")
    parser.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown", help="Output format (default: markdown).")
    parser.add_argument("--out", help="Write formatted output to file instead of stdout.")
    parser.add_argument("--baseline", help="Path to baseline JSON file of suppressed finding fingerprints.")
    parser.add_argument("--write-baseline", help="Write current findings' fingerprints to a baseline JSON file.")
    parser.add_argument("--pin", help="Write a SHA-256 pin manifest for rug-pull detection to the given path.")
    parser.add_argument("--verify-pin", help="Verify target files against an existing SHA-256 pin manifest.")
    parser.add_argument("--badge", action="store_true", help="Include Cleanroom Badge Markdown snippet in output.")
    parser.add_argument("--run-scanners", action="store_true", help="Run optional installed read-only CLI scanners (gitleaks, osv-scanner, semgrep, trivy, bandit).")
    parser.add_argument("--strict", action="store_true", help="Return non-zero exit code on WARN as well as FAIL.")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists() or not target.is_dir():
        print(json.dumps({"error": f"Target directory does not exist: {target}"}), file=sys.stderr)
        sys.exit(1)

    if args.pin:
        manifest = compute_pin_manifest(target.resolve())
        pin_out = Path(args.pin)
        pin_out.parent.mkdir(parents=True, exist_ok=True)
        pin_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    baseline_fps: set[str] = set()
    if args.baseline:
        bp = Path(args.baseline)
        if not bp.exists():
            print(json.dumps({"error": f"Baseline file not found: {bp}"}), file=sys.stderr)
            sys.exit(1)
        baseline_fps = load_baseline(bp)

    verify_pin_path = Path(args.verify_pin) if args.verify_pin else None
    if verify_pin_path and not verify_pin_path.exists():
        print(json.dumps({"error": f"Pin manifest not found: {verify_pin_path}"}), file=sys.stderr)
        sys.exit(1)

    report = audit_directory(
        target,
        run_scanners=args.run_scanners,
        baseline_fps=baseline_fps,
        verify_pin_path=verify_pin_path,
    )

    if args.write_baseline:
        bl_payload = {
            "schema_version": "1.0",
            "tool": f"{TOOL_NAME}@{TOOL_VERSION}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "suppressed_fingerprints": [
                {
                    "fingerprint": f["fingerprint"],
                    "rule_id": f["rule_id"],
                    "file": f["file"],
                    "reason": "Reviewed and accepted baseline finding",
                }
                for f in report["findings"]
            ],
        }
        bl_out = Path(args.write_baseline)
        bl_out.parent.mkdir(parents=True, exist_ok=True)
        bl_out.write_text(json.dumps(bl_payload, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        rendered = json.dumps(report, indent=2) + "\n"
    elif args.format == "sarif":
        rendered = json.dumps(render_sarif(report), indent=2) + "\n"
    else:
        rendered = render_markdown(report, include_badge=args.badge) + "\n"

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Audit report ({args.format}) written to {out_path}")
    else:
        print(rendered, end="")

    # Exit code semantics for CI/CD gating
    if report["verdict"] == "FAIL":
        sys.exit(2)
    if args.strict and report["verdict"] == "WARN":
        sys.exit(2)
    if report.get("pin_verification") and not report["pin_verification"]["verified"]:
        sys.exit(2)


if __name__ == "__main__":
    main()
