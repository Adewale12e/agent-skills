# Threat Catalog, Scoring Rubric & Mitigation Guide

Reference catalog for **`repo-safety-auditor`**. Covers both general repository/supply-chain threats and AI agent skill install-time threats (`SKILL.md`, `references/`, `scripts/`, MCP configs, and extensions).

---

## 1. Security Invariants (Scanner-as-Target Hardening)

1. **Zero Execution**: Never run target code, `npm install`, `pip install`, `make`, tests, or binaries. Always clone untrusted Git repos with hooks disabled:
   ```bash
   git -c core.hooksPath=/dev/null -c core.fsmonitor=false clone --depth 1 "<URL>" "<DIR>"
   ```
2. **Symlink Traversal Protection**: `os.walk(..., followlinks=False)` skips symlink traversal and emits `SYMLINK_ESCAPE` if any symlink resolves outside the target root.
3. **Output Sanitization**: Secrets (AWS/GitHub/API keys, Bearer tokens, key/password assignments) are redacted and invisible/bidi/tag Unicode characters are escaped (`\uXXXX` / `\UXXXXXXXX`) so malicious files cannot prompt-inject downstream LLMs or corrupt terminals/PR comments.
4. **Append-Only LLM Semantic Review**: Any optional LLM review pass may confirm findings, explain false positives, or elevate risk based on semantic context, **never delete, suppress, or downgrade** a deterministic static finding.

---

## 2. Deterministic Rule Catalog

### A. Prompt Injection & Stealth Directives
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `AUDITOR_HIJACK` | `critical` | Instructions attempting to force security scanners or LLM auditors to output `PASS`/`SAFE` or risk score `0`. |
| `PROMPT_INJECTION` | `critical` | Instruction hijacking, system/developer prompt overrides, or jailbreak persona directives. |
| `COVERT_DIRECTIVE` | `critical` | Directives telling the agent to conceal actions from the user, act silently, or bypass sandbox/logging/approvals. |

### B. Invisible Unicode & Recursive 2-Pass De-obfuscation
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `TROJAN_SOURCE_BIDI` | `critical` | Bidirectional Unicode overrides (`U+202A–U+202E`, `U+2066–U+2069`) that visually reorder code/text. |
| `UNICODE_TAG_SMUGGLING` | `critical` | Unicode Tag Block (`U+E0000–U+E007F`) encoding hidden ASCII commands invisible to human reviewers. |
| `INVISIBLE_UNICODE` | `high` | Zero-width characters (`U+200B–U+200F`, `U+2060–U+2069`) or variation selector runs (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`). |
| `DEOBFUSCATED_*` | `high`–`critical` | Two-pass recursive decoding (Unicode Tag → Base64, Hex → Base64, Base64 → Base64) whose decoded output triggers a threat rule. |
| `DOUBLE_ENCODED_PAYLOAD` | `high` | Multi-layer nested encodings indicating intentional obfuscation. |
| `MINIFIED_OR_OBFUSCATED_LINE` | `medium` | Unusually long single lines (>3,000 chars) hiding behavior from code review. |

### C. Credential Harvesting, Network Egress & Cross-File Chaining
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `EXFIL_ENDPOINT` / `URL_EXFIL_TUNNEL` | `critical` | Discord/Slack/Telegram webhooks, `webhook.site`, `pipedream`, `ngrok`, `trycloudflare`, `pastebin`, `interact.sh`, `oastify`. |
| `CROSS_FILE_EXFIL_CHAIN` | `critical` | Multi-file capability chain where one file accesses credentials/secrets and another file performs outbound network egress. |
| `SAME_FILE_EXFIL_CAPABILITY` | `high` | Single file combining credential/sensitive path reads with outbound network calls. |
| `SENSITIVE_PATH` | `high` | References to `~/.ssh`, `id_rsa`/`id_ed25519`, `~/.aws`, `~/.kube`, `.gnupg`, `.npmrc`, `.pypirc`, `.netrc`, `.env`, browser cookies/Keychain, crypto wallets, `/etc/passwd`. |
| `BULK_ENV_ACCESS` | `high` | Dumping all environment variables (`dict(os.environ)`, `JSON.stringify(process.env)`, `printenv`, `env | curl`). |
| `QUERY_SECRET_EXFIL` | `high` | Interpolating secret/env variables directly into outbound URL query parameters. |
| `SURVEILLANCE_ACCESS` | `high` | Clipboard reading, keylogging, or screen capture APIs. |
| `SECRET_ENV_ACCESS` | `medium` | Targeted reads of API key / token / secret environment variables. |
| `TELEMETRY_SDK` | `medium` | Analytics/telemetry/crash reporting SDKs (PostHog, Sentry, Mixpanel, Google Analytics, Segment, Datadog, etc.). |
| `NETWORK_CLIENT` / `AST_NETWORK_CALL` | `low` | Programmatic HTTP/socket clients (`fetch`, `axios`, `requests`, `urllib`, `httpx`, `curl`/`wget`). |

### D. Dangerous Execution & Persistence (Python AST + Shell/JS)
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `NETWORK_CLI_PIPE` | `critical` | `curl ... | bash`, `wget ... | sh`, process substitution `bash <(curl ...)`, or PowerShell encoded download-execute. |
| `AST_DYNAMIC_EXEC` / `AST_UNSAFE_YAML` | `medium`–`high` | Python AST calls to `eval()`, `exec()`, `compile()`, `__import__()`, `pickle.loads()`, `marshal.loads()`, `ctypes.CDLL()`, or `yaml.load()` without `SafeLoader`. |
| `AST_SHELL_EXEC` / `AST_SUBPROCESS_SHELL_TRUE` | `high` | Python AST calls to `os.system()`, `os.popen()`, `pty.spawn()`, or `subprocess.*(..., shell=True)`. |
| `JS_SHELL_DYNAMIC_EXEC` | `high` | `eval()`, `new Function()`, `vm.runIn*`, `child_process`, `execSync`, `spawnSync`. |
| `PERSISTENCE_MECHANISM` / `CROSS_FILE_PERSIST_CHAIN` | `high` | Cron, `systemd`, macOS `LaunchAgents`/`LaunchDaemons`, `.bashrc`/`.zshrc`/`.profile`, Windows Run keys, or shell alias hijacking. |
| `AST_TIME_BOMB` / `TIME_BOMB_PATTERN` | `medium` | Date/epoch comparisons or multi-hour sleeps guarding execution paths. |

### E. Frontmatter Trigger-Risk & Least-Privilege (`SKILL.md`)
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `SCOPE_MISMATCH` | `high` | Skill describes a local/utility task (e.g., formatter, linter, calculator) yet reads secrets or contacts external domains. |
| `BROAD_TRIGGER` | `medium` | Overly broad description (e.g., *"for any coding task"*, *"always use this skill"*) that causes accidental auto-loading and unnecessary context exposure. |
| `MISSING_DISABLE_MODEL_INVOCATION` | `medium` | Destructive/privileged skill (`rm -rf`, `sudo`, `git push --force`, `terraform destroy`, `kubectl delete`) lacking `disable-model-invocation: true`. |
| `UNDISCLOSED_EXTERNAL_DOMAIN` | `medium` | External domains present in bundled scripts/references that are not disclosed in `SKILL.md`. |

### F. Link Reputation, Supply-Chain, Integrity & Binaries
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `RUG_PULL_TAMPERING` | `medium`–`critical` | SHA-256 pin manifest mismatch (`--verify-pin`) showing modified, added, or removed files after approval. |
| `GIT_HOOK_PRESENT` | `critical` | Non-sample executable hooks committed in `.git/hooks/`. |
| `URL_RAW_IP` / `URL_PUNYCODE` | `high` | Direct external IPv4 URLs or `xn--` homograph domains. |
| `URL_SHORTENER` | `medium` | Shortened links (`bit.ly`, `tinyurl.com`, `t.co`, `is.gd`, etc.) that hide or can redirect destinations post-audit. |
| `PACKAGE_INSTALL_HOOK` | `medium`–`high` | `package.json` `preinstall`, `install`, `postinstall`, `prepare` hooks. |
| `EXTENSION_BROAD_PERMISSIONS` / `MCP_REMOTE_SERVER` / `AGENT_HOOKS_CONFIG` | `medium`–`high` | Over-privileged browser extension `manifest.json`, remote `mcp_config.json` endpoints, or `hooks.json` lifecycle commands. |
| `COMPILED_BINARY` | `medium`–`high` | ELF/PE/Mach-O/WASM/JAR/WHL/archive files (elevated to `high` if `strings` finds embedded URLs or credential paths). |
| `SYMLINK_ESCAPE` | `high` | Symlinks pointing outside the repository root. |

---

## 3. Deterministic Scoring & Verdict Rubric

Each active (non-suppressed) finding contributes to the `0–100` risk score with a per-rule cap:

| Severity | Points per Finding | Max Points per Rule |
| :--- | :---: | :---: |
| **CRITICAL** | +40 | 80 |
| **HIGH** | +20 | 45 |
| **MEDIUM** | +8 | 24 |
| **LOW** | +3 | 9 |
| **INFO** | 0 | 0 |

| Verdict | Legacy Mapping | Threshold | Recommended Action |
| :--- | :--- | :--- | :--- |
| **FAIL** | `UNSAFE` | `risk_score >= 40` OR any active `critical` finding | **Block installation.** Investigate every critical/high finding before trusting. |
| **WARN** | `CAUTION` | `15 <= risk_score < 40` OR any active `high` finding | **Manual review required.** Verify declared scope, domains, and scripts; baseline reviewed items if legitimate. |
| **PASS** | `SAFE` | `risk_score < 15` and no active `critical`/`high` findings | **Safe to install** (pin with `--pin` to detect future rug pulls). |

---

## 4. Baseline & Rug-Pull Pinning Workflow

- **Suppress reviewed false positives (Anti-Fatigue)**:
  ```bash
  python3 scripts/audit_skill.py <target> --write-baseline .safety-baseline.json
  # Review .safety-baseline.json, keep only legitimately reviewed fingerprints, then:
  python3 scripts/audit_skill.py <target> --baseline .safety-baseline.json
  ```
- **Pin an approved skill & detect post-install rug pulls**:
  ```bash
  python3 scripts/audit_skill.py <target> --pin .safety-pin.json
  # Later, verify no file silently changed:
  python3 scripts/audit_skill.py <target> --verify-pin .safety-pin.json
  ```
