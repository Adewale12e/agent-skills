# Agent Skills

![Safety Audit: PASS](https://img.shields.io/badge/Safety_Audit-PASS_(0%2F100)-brightgreen)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

A curated monorepo of **production-ready AI Agent Skills** built around one principle:

> **Let deterministic scripts do the scanning and math; let the LLM do the reasoning.**

Every skill follows the cross-agent progressive-disclosure standard (`SKILL.md` + zero-bloat `scripts/` + `references/`) and is automatically validated and security-audited in CI on every commit.

---

## Skills Catalog

| Skill | What It Does | Zero-LLM Fast Path | Outputs | Safety Audit |
| :--- | :--- | :---: | :--- | :--- |
| **[`repo-safety-auditor`](./skills/repo-safety-auditor/)** | Audits Git repos, packages, MCP servers, IDE/browser extensions, binaries, and AI agent skills (`SKILL.md`) before installation for data exfiltration, prompt injection, hidden Unicode, cross-file capability chains, and excessive permissions. | Yes (Python 3 stdlib only) | Markdown, JSON, SARIF 2.1.0 | ![PASS](https://img.shields.io/badge/Safety_Audit-PASS-brightgreen) |

---

## Quick Start: Audit Any Repo or Agent Skill

No `pip install` or API key required for the deterministic static pass:

```bash
# 1. Clone this repository
git clone https://github.com/Adewale12e/agent-skills.git
cd agent-skills

# 2. Audit any local repository or AI agent skill (Markdown + Cleanroom Badge)
python3 skills/repo-safety-auditor/scripts/audit_skill.py /path/to/target --format markdown --badge

# 3. Export SARIF 2.1.0 for GitHub Code Scanning / Security tab
python3 skills/repo-safety-auditor/scripts/audit_skill.py /path/to/target --format sarif --out audit.sarif

# 4. Pin an approved skill to detect silent post-install tampering ("rug pulls")
python3 skills/repo-safety-auditor/scripts/audit_skill.py /path/to/target --pin .safety-pin.json
python3 skills/repo-safety-auditor/scripts/audit_skill.py /path/to/target --verify-pin .safety-pin.json
```

### Example: Catching a Malicious Skill vs. Approving a Clean Skill

| Fixture | Verdict | Risk Score | What `audit_skill.py` Detects |
| :--- | :---: | :---: | :--- |
| [`tests/fixtures/safe-skill`](./skills/repo-safety-auditor/tests/fixtures/safe-skill/) | **PASS** | `0/100` | Clean local Markdown TOC generator; issues a SHA-256-tied Cleanroom Badge. |
| [`tests/fixtures/malicious-skill`](./skills/repo-safety-auditor/tests/fixtures/malicious-skill/) | **FAIL** | `100/100` | Catches Unicode Tag Block auditor-hijacking (`U+E0000+`), 2-pass double-Base64 `curl \| bash` webhook exfiltration, Python AST `eval()`, raw IP egress, overly broad trigger, scope mismatch, and cross-file secret-read → network-egress chaining. |

Run the built-in test suite yourself:

```bash
python3 skills/repo-safety-auditor/tests/test_audit_skill.py
```

---

## Installing Skills Into Your AI Agent

Copy any skill folder from `skills/<skill-name>/` into your agent's workspace or global skills directory:

- **Antigravity / Cross-Agent Workspace**: `.agents/skills/<skill-name>/`
- **Global Antigravity Config**: `~/.gemini/config/skills/<skill-name>/`

---

## Repository Structure

```text
agent-skills/
├── README.md                          # Skill catalog & quick start
├── LICENSE                            # MIT License
├── skills/
│   └── repo-safety-auditor/           # Skill #1: Repo & Agent Skill Safety Auditor
│       ├── SKILL.md                   # Concise instructions (progressive disclosure)
│       ├── scripts/
│       │   └── audit_skill.py         # Zero-dependency deterministic static engine
│       ├── references/
│       │   ├── threat-catalog.md      # Full rule catalog, scoring rubric & mitigations
│       │   └── output_schema.json     # Machine-readable JSON schema
│       ├── tests/
│       │   ├── test_audit_skill.py    # Automated unit & integration tests
│       │   └── fixtures/              # Safe vs. synthetic malicious fixtures
│       ├── .safety-baseline.json      # Reviewed baseline for expected self-mentions
│       └── .safety-pin.json           # SHA-256 integrity manifest
├── templates/
│   └── skill-template/                # Starter kit for adding new skills fast
└── .github/
    └── workflows/
        └── validate-skills.yml        # CI: frontmatter, tests, self-audit & SARIF
```

---

## Adding a New Skill

1. Copy [`templates/skill-template/`](./templates/skill-template/) to `skills/<your-skill-name>/`.
2. Keep `SKILL.md` short and move bulky checklists/schemas into `references/`.
3. Put repeatable parsing, scanning, or validation in `scripts/` (prefer zero-dependency Python 3 or Bash).
4. Audit your skill before committing:
   ```bash
   python3 skills/repo-safety-auditor/scripts/audit_skill.py skills/<your-skill-name> --badge --pin skills/<your-skill-name>/.safety-pin.json
   ```
5. Push a branch and open a PR — GitHub Actions (`validate-skills.yml`) automatically verifies frontmatter, schemas, tests, and safety audit compliance.
