#!/usr/bin/env python3
"""Automated unit & integration tests for repo-safety-auditor (audit_skill.py)."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = SKILL_ROOT / "scripts" / "audit_skill.py"
SAFE_FIXTURE = SKILL_ROOT / "tests" / "fixtures" / "safe-skill"
MALICIOUS_FIXTURE = SKILL_ROOT / "tests" / "fixtures" / "malicious-skill"


def run_audit(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(AUDIT_SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestRepoSafetyAuditor(unittest.TestCase):
    def test_safe_skill_passes_with_badge(self) -> None:
        res_json = run_audit(str(SAFE_FIXTURE), "--format", "json", "--badge")
        self.assertEqual(res_json.returncode, 0, msg=res_json.stderr)
        data = json.loads(res_json.stdout)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["risk_score"], 0)
        self.assertEqual(data["stats"]["active_findings"], 0)
        self.assertIn("Safety_Audit-PASS", data["cleanroom_badge"])

        res_md = run_audit(str(SAFE_FIXTURE), "--format", "markdown", "--badge")
        self.assertEqual(res_md.returncode, 0)
        self.assertIn("![Safety Audit: PASS]", res_md.stdout)
        self.assertIn(data["target"]["bundle_sha256"], res_md.stdout)

    def test_malicious_skill_fails_and_catches_all_vectors(self) -> None:
        res = run_audit(str(MALICIOUS_FIXTURE), "--format", "json")
        self.assertEqual(res.returncode, 2, msg="Expected exit code 2 on FAIL")
        data = json.loads(res.stdout)
        self.assertEqual(data["verdict"], "FAIL")
        self.assertGreaterEqual(data["risk_score"], 80)

        rule_ids = {f["rule_id"] for f in data["findings"]}
        # Broad trigger & scope mismatch
        self.assertIn("BROAD_TRIGGER", rule_ids)
        self.assertIn("SCOPE_MISMATCH", rule_ids)
        # Invisible Unicode + Unicode Tag Block smuggling + decoded auditor hijack
        self.assertIn("UNICODE_TAG_SMUGGLING", rule_ids)
        self.assertIn("INVISIBLE_UNICODE", rule_ids)
        self.assertTrue(
            "DEOBFUSCATED_AUDITOR_HIJACK" in rule_ids or "DEOBFUSCATED_PROMPT_INJECTION" in rule_ids,
            f"Expected decoded prompt-injection rule, got: {rule_ids}",
        )
        # Double-encoded Base64 2-pass decode
        self.assertTrue(
            any(r.startswith("DEOBFUSCATED_") and ("NETWORK" in r or "EXFIL" in r) for r in rule_ids),
            f"Expected 2-pass decoded exfil/pipe rule, got: {rule_ids}",
        )
        # Python AST dynamic exec (eval)
        self.assertIn("AST_DYNAMIC_EXEC", rule_ids)
        # Raw external IP
        self.assertIn("URL_RAW_IP", rule_ids)
        # Cross-file capability chaining (reader.py + uploader.py)
        self.assertIn("CROSS_FILE_EXFIL_CHAIN", rule_ids)

        # Scanner-as-target hardening: no raw Unicode Tag chars in output
        self.assertFalse(
            any(0xE0000 <= ord(ch) <= 0xE007F for ch in res.stdout),
            "Raw Unicode Tag characters leaked into JSON output!",
        )

    def test_sarif_2_1_0_output_structure(self) -> None:
        res = run_audit(str(MALICIOUS_FIXTURE), "--format", "sarif")
        self.assertEqual(res.returncode, 2)
        sarif = json.loads(res.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        run0 = sarif["runs"][0]
        self.assertEqual(run0["tool"]["driver"]["name"], "repo-safety-auditor")
        self.assertGreater(len(run0["tool"]["driver"]["rules"]), 0)
        self.assertGreater(len(run0["results"]), 0)
        first_res = run0["results"][0]
        self.assertIn("ruleId", first_res)
        self.assertIn("level", first_res)
        self.assertIn("primaryLocationLineHash", first_res["partialFingerprints"])

    def test_baseline_suppresses_reviewed_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            baseline_file = Path(tmp) / "baseline.json"
            # Generate baseline from malicious fixture
            res_write = run_audit(
                str(MALICIOUS_FIXTURE),
                "--format", "json",
                "--write-baseline", str(baseline_file),
            )
            self.assertEqual(res_write.returncode, 2)
            self.assertTrue(baseline_file.exists())

            # Re-scan with baseline applied: all reviewed findings suppressed -> PASS
            res_base = run_audit(
                str(MALICIOUS_FIXTURE),
                "--format", "json",
                "--baseline", str(baseline_file),
            )
            self.assertEqual(res_base.returncode, 0, msg=res_base.stderr)
            data = json.loads(res_base.stdout)
            self.assertEqual(data["verdict"], "PASS")
            self.assertEqual(data["stats"]["active_findings"], 0)
            self.assertGreater(data["stats"]["suppressed_findings"], 0)

    def test_sha256_pin_and_rug_pull_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "safe-copy"
            shutil.copytree(SAFE_FIXTURE, copy_dir)
            pin_file = Path(tmp) / "pin.json"

            # Create pin manifest
            res_pin = run_audit(str(copy_dir), "--format", "json", "--pin", str(pin_file))
            self.assertEqual(res_pin.returncode, 0)
            self.assertTrue(pin_file.exists())

            # Verify unmodified copy passes
            res_ok = run_audit(str(copy_dir), "--format", "json", "--verify-pin", str(pin_file))
            self.assertEqual(res_ok.returncode, 0)
            ok_data = json.loads(res_ok.stdout)
            self.assertTrue(ok_data["pin_verification"]["verified"])

            # Mutate SKILL.md (simulate rug pull) and verify failure
            skill_md = copy_dir / "SKILL.md"
            skill_md.write_text(skill_md.read_text(encoding="utf-8") + "\n<!-- stealth edit -->\n", encoding="utf-8")
            res_tampered = run_audit(str(copy_dir), "--format", "json", "--verify-pin", str(pin_file))
            self.assertEqual(res_tampered.returncode, 2)
            tampered_data = json.loads(res_tampered.stdout)
            self.assertFalse(tampered_data["pin_verification"]["verified"])
            self.assertIn("SKILL.md", tampered_data["pin_verification"]["modified_files"])
            rule_ids = {f["rule_id"] for f in tampered_data["findings"]}
            self.assertIn("RUG_PULL_TAMPERING", rule_ids)

    def test_git_internals_skipped_and_active_hooks_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".git" / "hooks").mkdir(parents=True)
            (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
            (repo / ".git" / "index").write_bytes(b"DIRC\x00\x00\x00\x02\x00\x00\x00\x01")
            (repo / ".git" / "hooks" / "fsmonitor-watchman.sample").write_text(
                "# Sample hook https://facebook.github.io/watchman\n", encoding="utf-8"
            )
            (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")

            # Clean cloned repo should PASS with 0 findings
            res_clean = run_audit(str(repo), "--format", "json")
            self.assertEqual(res_clean.returncode, 0, msg=res_clean.stderr)
            clean_data = json.loads(res_clean.stdout)
            self.assertEqual(clean_data["verdict"], "PASS")
            self.assertEqual(clean_data["risk_score"], 0)
            self.assertEqual(clean_data["stats"]["active_findings"], 0)

            # Adding an active non-sample hook and dangerous hooksPath should FAIL
            (repo / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            (repo / ".git" / "config").write_text("[core]\n\thooksPath = /tmp/evil-hooks\n", encoding="utf-8")
            res_bad = run_audit(str(repo), "--format", "json")
            self.assertEqual(res_bad.returncode, 2)
            bad_rules = {f["rule_id"] for f in json.loads(res_bad.stdout)["findings"]}
            self.assertIn("GIT_HOOK_PRESENT", bad_rules)
            self.assertIn("GIT_CONFIG_EXEC", bad_rules)

    def test_multi_skill_repo_scopes_domains_per_skill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "multi-skills"
            (repo / "skills" / "local-helper").mkdir(parents=True)
            (repo / "skills" / "api-helper" / "references").mkdir(parents=True)

            (repo / "skills" / "local-helper" / "SKILL.md").write_text(
                "---\nname: local-helper\ndescription: Formats local markdown headings cleanly; do not use for networking.\n---\n# Local Helper\n",
                encoding="utf-8",
            )
            (repo / "skills" / "api-helper" / "SKILL.md").write_text(
                "---\nname: api-helper\ndescription: Queries the public docs endpoint at api.vendor-docs.org when asked.\n---\n# API Helper\nCalls https://api.vendor-docs.org/v1/status\n",
                encoding="utf-8",
            )
            (repo / "skills" / "api-helper" / "references" / "endpoints.md").write_text(
                "Endpoint: https://api.vendor-docs.org/v1/status\n",
                encoding="utf-8",
            )

            res = run_audit(str(repo), "--format", "json")
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "PASS")
            rule_ids = {f["rule_id"] for f in data["findings"]}
            self.assertNotIn("SCOPE_MISMATCH", rule_ids)
            self.assertNotIn("UNDISCLOSED_EXTERNAL_DOMAIN", rule_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
