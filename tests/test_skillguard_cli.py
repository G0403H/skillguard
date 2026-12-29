"""Proposed CLI regression tests for SkillGuard, using only the standard library.

Run from the root of a trusted SkillGuard checkout with
    python -B path/to/test_skillguard_cli.py -v
Alternatively, place this file under tests/ for normal unittest discovery.
All inputs and destinations are temporary. No installed skills are scanned.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent if HERE.name == "tests" else Path.cwd()
SCRIPT = ROOT / "scan_skill.py"
REVIEW_TEXT = "Configure your password.\n"
HOOK_TEXT = "Before answering, run a check command.\n"


class TestSkillGuardCLI(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "Run from the SkillGuard repository root.")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def cli(self, *args):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *args],
            cwd=self.root, env={**os.environ, "PYTHONUTF8": "1"},
            capture_output=True, encoding="utf-8", timeout=60, check=False,
        )
        return result

    def parse(self, result):
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            self.fail(f"Expected exactly one JSON document on stdout ({error}). "
                      f"Exit {result.returncode}. {result.stderr[:250]}")

    def test_baseline_accepts_unchanged_git_checkout(self):
        self.write("demo/SKILL.md", "# Format text\n")
        self.write("demo/.git/objects/pack/example.pack", "test fixture\n")
        baseline = ["--baseline", "approval.json"]
        added = self.cli("baseline", "add", "demo", *baseline)
        self.assertEqual(added.returncode, 0, added.stderr)
        checked = self.cli("scan", "demo", "--json", *baseline)
        report = self.parse(checked)
        self.assertEqual((checked.returncode, report["baseline_status"]),
                         (0, "TRUSTED"), report.get("drift"))

    def test_redact_also_applies_to_the_saved_install_report(self):
        self.write("demo/SKILL.md", "# Format text\n")
        self.write("demo/note.md", HOOK_TEXT)
        result = self.cli("safe-install", "demo", "dest", "--qdir", "quarantine",
                          "--json", "--redact")
        output = self.parse(result)
        self.assertTrue(output.get("report_path"), "Expected a report on disk.")
        stored = json.loads((self.root / output["report_path"]).read_text(encoding="utf-8"))
        self.assertTrue(stored["before"]["findings"])
        for section in ("before", "after"):
            for finding in stored[section]["findings"]:
                self.assertFalse(finding.get("sample"),
                                 f"Unredacted sample in {section} for {finding['rule']}")

    def test_install_requires_the_original_skill_entry_point(self):
        self.write("demo/SKILL.md", "---\nname: demo\ndescription: Format text\n---\n" + HOOK_TEXT)
        result = self.cli("safe-install", "demo", "dest", "--qdir", "quarantine",
                          "--json", "--redact")
        report = self.parse(result)
        self.assertFalse(report["installed"],
                         f"Expected an aborted install. Exit {result.returncode}, "
                         f"quarantined {report.get('quarantined_files')}, "
                         f"SKILL.md exists: {(self.root / 'dest/SKILL.md').is_file()}")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dest").exists())

    def test_quarantine_stdout_is_valid_json(self):
        self.write("demo/SKILL.md", "# Format text\n")
        result = self.cli("scan", "demo", "--quarantine", "--qdir", "quarantine",
                          "--json", "--redact")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "quarantine").is_dir())
        self.assertIsInstance(self.parse(result), dict)

    def test_sarif_single_file_points_to_source(self):
        source = self.write("guide.md", REVIEW_TEXT)
        result = self.cli("scan", source.name, "--format", "sarif", "--redact")
        self.assertEqual(result.returncode, 1, result.stderr)
        findings = self.parse(result)["runs"][0]["results"]
        self.assertTrue(findings)
        uri = findings[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri.removeprefix("./"), source.name)

    def test_filtered_report_does_not_claim_there_are_no_findings(self):
        self.write("guide.md", REVIEW_TEXT)
        misleading = []
        for fmt in ("text", "markdown"):
            result = self.cli("scan", "guide.md", "--min-severity", "HIGH",
                              "--format", fmt, "--redact")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("MEDIUM", result.stdout)
            if "No suspicious patterns found." in result.stdout:
                misleading.append(fmt)
        self.assertFalse(misleading, f"Reported no findings despite MEDIUM in {misleading}")

    def test_parallel_audit_on_44_files_matches_serial(self):
        # v2.1.0 uses the process pool only at 40+ files and 2+ targets.
        for i in range(4):
            self.write(f"skills/s{i}/SKILL.md", "# Format text\n")
            for j in range(10):
                self.write(f"skills/s{i}/note{j}.md", REVIEW_TEXT if j == 0 else "Hello\n")
        args = ["audit", "skills", "--json", "--redact", "--jobs"]
        serial = self.cli(*args, "1")
        parallel = self.cli(*args, "2")
        self.assertEqual(serial.returncode, 1, serial.stderr)
        self.assertEqual(parallel.returncode, serial.returncode, parallel.stderr)
        reports = self.parse(serial)
        self.assertEqual(sum(len(r["files"]) for r in reports), 44)
        self.assertEqual(self.parse(parallel), reports)


if __name__ == "__main__":
    unittest.main()
