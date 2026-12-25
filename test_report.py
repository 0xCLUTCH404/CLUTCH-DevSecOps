import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("main.py")


class ReportTests(unittest.TestCase):
    def run_cli(self, root: Path, *options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(root), *options],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_json_report_contains_relative_paths_and_excludes_file_contents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "config directory"
            nested.mkdir()
            candidate = nested / "candidate.txt"
            candidate.write_text("-----BEGIN " + "PRIVATE KEY-----\nfixture-payload", encoding="utf-8")
            result = self.run_cli(root, "--format", "json")
            default = self.run_cli(root)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(default.returncode, 1)
            self.assertEqual(default.stdout.splitlines(), [str(candidate)], default.stderr)
            self.assertNotIn("fixture-payload", result.stdout)
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "schema_version": 1,
                    "findings": [
                        {"path": "config directory/candidate.txt", "rule_id": "private-key-marker"}
                    ],
                },
            )

    def test_clean_report_and_scan_failure_have_distinct_statuses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clean = self.run_cli(root, "--format", "json")
            failed = self.run_cli(root / "missing", "--format", "json")
            self.assertEqual(clean.returncode, 0)
            self.assertEqual(json.loads(clean.stdout), {"schema_version": 1, "findings": []})
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(failed.stdout, "")
