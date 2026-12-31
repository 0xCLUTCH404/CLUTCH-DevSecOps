import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = (Path(__file__).resolve().parents[1] / "src" / "main.py")


class ReportTests(unittest.TestCase):
    def run_cli(self, root: Path, *options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(root), *options],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_excludes_named_directories_and_keeps_builtin_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = "-----BEGIN " + "PRIVATE KEY-----"
            for name in ("generated", "vendor", ".git", "product"):
                nested = root / name
                nested.mkdir()
                (nested / "sample").write_text(marker, encoding="utf-8")
            result = self.run_cli(root, "--exclude-dir", "generated", "--exclude-dir", "vendor")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [str(root / "product" / "sample")])
            invalid = self.run_cli(root, "--exclude-dir", "generated/cache")
            self.assertEqual(invalid.returncode, 2)
            self.assertEqual(invalid.stdout, "")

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

    def test_text_report_handles_unicode_paths_with_ascii_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key-\u00e9"
            path.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----")
            result = subprocess.run(
                [sys.executable, str((Path(__file__).resolve().parents[1] / "src" / "main.py")), directory],
                env={**os.environ, "PYTHONIOENCODING": "ascii"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(r"key-\xe9", result.stdout)
