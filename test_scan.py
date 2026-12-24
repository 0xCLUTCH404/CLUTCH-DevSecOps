import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from main import scan

class ScanTests(unittest.TestCase):
    def test_markers(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            marker = b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"
            (root / "key").write_bytes(marker)
            (root / "normal").write_text("ordinary text")
            (root / ".git").mkdir()
            (root / ".git" / "ignored").write_bytes(marker)
            self.assertEqual(scan(root), [str(root / "key")])

    def test_walk_error_aborts_an_incomplete_scan(self):
        def inaccessible(root, *, onerror, followlinks):
            onerror(PermissionError("cannot read root"))

        with tempfile.TemporaryDirectory() as directory:
            with patch("main.os.walk", side_effect=inaccessible):
                with self.assertRaises(PermissionError):
                    scan(directory)

if __name__ == "__main__":
    unittest.main()
