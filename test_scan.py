import tempfile
import unittest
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

if __name__ == "__main__":
    unittest.main()
