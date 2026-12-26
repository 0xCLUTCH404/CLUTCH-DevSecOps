import os
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF32_BE, BOM_UTF32_LE
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from main import scan

class ScanTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows directory junctions only")
    def test_does_not_follow_junction_outside_scan_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            outside = Path(directory) / "outside"
            root.mkdir()
            outside.mkdir()
            marker = b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"
            (outside / "synthetic-key").write_bytes(marker)
            (root / "inside").write_bytes(marker)
            junction = root / "junction"
            subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                check=True, capture_output=True, timeout=10,
            )
            try:
                self.assertEqual(scan(root), [str(root / "inside")])
            finally:
                junction.rmdir()

    def test_markers(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            marker = b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"
            (root / "key").write_bytes(marker)
            (root / "normal").write_text("ordinary text")
            (root / ".git").mkdir()
            (root / ".git" / "ignored").write_bytes(marker)
            self.assertEqual(scan(root), [str(root / "key")])

    def test_openpgp_private_marker_excludes_public_marker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / "synthetic-private.asc"
            private.write_bytes(b"-----BEGIN " + b"PGP PRIVATE KEY BLOCK-----")
            (root / "public.asc").write_bytes(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
            self.assertEqual(scan(root), [str(private)])

    def test_scans_utf16_and_utf32_in_both_byte_orders(self) -> None:
        marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        for bom, encoding in (
            (BOM_UTF16_LE, "utf-16-le"), (BOM_UTF16_BE, "utf-16-be"),
            (BOM_UTF32_LE, "utf-32-le"), (BOM_UTF32_BE, "utf-32-be"),
        ):
            with self.subTest(encoding=encoding), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                key = root / "synthetic.txt"
                key.write_bytes(bom + marker.encode(encoding) + b"\x00")
                (root / "plain.txt").write_bytes(bom + "ordinary text".encode(encoding))
                self.assertEqual(scan(root), [str(key)])

    def test_walk_error_aborts_an_incomplete_scan(self):
        def inaccessible(root, *, onerror, followlinks):
            onerror(PermissionError("cannot read root"))

        with tempfile.TemporaryDirectory() as directory:
            with patch("main.os.walk", side_effect=inaccessible):
                with self.assertRaises(PermissionError):
                    scan(directory)

    def test_disappearing_file_aborts_an_incomplete_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with patch("main.os.walk", return_value=iter([(directory, [], ["gone"])])):
                with self.assertRaises(FileNotFoundError):
                    scan(directory)

if __name__ == "__main__":
    unittest.main()
