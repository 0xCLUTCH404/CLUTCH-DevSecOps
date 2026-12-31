import argparse
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF32_BE, BOM_UTF32_LE
import json
import os
import re
import stat
import sys
from pathlib import Path

KEY = re.compile(
    rb"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    rb"|PGP PRIVATE KEY BLOCK)-----"
)
SKIP = {".git", ".venv", "node_modules", "__pycache__", "target"}
MAX_BYTES = 2 * 1024 * 1024


def raise_walk_error(error: OSError) -> None:
    raise error


def is_linked_directory(path: Path) -> bool:
    metadata = path.lstat()
    return (
        stat.S_ISLNK(metadata.st_mode)
        or (
            os.name == "nt"
            and metadata.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        )
    )


def scan(root: str | Path, *, excluded: frozenset[str] = frozenset()) -> list[str]:
    root = Path(root)
    if not root.is_dir():
        raise ValueError("Expected an existing directory")
    hits = []
    skipped = SKIP | excluded
    for directory, dirs, files in os.walk(root, onerror=raise_walk_error, followlinks=False):
        dirs[:] = sorted(
            name for name in dirs
            if name not in skipped and not is_linked_directory(Path(directory) / name)
        )
        for name in sorted(files):
            path = Path(directory) / name
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            with path.open("rb") as stream:
                sample = stream.read(MAX_BYTES)
            if sample.startswith((BOM_UTF32_LE, BOM_UTF32_BE)):
                sample = sample.decode("utf-32", errors="replace").encode("utf-8")
            elif sample.startswith((BOM_UTF16_LE, BOM_UTF16_BE)):
                sample = sample.decode("utf-16", errors="replace").encode("utf-8")
            if KEY.search(sample):
                hits.append(str(path))
    return hits

def main() -> int:
    parser = argparse.ArgumentParser(description="Local private-key marker check; scans first 2 MiB of each file, not a comprehensive secret scanner.")
    parser.add_argument("root", type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--exclude-dir", action="append", default=[], metavar="NAME",
                        help="Skip directories with this exact name (repeatable)")
    args = parser.parse_args()
    if any(name in {"", ".", ".."} or any(char in name for char in "/\\:") for name in args.exclude_dir):
        parser.error("--exclude-dir requires a directory name, without a path")
    try:
        hits = scan(args.root, excluded=frozenset(args.exclude_dir))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    if args.format == "json":
        print(json.dumps({
            "schema_version": 1,
            "findings": [
                {"path": Path(path).relative_to(args.root).as_posix(), "rule_id": "private-key-marker"}
                for path in hits
            ],
        }, indent=2))
    else:
        encoding = sys.stdout.encoding or "utf-8"
        for path in hits:
            print(path.encode(encoding, errors="backslashreplace").decode(encoding))
    return int(bool(hits))

if __name__ == "__main__":
    raise SystemExit(main())
