import argparse
import os
import re
from pathlib import Path

KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
SKIP = {".git", ".venv", "node_modules", "__pycache__", "target"}
MAX_BYTES = 2 * 1024 * 1024

def scan(root):
    root = Path(root)
    if not root.is_dir():
        raise ValueError("Expected an existing directory")
    hits = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink())
        for name in sorted(files):
            path = Path(directory)/name
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                if KEY.search(stream.read(MAX_BYTES)):
                    hits.append(str(path))
    return hits

def main():
    parser = argparse.ArgumentParser(description="Local private-key marker check; scans first 2 MiB of each file, not a comprehensive secret scanner.")
    parser.add_argument("root")
    args = parser.parse_args()
    try:
        hits = scan(args.root)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    for path in hits:
        print(path)
    return int(bool(hits))

if __name__ == "__main__":
    raise SystemExit(main())
