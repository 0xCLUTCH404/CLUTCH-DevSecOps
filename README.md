# CLUTCH-DevSecOps

## Windows desktop

Download and extract the repository, then double-click `Launch-Windows.cmd` (Python 3.10+ with Tk and the Windows Python launcher required), or run `python desktop.py`. The red, white and black interface uses the same CLI engine, runs analysis in a worker thread and supports copying and exporting reports. The terminal commands below remain available.

To build locally, run `Build-Windows.cmd` (installs PyInstaller 6.14.2 and creates `dist/CLUTCH-DevSecOps.exe`). The [Windows Actions workflow](https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/actions/workflows/desktop-windows.yml) is intended to build a downloadable executable artifact; check its status before downloading. Review reports before sharing.

### 🇬🇧 English · Before you commit

Run the check on your project folder. If it flags a path, open that file locally and check whether it contains a real private key. The report shows paths without copying file contents.

| Exit code | What to check |
|---|---|
| 0 | The scan completed without finding a private-key marker. |
| 1 | At least one file needs a look. |
| 2 | The scan could not complete. |

### 🇫🇷 French · Avant de faire un commit

Lance la vérification dans le dossier du projet. Si un fichier ressort, ouvre-le localement pour voir s’il contient une vraie clé privée. Le rapport donne les chemins sans recopier le contenu. Le code 0 indique un scan terminé sans marqueur trouvé, 1 signale un fichier à vérifier et 2 indique un échec du scan.

## Usage
```sh
python main.py .
python main.py . --format json
python main.py . --exclude-dir generated --exclude-dir vendor
```

Python 3.10 or later. The scanner checks the first 2 MiB of each candidate
file for PEM, OpenSSH and armored OpenPGP private-key markers. The scan also recognizes UTF-16 and UTF-32
files that start with a byte-order mark. It skips
common dependency directories, symbolic links and Windows
directory junctions within the scan root. The default
report prints matching paths. JSON mode emits a versioned report with
root-relative paths and a rule ID for each finding. Neither format includes
matched content.

Repeat `--exclude-dir NAME` to skip additional directories by exact name at
any depth below the scan root.

Exit status 0 means the scan completed with no findings, 1 means it found a
marker, and 2 means the input or scan failed. A marker requires verification
before treating it as a secret. Run the tests with `python -m unittest -v`.

— **CLUTCH0x**

## GitHub repository status (read-only)

Inspect public repository metadata and up to five recent GitHub Actions runs on
its default branch using the GitHub REST API:

```sh
python github_status.py 0xCLUTCH404/CLUTCH-DevSecOps
```

The command outputs JSON with the default branch, archived status, license,
stars, combined open issue/PR count, last push and recent workflow statuses.
An empty run list means no returned runs, not a passing CI. This is a snapshot,
not a security audit or an exhaustive CI report.

Unlike the local scanner, this optional command connects to `api.github.com`
using only the public repository identifier. No token, local files or secrets
are sent. GitHub's unauthenticated rate limits apply; private repositories are
not supported. Exit status 2 indicates an invalid input or failed API request.
The local marker scanner remains available offline.

## Documentation and contributing

- [Architecture](ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/actions)


## Windows Desktop Preview

![CLUTCH-DevSecOps Windows interface](docs/screenshots/CLUTCH-DevSecOps.webp)

*Preview with CLUTCH logo added to the original screenshot; updated runtime capture pending.*
