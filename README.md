# CLUTCH-DevSecOps 2.0

A local-first GitHub Security Dashboard for developers, maintainers and security students. Monitor repositories, review CI and security signals, and document authorized local assessments in a single red, white and black workspace.

## Get started on Windows

1. Download the source from GitHub and extract it. Install Python 3.10+ with Tk and the Windows Python launcher.
2. Double-click `Launch-Windows.cmd`, or open a terminal in the project and run `python dashboard.py`.
3. Open **Repositories**, enter an `owner/repository` and click **Load repository**.
4. Use **Secret Scanner**, **Code Analysis** or **Dependency Scanner** to select and review your own local project.
5. Export the selected GitHub snapshot and separate local assessment in **Audit Reports**.

No account, token or internet is needed for the local scanner. Public GitHub metadata requires an internet connection. For a standalone executable, download the **CLUTCH-DevSecOps-Windows** artifact from a successful [Windows workflow](https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/actions/workflows/desktop-windows.yml) (GitHub sign-in may be necessary) or build it locally with `Build-Windows.cmd` (installs PyInstaller 6.14.2).

## Dashboard modules

| Module | Function |
|---|---|
| Overview | Interactive severity and CI charts; selected-repository and local overview |
| Repositories | Track multiple repository snapshots, stars, forks, license and more |
| CI/CD Monitor | Recent default-branch GitHub Actions outcomes and success rate |
| Security Alerts | Read accessible open Dependabot, code scanning and secret scanning alerts |
| Vulnerability Scanner | Known OSV vulnerabilities and GitHub alerts by severity |
| Dependency Scanner | Exact Python requirements and npm package-lock inventory; optional OSV lookup |
| Secret Scanner | Redacted local credential markers, including common token formats |
| Code Analysis | Non-executing Python AST checks for potentially unsafe API calls |
| Security Score | Transparent evidence index with explicit observed/unobserved signals |
| Audit Reports | Standalone PDF, escaped HTML and structured JSON snapshots |
| Activity Monitor | Latest 200 actions in the current session |
| Settings | Session-only token, animation preference, cache clearing and legacy guidance |

Tables support filtering, sorting and copying selected rows. Data is fetched on demand; no simulated production data, persistent telemetry or background polling.

## Authentication and scope

Public GitHub metadata and recent workflow runs can be requested without authentication where accessible. In Settings, provide a **fine-grained token** restricted to repositories you are authorized to review; use read-only Metadata, Actions, and appropriate read-only Dependabot alerts, Code scanning alerts and Secret scanning alerts permissions for the features you intend to use. Availability depends on repository settings, permissions, GitHub plan and rate limits. The token stays in application session memory and is only sent to GitHub's API. Never reuse a broad write token.

An OSV lookup requires explicit confirmation to send supported package names, versions and ecosystems to `api.osv.dev`. Local files and matched secret values are not uploaded. Note that dependency names can themselves be sensitive. The local scan is independent from the selected remote repository; it does not clone or automatically match it.

Limits: up to 30 recent workflow runs on the default branch, 100 open alerts per source, 4,000 local regular files, 64 MiB total and 2 MiB per file, 200 distinct exact package versions, 500 findings per local category/OSV and 20 OSV detail lookups. Pagination, unavailable sources, unreadable files, truncated files and unsupported manifests are reported. This is a bounded heuristic review, not a penetration test, exhaustive SAST, full CVSS calculator, Git-history scan or security certification. A score of 100 only means the observed eligible checks returned no findings; unobserved checks are excluded.

## Legacy CLI and interface

The existing local private-key marker scanner and public GitHub status CLI remain available unchanged:

```sh
python main.py . --format json
python main.py . --exclude-dir generated --exclude-dir vendor
python github_status.py 0xCLUTCH404/CLUTCH-DevSecOps
python dashboard.py --legacy
```

Local CLI exit codes: 0 no marker, 1 marker found, 2 incomplete scan or invalid input.

## Documentation and development

- [Architecture](ARCHITECTURE.md)
- [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [GitHub Actions](https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/actions)

```sh
python -m unittest discover -v
python dashboard.py --help
# In an environment with a display / Tk:
python dashboard.py --smoke
```

## Feedback

Have an idea for a useful dashboard module, integration or workflow? Open an issue describing your use case and expected behavior. Feature requests and well-scoped contributions are welcome. Never paste passwords, API keys or sensitive scan results into public issues.

## Original desktop preview

![Original CLUTCH-DevSecOps legacy interface](docs/screenshots/CLUTCH-DevSecOps.webp)

*The legacy scanner preview (not the new dashboard).*

— **CLUTCH0x**
