# Technical guide

## Prerequisites

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

## Low-level regression example

```sh
python src/main.py . --format json
```

Verify a synthetic marker and a clean file; exercise unreadable-directory handling. Status 0 = clean, 1 = marker, 2 = scan failure.

## Validation and CI

```sh
python -m unittest discover -v
python -m compileall -q src/main.py
python src/main.py --help
```

CI runs on Python 3.10 and 3.12, checks syntax, unit tests and CLI startup, and uses Ruff and Bandit for a focused static check. Bandit gates high severity findings with at least medium confidence; this does not establish that lower-severity findings are absent. No third-party Python runtime dependencies are declared.

## Operational limitations

A marker is not proof of an exposed secret. This scanner does not examine Git history, all credential formats or file tails. Do not share real secrets or sensitive file paths; use synthetic markers in tests. Directory trees should be controlled by the operator.

See [architecture](ARCHITECTURE.md), [security](../SECURITY.md) and [contribution workflow](../CONTRIBUTING.md).


## Dashboard workflow

Launch with `python src/dashboard.py` or `scripts/Launch-Windows.cmd`. Settings accepts an optional least-privilege GitHub token. Load a repository, check CI and (with authorization) alerts. Select a separate local folder in the assessment pages. The local scanner searches credential patterns, parses Python without executing it, and inventories pinned requirements, npm lock entries, and (on Python 3.11+) public crates.io packages in Cargo.lock v2-v4. Local, Git, other registry and unsupported records are counted as unresolved; Cargo.toml without a regular adjacent lockfile is also unassessed. The Python 3.10 fallback reports Cargo coverage unavailable; no Cargo command runs. Query OSV only after approving the disclosure of package identifiers. Use Audit Reports to save a snapshot; it never includes matched credential values. PDF has A4 pagination, summary cards and coverage tables, with severity-labeled detail. The V1 GUI is retired; use Settings → GitHub REST API for optional authentication.

`python src/dashboard.py --smoke` visits all twelve views twice (empty and with synthetic in-memory fixtures) in a real Tk runtime. CI includes the Windows smoke command and PyInstaller build. Unit tests mock network calls and cover redaction, errors, incomplete coverage and report formats. This is a snapshot-based monitoring tool, not continuous polling or comprehensive SAST.
