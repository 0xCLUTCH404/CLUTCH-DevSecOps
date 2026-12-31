# Architecture

## Data flow

`src/main.py` parses a root and output format. `scan()` walks allowed directories, excludes symlinks and reads the first 2 MiB of each regular file. It collects matching paths and formats text or versioned JSON.

## Runtime and trust boundaries

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

A marker is not proof of an exposed secret. This scanner does not examine Git history, all credential formats or file tails. Do not share real secrets or sensitive file paths; use synthetic markers in tests. Directory trees should be controlled by the operator.

## Optional GitHub API integration

`src/github_status.py` accepts an owner/repository identifier and requests public
repository metadata followed by recent workflow runs on the default branch.
It emits a JSON snapshot through stdout. This is independent of the local
scanner and uses only the Python standard library. The API client fails
explicitly on network errors, refusals and invalid responses.

## Verification

Verify a synthetic marker and a clean file; exercise unreadable-directory handling. Status 0 = clean, 1 = marker, 2 = scan failure.

See [technical guide](technical-guide.md) and [security policy](../SECURITY.md).

## V2 dashboard

- `src/dashboard.py`: native Tk workspace with twelve views, worker thread and main-thread event queue; session-only state.
- `src/dashboard_core.py`: bounded GitHub GET and OSV exact-version queries, fixed service hosts, no redirects, sanitized field selection, independent source states and a coverage-aware evidence index.
- `src/local_audit.py`: bounded walk, secret patterns, Python AST review and dependency inventory. No target code execution, Git history collection or network calls.
- `src/audit_report.py`: JSON schema v2, escaped standalone HTML and paginated PDF 1.4 with summary cards, evidence table and repeated headers/footers.
- `src/brand.py`: embedded CLUTCH logo.
- `src/main.py` and `src/github_status.py`: shared low-level scanner/API helpers and scriptable regression entry points. The V1 GUI has been removed.

The worker updates the UI via a queue. Only the selected repository's snapshot, separately scanned local scope, and session activity are exported. Missing data is not treated as a successful security check. PDF uses WinAnsi; HTML and JSON preserve Unicode.
