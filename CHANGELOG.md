# Changelog

## 2.0.3 — incremental credential evidence coordinates

- Count credential evidence line coordinates incrementally per rule, avoiding repeated scans of preceding bytes while preserving coordinate-only reports.

## 2.0.2 — credential evidence privacy

- Minimize GitHub Secret Scanning alert rows to fixed labels and numeric references.
- Re-project local credential evidence and remote alert rows at snapshot and export boundaries.
- Separate coordinate-only local evidence from matched content, redact recognized credential patterns in location metadata, and retain the existing JSON schema.
- Keep the alert counts, local path and line references, and all three report formats; add regression tests for untrusted labels and extra raw fields.
- CodeQL review: the intentional synthetic test credential is not a real secret; report paths and metadata are not matched credential values.

## 2.0.1 — pagination and GitHub connection

- Keep small PDF sections together and use compact, readable evidence rows; the acceptance fixture now needs two pages instead of three.
- Accept opaque GitHub bearer token formats while rejecting whitespace, non-ASCII and header injection.
- Add a checksum-verifying per-user Windows installer with a desktop shortcut, no administrator privileges or credential storage.
- Validate native authenticated API transport and installed executable in Windows CI. Restricted or disabled alert sources remain explicitly unavailable.

## 2.0.0 — official Security Dashboard

- Add twelve native dashboard modules, GitHub repository and workflow snapshots, and authorized open security alerts.
- Add bounded local credential and Python AST scanning, exact dependency inventory and optional OSV queries.
- Add coverage-aware evidence index, interactive charts, session activity and PDF/HTML/JSON reports.
- Retire the V1 GUI and old preview release; V2 is the only supported graphical application.
- Refresh the README with the V1/V2 matrix and actual V2 screenshots.
- Redesign the PDF with a print-friendly layout, evidence table, summary cards and page headers/footers.
- Publish the unsigned Windows executable and SHA-256 checksum as official release assets. Retain historical Git tags.
- Expand regression tests and Windows UI smoke coverage.

## Previous development

- Document the current architecture, contribution workflow, security boundaries and verification procedure.
- Strengthen automated validation and track dependency updates.

## Existing functionality (baseline, no new release)

- Bounded private-key marker scanning, symlink exclusion and versioned JSON reports.

This records the current development baseline rather than inventing release dates or tags.
