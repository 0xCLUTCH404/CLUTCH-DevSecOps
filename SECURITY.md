# Security policy

## Scope and support

This repository is a development project; only the current default branch is maintained on a best-effort basis. There is no guaranteed response time or security certification.

A marker is not proof of an exposed secret. This scanner does not examine Git history, all credential formats or file tails. Do not share real secrets or sensitive file paths; use synthetic markers in tests. Directory trees should be controlled by the operator.

## Optional GitHub integration

`src/github_status.py` performs only HTTPS GET requests to the GitHub REST API for
a user-supplied public repository. It validates owner/repository identifiers,
does not follow redirects, uses a response-size cap and request timeout, and
does not read or upload local files or use credentials. Do not enter private
repository names. Workflow metadata is informational, not security assurance.

## Responsible disclosure

For suspected vulnerabilities, prefer the repository's [Security tab](https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/security) if private vulnerability reporting is enabled. Otherwise contact [the maintainer](https://github.com/0xCLUTCH404) privately through a method you already have permission to use; do not post exploit details, credentials or personal data in a public issue. Include affected revision, impact, a minimal sanitized reproduction and suggested mitigation. Wait for coordination before public disclosure.

Only test systems and data you own or have explicit permission to assess.

## Dashboard 2.0 trust boundaries

Use a repository-restricted, read-only fine-grained GitHub token. The dashboard holds it in session memory, sends it only to the GitHub API, and does not persist it to disk or include it in reports. This does not protect against local malware or a compromised operating system. Revoke a suspected leaked token in GitHub; marker matching does not validate credentials.

The optional OSV query requires confirmation and transmits package names, exact versions and ecosystems (not file paths or contents). Do not query confidential package identifiers without authorization. The local checks are offline, bounded and heuristic; run them only on trusted, authorized directories. Reports can reveal file paths and private repository metadata. Review and sanitize them before sharing. Access failures, skipped checks and incomplete scans are not proof of safety.

### Credential evidence and report privacy (2.0.2)

GitHub Secret Scanning records only the alert number, source, and fixed display labels. Provider type/display labels, matched values, locations and raw responses are not retained. Local credential findings contain only a relative path, line number and allowlisted rule/severity metadata. The local scanner supplies coordinates and rule metadata, never matched text. Recognized credential patterns in names are redacted; unrecognized sensitive names may still appear. JSON, HTML and PDF export these structured fields, not matched file contents. Reports remain ordinary unencrypted files explicitly saved by the operator, and paths and repository metadata can be sensitive. The acceptance test intentionally writes a fixed, non-working synthetic marker in an automatically cleaned temporary directory; it is not an authentication credential.
