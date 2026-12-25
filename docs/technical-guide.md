# Technical guide

## Prerequisites

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

## Reproducible example

```sh
python main.py . --format json
```

Verify a synthetic marker and a clean file; exercise unreadable-directory handling. Status 0 = clean, 1 = marker, 2 = scan failure.

## Validation and CI

```sh
python -m unittest discover -v
python -m compileall -q main.py
python main.py --help
```

CI runs on Python 3.10 and 3.12, checks syntax, unit tests and CLI startup, and uses Ruff and Bandit for a focused static check. Bandit gates high severity findings with at least medium confidence; this does not establish that lower-severity findings are absent. No third-party Python runtime dependencies are declared.

## Operational limitations

A marker is not proof of an exposed secret. This scanner does not examine Git history, all credential formats or file tails. Do not share real secrets or sensitive file paths; use synthetic markers in tests. Directory trees should be controlled by the operator.

See [architecture](../ARCHITECTURE.md), [security](../SECURITY.md) and [contribution workflow](../CONTRIBUTING.md).
