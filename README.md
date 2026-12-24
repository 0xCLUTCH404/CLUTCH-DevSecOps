# CLUTCH-DevSecOps

Check files under a local project directory for possible private-key markers.

## Usage
```sh
python main.py .
python main.py . --format json
```

Python 3.10 or later. The scanner checks the first 2 MiB of each candidate
file. It skips common dependency directories and symbolic links. The default
report prints matching paths. JSON mode emits a versioned report with
root-relative paths and a rule ID for each finding. Neither format includes
matched content.

Exit status 0 means the scan completed with no findings, 1 means it found a
marker, and 2 means the input or scan failed. A marker requires verification
before treating it as a secret. Run the tests with `python -m unittest -v`.
