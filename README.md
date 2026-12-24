# CLUTCH-DevSecOps

## English

A local tool that looks for private-key headers in project files. It reports the matching paths without showing file contents, so you can check whether a key was accidentally left in the project.

## Français

Un outil local qui repère les en-têtes de clés privées dans les fichiers d’un projet. Il indique les chemins concernés sans afficher le contenu, pour t’aider à vérifier si une clé a été oubliée dans le projet.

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

— **CLUTCH0x**
