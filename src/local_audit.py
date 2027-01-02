"""Non-executing, bounded local review. Findings contain no matched values."""
from __future__ import annotations

import ast
import json
import os
import re
import stat
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF32_BE, BOM_UTF32_LE
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10: report Cargo coverage as unavailable.
    tomllib = None

from main import KEY, SKIP, is_linked_directory

FILE_LIMIT = 4_000
BYTE_LIMIT = 64 * 1024 * 1024
FILE_BYTES = 2 * 1024 * 1024
FINDING_LIMIT = 500
PACKAGE_LIMIT = 200
EXCLUDE = SKIP | {".hg",".svn","venv",".tox","dist","build",".next",".cache"}
SECRET_PATTERNS = (
    ("github-token", "high", re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})(?![A-Za-z0-9_])")),
    ("aws-access-key-id", "medium", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("stripe-live-key", "high", re.compile(rb"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,200}(?![A-Za-z0-9_])")),
    ("slack-token", "high", re.compile(rb"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{15,200}(?![A-Za-z0-9_-])")),
    ("generic-credential-assignment", "medium", re.compile(rb"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*['\"][A-Za-z0-9_+/=.-]{16,160}['\"]")),
)
PY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}\Z",re.ASCII)
PY_VERSION = re.compile(r"[0-9][A-Za-z0-9.!+_-]{0,99}\Z", re.ASCII)
NPM_NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]{1,214}\Z", re.ASCII)
NPM_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?\Z",re.ASCII)
CARGO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,199}\Z", re.ASCII)
CARGO_VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:[0-9A-Za-z-]+)(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z", re.ASCII)
CARGO_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
REQ = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]\n]+\])?\s*==\s*([0-9][A-Za-z0-9.!+_-]*)\s*(?:;[^#]*)?(?:\s*#.*)?\s*\Z")


def is_regular(path):
    meta = path.lstat()
    return stat.S_ISREG(meta.st_mode) and not (os.name == "nt" and getattr(meta,"st_reparse_tag",0))


def read_bounded(path, limit):
    flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("Not a regular file")
        return stream.read(limit+1)


def text_bytes(raw):
    for bom in (BOM_UTF32_LE,BOM_UTF32_BE):
        if raw.startswith(bom):
            return raw.decode("utf-32",errors="replace").encode("utf-8")
    for bom in (BOM_UTF16_LE,BOM_UTF16_BE):
        if raw.startswith(bom):
            return raw.decode("utf-16",errors="replace").encode("utf-8")
    return raw


def redact_location(value):
    """Keep useful location metadata, but never expose recognized credential patterns in names."""
    if not isinstance(value, str):
        return "[path unavailable]"
    raw = value.encode("utf-8", errors="replace")
    for _, _, pattern in (("private-key-marker", "high", KEY), *SECRET_PATTERNS):
        raw = pattern.sub(b"[credential-redacted]", raw)
    return raw.decode("utf-8", errors="replace")


def credential_coordinates(data):
    """Return coordinates and fixed rule metadata only, never match text or file bytes."""
    for rule, sev, pattern in (("private-key-marker", "high", KEY), *SECRET_PATTERNS):
        line, previous_start = 1, 0
        for match in pattern.finditer(data):
            start = match.start()
            line += data.count(b"\n", previous_start, start)
            previous_start = start
            yield line, rule, sev


def static_findings(path, source):
    tree=ast.parse(source,filename="<source>")
    for node in ast.walk(tree):
        if not isinstance(node,ast.Call):
            continue
        name=node.func.id if isinstance(node.func,ast.Name) else node.func.attr if isinstance(node.func,ast.Attribute) else ""
        module=node.func.value.id if isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) else ""
        rule=None
        if isinstance(node.func,ast.Name) and name in ("eval","exec"):
            rule="dynamic-code-execution"
        elif module=="subprocess" and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
            rule="subprocess-shell-true"
        elif module=="pickle" and name in ("load","loads"):
            rule="pickle-deserialization"
        elif module=="yaml" and name=="unsafe_load":
            rule="yaml-unsafe-load"
        elif module=="requests" and any(k.arg=="verify" and isinstance(k.value,ast.Constant) and k.value.value is False for k in node.keywords):
            rule="disabled-tls-verification"
        if rule:
            yield {"source":"Python AST review","path":path,"line":node.lineno,"rule":rule,
                   "severity":"medium","title":"Review potentially unsafe API usage"}


def valid_cargo_version(version):
    if not isinstance(version, str) or len(version)>100 or not CARGO_VERSION.fullmatch(version):
        return False
    prerelease=version.split("+",1)[0].partition("-")[2]
    return not any(part.isdigit() and len(part)>1 and part.startswith("0") for part in prerelease.split("."))


def parse_dependencies(path, data):
    """Return exact version records and an unresolved item count."""
    name=Path(path).name
    rows, skipped=[],0
    if name.startswith("requirements") and name.endswith(".txt"):
        for line in data.decode("utf-8-sig",errors="replace").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match=REQ.fullmatch(line)
            if match and PY_NAME.fullmatch(match[1]) and PY_VERSION.fullmatch(match[2]):
                # Canonicalize distribution names; include all conditional pins as candidates.
                rows.append(("PyPI",re.sub(r"[-_.]+","-",match[1]).lower(),match[2]))
            else:
                skipped+=1
    elif name=="package-lock.json":
        try:
            lock=json.loads(data)
            if not isinstance(lock,dict) or not isinstance(lock.get("packages"),dict):
                return [],1
            for key,entry in lock["packages"].items():
                if not key or "node_modules/" not in key:
                    continue
                if not isinstance(entry,dict):
                    skipped+=1
                    continue
                package=entry.get("name") or key.rsplit("node_modules/",1)[-1]
                version=entry.get("version")
                if isinstance(package,str) and isinstance(version,str) and NPM_NAME.fullmatch(package) and NPM_VERSION.fullmatch(version) and not entry.get("link"):
                    rows.append(("npm",package,version))
                else:
                    skipped+=1
        except (ValueError,TypeError):
            return [],1
    elif name=="Cargo.lock":
        if tomllib is None:
            return [],1
        try:
            lock=tomllib.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            return [],1
        entries=lock.get("package")
        if type(lock.get("version")) is not int or lock["version"] not in (2,3,4) or not isinstance(entries,list) or not entries:
            return [],1
        for entry in entries:
            if not isinstance(entry,dict) or entry.get("source")!=CARGO_REGISTRY:
                # Local, git and non-public registry entries cannot safely be treated as crates.io versions.
                skipped+=1
                continue
            package,version=entry.get("name"),entry.get("version")
            if isinstance(package,str) and CARGO_NAME.fullmatch(package) and valid_cargo_version(version):
                rows.append(("crates.io",package,version))
            else:
                skipped+=1
    return [{"ecosystem":eco,"name":name,"version":ver,"source":path} for eco,name,ver in rows],skipped


def inspect_local(folder, excluded=()):
    root=Path(folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Select an existing project directory")
    if any(not x or x in (".","..") or "/" in x or "\\" in x or ":" in x for x in excluded):
        raise ValueError("Excluded folders must be names, not paths")
    result={"scope":redact_location(root.name),"state":"complete","credential_evidence":[],"code":[],"packages":[],
            "dependency_skips":0,"coverage":{"files":0,"text_files":0,"python_files":0,"bytes":0,"truncated":0,"skipped":0,"errors":0}}
    cov=result["coverage"]
    packages={}
    def walk_error(exc):
        cov["errors"]+=1
    stopped=False
    for directory,dirs,files in os.walk(root,onerror=walk_error,followlinks=False):
        allowed=[]
        for name in sorted(dirs):
            if name in EXCLUDE or name in excluded:
                cov["skipped"]+=1
                continue
            try:
                if not is_linked_directory(Path(directory)/name):
                    allowed.append(name)
                else:
                    cov["skipped"]+=1
            except OSError:
                cov["errors"]+=1
        dirs[:]=allowed
        for name in sorted(files):
            if cov["files"]>=FILE_LIMIT or cov["bytes"]>=BYTE_LIMIT:
                stopped=True
                break
            path=Path(directory)/name
            relative=redact_location(path.relative_to(root).as_posix())
            try:
                if not is_regular(path):
                    cov["skipped"]+=1
                    continue
                limit=min(FILE_BYTES,BYTE_LIMIT-cov["bytes"])
                raw=read_bounded(path,limit)
                truncated=len(raw)>limit
                raw=raw[:limit]
                cov["files"]+=1
                cov["bytes"]+=len(raw)
                cov["truncated"]+=int(truncated)
                data=text_bytes(raw)
                if b"\0" not in data:
                    cov["text_files"]+=1
                    for line, rule, sev in credential_coordinates(data):
                        if len(result["credential_evidence"])>=FINDING_LIMIT:
                            stopped=True
                            break
                        result["credential_evidence"].append({
                            "source":"Local secret scanner", "path":relative, "line":line,
                            "rule":rule, "severity":sev, "title":"Potential credential marker (value redacted)"})
                if path.suffix==".py" and not truncated:
                    cov["python_files"]+=1
                    try:
                        for finding in static_findings(relative,raw):
                            if len(result["code"])>=FINDING_LIMIT:
                                stopped=True
                                break
                            result["code"].append(finding)
                    except (SyntaxError,ValueError,RecursionError,MemoryError):
                        cov["errors"]+=1
                is_dep=(name.startswith("requirements") and name.endswith(".txt")) or name in ("package-lock.json","Cargo.lock")
                if is_dep:
                    if truncated:
                        result["dependency_skips"]+=1
                    else:
                        rows,skipped=parse_dependencies(relative,raw)
                        result["dependency_skips"]+=skipped
                        for row in rows:
                            key=(row["ecosystem"],row["name"],row["version"])
                            if key in packages:
                                continue
                            if len(packages)>=PACKAGE_LIMIT:
                                result["dependency_skips"]+=1
                                continue
                            packages[key]=row
                elif name in ("package.json","Pipfile","Pipfile.lock","poetry.lock","uv.lock","pyproject.toml","pnpm-lock.yaml","yarn.lock","Cargo.toml","go.sum","pom.xml"):
                    # Unsupported manifests cannot establish complete dependency coverage.
                    lock_name={"package.json":"package-lock.json","Cargo.toml":"Cargo.lock"}.get(name)
                    try:
                        has_lock=bool(lock_name and is_regular(path.parent/lock_name))
                    except OSError:
                        has_lock=False
                    if not has_lock:
                        result["dependency_skips"]+=1
            except (OSError,ValueError,UnicodeError,RecursionError):
                cov["errors"]+=1
            if stopped:
                break
        if stopped:
            break
    result["packages"]=sorted(packages.values(),key=lambda x:(x["ecosystem"],x["name"],x["version"]))
    if stopped or cov["errors"] or cov["truncated"]:
        result["state"]="partial"
    result["coverage"]["limit_reached"]=stopped
    return result
