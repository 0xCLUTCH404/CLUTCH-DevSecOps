"""Bounded, read-only GitHub and OSV clients. Credentials never enter reports."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener

from github_status import NoRedirect, repo_path

VERSION = "2.0.4-dev"
GITHUB = "https://api.github.com"
OSV = "https://api.osv.dev"
MAX_RESPONSE = 4 * 1024 * 1024
SEVERITIES = ("critical", "high", "medium", "low", "unknown")


class ServiceError(Exception):
    """A remote service did not return usable data."""


def clean(value, limit=500):
    """Bound untrusted text and remove control characters (not a sanitizer for HTML)."""
    if value is None:
        return ""
    return "".join(c if c.isprintable() else " " for c in str(value))[:limit]


def severity(value):
    value = clean(value, 30).lower()
    return value if value in SEVERITIES else "unknown"


def request_json(service, path, *, token="", payload=None, opener=None):
    if service == "github" and path.startswith("/repos/"):
        base = GITHUB
        if payload is not None:
            raise ValueError("GitHub requests must be GET")
        headers = {"Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            # Treat bearer tokens as opaque. Bound their size and allow only
            # RFC 6750 bearer-token characters, rejecting header injection,
            # whitespace and non-ASCII. GitHub authenticates the token itself.
            if len(token) > 8192 or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
                raise ValueError("Invalid token format")
            headers["Authorization"] = "Bearer " + token
    elif service == "osv" and (path == "/v1/querybatch" or re.fullmatch(r"/v1/vulns/[A-Za-z0-9._-]{1,120}", path)):
        base = OSV
        headers = {"Accept": "application/json"}
        if token or (path == "/v1/querybatch") != (payload is not None):
            raise ValueError("Invalid OSV request")
    else:
        raise ValueError("Unsupported API route")
    headers["User-Agent"] = "CLUTCH-DevSecOps/" + VERSION
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    req = Request(base + path, data=body, headers=headers)
    opener = opener or build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=12) as res:
            data = res.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        # Never paste a response body or URL containing sensitive inputs into a report.
        reason = {401: "Authentication failed", 403: "Permission, feature availability, or rate limit",
                  404: "Not found or inaccessible", 429: "Rate limit reached"}.get(exc.code, "Request failed")
        raise ServiceError(f"{service}: {reason} (HTTP {exc.code})") from None
    except (OSError, URLError) as exc:
        raise ServiceError(f"{service}: network failure or timeout") from None
    if len(data) > MAX_RESPONSE:
        raise ServiceError(f"{service}: response too large")
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        raise ServiceError(f"{service}: invalid JSON") from None


def number(value):
    return value if type(value) is int and value >= 0 else None


def get_repository(repo, token="", *, fetch=request_json):
    """Fetch metadata; workflow data can fail independently without losing metadata."""
    path = repo_path(repo)
    data = fetch("github", path, token=token)
    if not isinstance(data, dict) or not isinstance(data.get("default_branch"), str) or not data["default_branch"]:
        raise ServiceError("GitHub: unexpected repository metadata")
    if data.get("private") is not False and not token:
        raise ServiceError("GitHub: expected a public repository")
    info = {"retrieved_at":datetime.now(timezone.utc).isoformat(),"repository": clean(data.get("full_name") or repo, 160),
            "default_branch": clean(data["default_branch"], 250),
            "private": data.get("private") is True,
            "archived": data.get("archived") is True,
            "stars": number(data.get("stargazers_count")),
            "forks": number(data.get("forks_count")),
            "open_issues_and_prs": number(data.get("open_issues_count")),
            "license": clean((data.get("license") or {}).get("spdx_id"), 80) if isinstance(data.get("license"), dict) else "",
            "last_push": clean(data.get("pushed_at"), 80),
            "workflows":{"state":"unavailable","runs":[]}}
    try:
        result = fetch("github", path + "/actions/runs?" + urlencode({"branch":data["default_branch"],"per_page":30}), token=token)
        if not isinstance(result, dict) or not isinstance(result.get("workflow_runs"), list):
            raise ServiceError("GitHub: unexpected workflow list")
        if any(not isinstance(run, dict) for run in result["workflow_runs"]):
            raise ServiceError("GitHub: invalid workflow entry")
        fields = ("name", "event", "status", "conclusion", "created_at", "head_sha")
        runs = [{k:clean(run.get(k), 160) for k in fields} | {"id":number(run.get("id"))} for run in result["workflow_runs"][:30]]
        info["workflows"] = {"state":"complete","runs":runs,"scope":"Up to 30 recent runs on default branch"}
    except ServiceError as exc:
        info["workflows"]["reason"] = str(exc)
    return info


def workflow_stats(repo):
    runs = repo.get("workflows",{}).get("runs",[])
    counts = {key:0 for key in ("success","failure","other","pending")}
    for run in runs:
        if run.get("status") != "completed":
            counts["pending"] += 1
        elif run.get("conclusion") == "success":
            counts["success"] += 1
        elif run.get("conclusion") in ("failure","timed_out","startup_failure","action_required"):
            counts["failure"] += 1
        else:
            counts["other"] += 1
    denominator = counts["success"] + counts["failure"]
    counts["rate"] = round(100 * counts["success"] / denominator) if denominator else None
    return counts


def credential_alert(number_value):
    """Report only the alert reference, never provider labels or credential data."""
    return {"source":"Secret scanning","severity":"unknown","id":"",
            "title":"Credential alert (details withheld)","number":number(number_value)}


def get_alerts(repo, token, *, fetch=request_json):
    """Read only open alerts; drop raw secret and alert locations from remote responses."""
    if not token:
        raise ValueError("An authorized GitHub token is required for alerts.")
    path = repo_path(repo)
    sources, rows = {}, []
    for kind, route in (("Dependabot","/dependabot/alerts"),("Code scanning","/code-scanning/alerts"),
                        ("Secret scanning","/secret-scanning/alerts")):
        try:
            raw = fetch("github", path + route + "?state=open&per_page=100", token=token)
            if not isinstance(raw, list) or any(not isinstance(a, dict) for a in raw):
                raise ServiceError("GitHub: unexpected alert list")
            source_rows = []
            for alert in raw[:100]:
                if kind == "Dependabot":
                    adv = alert.get("security_advisory") or {}
                    vul = alert.get("security_vulnerability") or {}
                    dep = alert.get("dependency") or {}
                    package = (dep.get("package") or {}).get("name")
                    title = clean(adv.get("summary") or package, 200)
                    sev = severity(vul.get("severity") or adv.get("severity"))
                    ident = clean(adv.get("cve_id") or adv.get("ghsa_id"), 100)
                elif kind == "Code scanning":
                    rule = alert.get("rule") or {}
                    title = clean(rule.get("description") or rule.get("id"), 200)
                    sev = severity(rule.get("security_severity_level"))
                    ident = clean(rule.get("id"), 100)
                else:
                    # Even a remote type/display label is free-form metadata.
                    # Retain only the numeric alert reference and fixed labels.
                    source_rows.append(credential_alert(alert.get("number")))
                    continue
                source_rows.append({"source":kind,"severity":sev,"id":ident,"title":title,
                             "number":number(alert.get("number"))})
            rows.extend(source_rows)
            sources[kind] = {"state":"partial" if len(raw) >= 100 else "complete",
                             "count":min(len(raw),100)}
        except (ServiceError, AttributeError, TypeError) as exc:
            sources[kind] = {"state":"unavailable","reason":str(exc) if isinstance(exc, ServiceError) else "Unexpected alert schema"}
    return {"retrieved_at":datetime.now(timezone.utc).isoformat(),"sources":sources,"findings":rows}


def osv_audit(packages, *, fetch=request_json):
    """Query explicitly selected exact package versions, not paths or repository data."""
    queries = [{"package":{"ecosystem":p["ecosystem"],"name":p["name"]},"version":p["version"]} for p in packages[:200]]
    if not queries:
        return {"state":"not_checked","reason":"No supported exact versions found","findings":[],"checked":0}
    res = fetch("osv", "/v1/querybatch", payload={"queries":queries})
    results = res.get("results") if isinstance(res, dict) else None
    if not isinstance(results, list) or len(results) != len(queries):
        raise ServiceError("OSV: results did not match submitted packages")
    rows, cache = [], {}
    limited = len(packages) > len(queries)
    for package, result in zip(packages, results):
        if not isinstance(result, dict) or not isinstance(result.get("vulns",[]), list):
            raise ServiceError("OSV: unexpected vulnerability list")
        limited |= bool(result.get("next_page_token"))
        for vuln in result.get("vulns",[]):
            ident = vuln.get("id") if isinstance(vuln,dict) else None
            if not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,120}",ident):
                limited = True
                continue
            if len(rows) >= 500:
                limited = True
                break
            if ident not in cache:
                detail = {}
                if len(cache) < 20:
                    try:
                        data = fetch("osv", "/v1/vulns/" + quote(ident,safe=""))
                        if isinstance(data,dict):
                            detail = data
                        else:
                            limited = True
                    except ServiceError:
                        limited = True
                else:
                    limited = True
                cache[ident] = detail
            detail = cache[ident]
            db = detail.get("database_specific")
            sev = severity(db.get("severity")) if isinstance(db,dict) else "unknown"
            aliases = detail.get("aliases",[])
            rows.append({"source":"OSV","id":ident,"severity":sev,
                         "package":package["name"],"version":package["version"],
                         "ecosystem":package["ecosystem"],
                         "title":clean(detail.get("summary") or ident,240),
                         "aliases":[clean(a,100) for a in aliases[:10] if isinstance(a,str)] if isinstance(aliases,list) else []})
    return {"state":"partial" if limited else "complete","checked":len(queries),"findings":rows,
            "reason":"Results/details limited or paginated" if limited else ""}


def posture(repo=None, local=None, alerts=None, osv=None):
    """Evidence index, never a proof of safety. Unavailable checks are not scored."""
    signals = []
    def add(name,state,issues,detail):
        signals.append({"name":name,"state":state,"issues":issues,"detail":detail})
    stats = workflow_stats(repo or {})
    workflows = (repo or {}).get("workflows",{})
    ci_ok = workflows.get("state") == "complete" and stats["rate"] is not None
    add("Recent CI", "observed" if ci_ok else "not_checked",stats["failure"] if ci_ok else None,
        "Decisive recent runs only")
    for key,label in (("credential_evidence","Local secret patterns"),("code","Python static review")):
        if local and local.get("state") == "complete" and isinstance(local.get(key), list) and local.get("coverage",{}).get("truncated",0)==0 and local.get("coverage",{}).get("text_files" if key=="credential_evidence" else "python_files",0)>0:
            add(label,"observed",len(local.get(key,[])),"Bounded local scan; heuristic")
        else:
            add(label,"not_checked",None,"No complete bounded scan")
    deps_complete = osv and osv.get("state")=="complete" and local and local.get("state")=="complete" and not local.get("dependency_skips") and osv.get("checked")==len(local.get("packages",[]))
    add("OSV known vulnerabilities","observed" if deps_complete else "not_checked",len(osv.get("findings",[])) if deps_complete else None,"Exact versions only")
    for kind in ("Dependabot","Code scanning","Secret scanning"):
        source=(alerts or {}).get("sources",{}).get(kind,{})
        complete=source.get("state")=="complete"
        add(kind,"observed" if complete else "not_checked",source.get("count") if complete else None,"Open accessible alerts only")
    known=[s for s in signals if s["state"]=="observed"]
    passed=sum(s["issues"]==0 for s in known)
    return {"score":round(100*passed/len(known)) if known else None,
            "observed":len(known),"total":len(signals),"signals":signals,
            "method":"Equal-weight share of observed checks with zero findings; unobserved checks excluded. Not a security rating."}
