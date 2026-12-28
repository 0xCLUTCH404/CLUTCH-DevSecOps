"""Portable, escaped audit exports. Standard library only."""
import html
import json
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from dashboard_core import posture, workflow_stats


def snapshot(repo=None, local=None, alerts=None, osv=None, activity=()):
    return {"schema_version":2,"generated_at":datetime.now(timezone.utc).isoformat(),
            "product":"CLUTCH-DevSecOps 2.0","repository":repo,"local_audit":local,
            "github_alerts":alerts,"osv":osv,"posture":posture(repo,local,alerts,osv),
            "activity":list(activity)[-200:],
            "limitations":["GitHub and local scopes are independent; only selected repository data is included.",
                           "Local findings are heuristics, not confirmed vulnerabilities. File and manifest coverage is bounded.",
                           "OSV only checks supported exact package versions, not installed or reachable code.",
                           "Unavailable sources and pending workflows are not evidence of security.",
                           "Review the report before sharing. Paths, package names and private repository metadata can be sensitive."]}


def report_lines(report):
    """The PDF and HTML share every section; JSON retains full structured records."""
    repo=report.get("repository") or {}
    local=report.get("local_audit") or {}
    alerts=report.get("github_alerts") or {}
    osv=report.get("osv") or {}
    score=report["posture"]
    lines=[("title","CLUTCH / SECURITY AUDIT"),("text",report["generated_at"]),
           ("heading","Evidence index"),
           ("text",f"{score['score'] if score['score'] is not None else 'Not measured'} / 100 | Observed {score['observed']}/{score['total']} checks"),
           ("text",score["method"])]
    for s in score["signals"]:
        lines.append(("text",f"{s['name']}: {s['state']} | Findings: {s['issues'] if s['issues'] is not None else 'unknown'} | {s['detail']}"))
    lines.append(("heading","Repository and CI/CD"))
    if repo:
        for k in ("repository","retrieved_at","default_branch","private","archived","license","stars","forks","open_issues_and_prs","last_push"):
            lines.append(("text",f"{k}: {repo.get(k)}"))
        flow=repo.get("workflows",{})
        lines.append(("text",f"Workflow source: {flow.get('state')} {flow.get('reason','')}"))
        stats=workflow_stats(repo)
        lines.append(("text",f"Success {stats['success']} | Failed {stats['failure']} | Pending {stats['pending']} | Other {stats['other']}"))
        for run in flow.get("runs",[]):
            lines.append(("text",f"{run['name']} | {run['status']} {run['conclusion']} | {run['created_at']} | {run['head_sha']}"))
    else:
        lines.append(("text","Not queried."))
    lines.append(("heading","GitHub security alerts"))
    if alerts:
        for name,value in alerts.get("sources",{}).items():
            lines.append(("text",f"{name}: {value['state']} {value.get('count','')} {value.get('reason','')}"))
        for f in alerts.get("findings",[]):
            lines.append(("text",f"{f['severity'].upper()} | {f['source']} #{f['number']} | {f['id']} | {f['title']}"))
    else:
        lines.append(("text","Not queried. Authorized access may be required."))
    lines.append(("heading","Local scan (independent scope)"))
    if local:
        lines += [("text",f"Folder: {local['scope']} | {local['state']}"),
                  ("text","Coverage: "+", ".join(f"{k}={v}" for k,v in local["coverage"].items()))]
        for key,label in (("secrets","Potential secrets"),("code","Static review")):
            lines.append(("heading",f"{label} ({len(local[key])})"))
            for f in local[key]:
                lines.append(("text",f"{f['severity'].upper()} | {f['path']}:{f['line']} | {f['rule']}"))
        lines.append(("heading",f"Dependency inventory ({len(local['packages'])})"))
        lines.append(("text",f"Unresolved/unsupported entries or manifests: {local['dependency_skips']}"))
        for p in local["packages"]:
            lines.append(("text",f"{p['ecosystem']} | {p['name']} @ {p['version']} | {p['source']}"))
    else:
        lines.append(("text","Not scanned."))
    lines.append(("heading","OSV known vulnerabilities"))
    lines.append(("text",f"{osv.get('state','Not queried')} | Exact versions checked: {osv.get('checked','unknown')} | {osv.get('reason','')}"))
    for v in osv.get("findings",[]):
        lines.append(("text",f"{v['severity'].upper()} | {v['package']} @ {v['version']} | {v['id']} {' '.join(v['aliases'])} | {v['title']}"))
    lines.append(("heading","Activity (this session)"))
    for a in report.get("activity",[]):
        lines.append(("text",f"{a['time']} | {a['action']} | {a['status']}"))
    lines.append(("heading","Scope and limitations"))
    lines.extend(("text",x) for x in report["limitations"])
    return lines


def to_html(report):
    tags={"title":"h1","heading":"h2","text":"p"}
    body="\n".join(f"<{tags[k]}>{html.escape(v)}</{tags[k]}>" for k,v in report_lines(report))
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CLUTCH Security Audit</title>
<style>body{background:#111116;color:#efeff4;font:15px/1.6 system-ui,sans-serif;max-width:920px;margin:40px auto;padding:24px}h1{color:#ff4057;border-bottom:3px solid #ff4057;padding-bottom:15px}h2{font-size:20px;margin-top:35px;border-bottom:1px solid #45454f}p{overflow-wrap:anywhere;margin:6px 0;color:#ddd}p:nth-child(even){background:#1b1b22;padding:5px 10px}@media print{body{background:white;color:black}p{color:black}h2{color:black}}</style><body>""" + body + "</body></html>"


def pdf_string(value):
    # WinAnsi font; unsupported Unicode is replaced in PDF only. JSON/HTML preserve it.
    raw=value.encode("cp1252",errors="replace")
    return raw.replace(b"\\",b"\\\\").replace(b"(",b"\\(").replace(b")",b"\\)").replace(b"\r",b" ").replace(b"\n",b" ")


def to_pdf(report):
    """Generate an actual paginated PDF 1.4 with a standard Helvetica font."""
    pages, rows, y = [], [], 770
    def new_page():
        nonlocal rows,y
        if rows:
            pages.append(rows)
        rows,y=[],770
    for kind,value in report_lines(report):
        size=17 if kind=="title" else 13 if kind=="heading" else 10
        color=b"0.75 0.02 0.13" if kind!="text" else b"0.1 0.1 0.13"
        for line in textwrap.wrap(value, width=65 if size>10 else 96,replace_whitespace=True) or [""]:
            if y<45:
                new_page()
            rows.append(b"BT /F1 %d Tf "%size + color + b" rg 42 %d Td ("%y + pdf_string(line)+b") Tj ET")
            y-=max(size+5,15)
        if kind!="text":
            y-=8
    new_page()
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",b"",b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    kids=[]
    for i,commands in enumerate(pages,1):
        page_id=len(objects)+1
        kids.append(f"{page_id} 0 R")
        stream=b"\n".join(commands)+b"\nBT /F1 9 Tf 0.4 0.4 0.4 rg 42 23 Td ("+str(i).encode()+b") Tj ET"
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {page_id+1} 0 R >>".encode())
        objects.append(b"<< /Length %d >>\nstream\n"%len(stream)+stream+b"\nendstream")
    objects[1]=f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(kids)}] >>".encode()
    output=bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(output))
        output.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    start=len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(output)


def export(report,path):
    path=Path(path)
    suffix=path.suffix.lower()
    if suffix==".json":
        path.write_text(json.dumps(report,indent=2,ensure_ascii=True),encoding="utf-8")
    elif suffix==".html":
        path.write_text(to_html(report),encoding="utf-8")
    elif suffix==".pdf":
        path.write_bytes(to_pdf(report))
    else:
        raise ValueError("Choose .json, .html or .pdf")
