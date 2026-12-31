"""Portable, escaped audit exports. Standard library only."""
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from dashboard_core import VERSION, credential_alert, number, posture, severity, workflow_stats
from local_audit import SECRET_PATTERNS, redact_location


def _text(value, default=""):
    """Never stringify nested response objects into report text."""
    return value if isinstance(value, str) else default


def _alert_metadata(alerts):
    if alerts is None:
        return None
    sources = {}
    for kind in ("Dependabot", "Code scanning", "Secret scanning"):
        if kind in alerts.get("sources", {}):
            source = alerts["sources"][kind]
            sources[kind] = {"state": _text(source.get("state"), "unavailable")}
            if "count" in source:
                sources[kind]["count"] = number(source["count"])
            if "reason" in source:
                sources[kind]["reason"] = _text(source["reason"])
    rows = []
    for row in alerts.get("findings", []):
        kind = row.get("source")
        if kind == "Secret scanning":
            rows.append(credential_alert(row.get("number")))
        elif kind in ("Dependabot", "Code scanning"):
            rows.append({"source":kind,"number":number(row.get("number")),
                         "severity":severity(_text(row.get("severity"))),
                         "id":_text(row.get("id")),"title":_text(row.get("title"))})
    return {"retrieved_at":_text(alerts.get("retrieved_at")),
            "sources":sources,"findings":rows}


_LOCAL_CREDENTIAL_RULES = {"private-key-marker":"high",
                           **{rule:level for rule,level,_ in SECRET_PATTERNS}}


def _local_metadata(local):
    """Project scanner output to its documented evidence fields; omit raw matches."""
    if local is None:
        return None
    if not isinstance(local.get("credential_evidence"), list):
        raise ValueError("Local evidence is unavailable; rescan the project before exporting.")
    rows = []
    for item in local["credential_evidence"]:
        rule = _text(item.get("rule"))
        if rule not in _LOCAL_CREDENTIAL_RULES:
            rule = "unknown"
        rows.append({"source":"Local secret scanner","path":redact_location(item.get("path")),
                     "line":number(item.get("line")),"rule":rule,
                     "severity":_LOCAL_CREDENTIAL_RULES.get(rule, "unknown"),
                     "title":"Potential credential marker (value redacted)"})
    # These are already bounded, structured results from the local review.
    # Preserve the documented path/line evidence, not arbitrary additional fields.
    return {"scope":redact_location(local.get("scope")),"state":_text(local.get("state"), "partial"),
            "credential_evidence":rows,
            "code":[{**{k:_text(row.get(k)) for k in ("source","rule","severity","title")},
                     "path":redact_location(row.get("path")),
                     "line":number(row.get("line"))} for row in local.get("code", [])],
            "packages":[{**{k:_text(row.get(k)) for k in ("ecosystem","name","version")},
                         "source":redact_location(row.get("source"))}
                        for row in local.get("packages", [])],
            "dependency_skips":number(local.get("dependency_skips")),
            "coverage":{k:(local["coverage"][k] is True if k == "limit_reached"
                           else number(local["coverage"][k])) for k in
                        ("files","text_files","python_files","bytes","truncated","skipped","errors","limit_reached")
                        if k in local.get("coverage", {})}}


def snapshot(repo=None, local=None, alerts=None, osv=None, activity=()):
    local = _local_metadata(local)
    alerts = _alert_metadata(alerts)
    return {"schema_version":2,"generated_at":datetime.now(timezone.utc).isoformat(),
            "product":"CLUTCH-DevSecOps " + VERSION,"repository":repo,"local_audit":local,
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
        for key,label in (("credential_evidence","Potential secrets"),("code","Static review")):
            lines.append(("heading",f"{label} ({len(local[key])})"))
            if not local[key]:
                lines.append(("text","No returned findings. See evidence and coverage above; unobserved checks are not a pass."))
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
    if not report.get("activity"):
        lines.append(("text","No recorded session activity."))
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
    raw="".join(c if c.isprintable() else " " for c in value).encode("cp1252",errors="replace")
    return raw.replace(b"\\",b"\\\\").replace(b"(",b"\\(").replace(b")",b"\\)").replace(b"\r",b" ").replace(b"\n",b" ")


# Widths of the standard Helvetica fonts in the PDF WinAnsi encoding, in
# thousandths of an em. Keeping the metrics here avoids adding runtime packages.
FONT_WIDTHS = ((761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 761, 556, 761, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 761, 611, 761, 761, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 761, 500, 667, 278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500), (761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 761, 278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 761, 556, 761, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 761, 611, 761, 761, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 761, 500, 667, 278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556))


def pdf_width(value, size=10, bold=False):
    data = value.encode("cp1252", errors="replace")
    widths = FONT_WIDTHS[int(bold)]
    return sum(widths[b] for b in data) * size / 1000


def pdf_wrap(value, width, size=10, bold=False):
    """Wrap by font width; split long hashes/paths instead of clipping them."""
    lines, line = [], ""
    for word in str(value).split():
        candidate = line + " " + word if line else word
        if pdf_width(candidate, size, bold) <= width:
            line = candidate
            continue
        if line:
            lines.append(line)
            line = ""
        while pdf_width(word, size, bold) > width:
            end = 1
            while end < len(word) and pdf_width(word[:end+1], size, bold) <= width:
                end += 1
            lines.append(word[:end])
            word = word[end:]
        line = word
    if line or not lines:
        lines.append(line)
    return lines


# Restrained light paper, nearly black text and clear semantic accents.
INK = "0.12 0.13 0.17"
MUTED = "0.34 0.37 0.43"
ACCENT = "0.72 0.08 0.16"
PAPER = "0.96 0.97 0.98"
RULE = "0.88 0.89 0.91"
WHITE = "1 1 1"
SEVERITY = {"CRITICAL": ACCENT, "HIGH": "0.72 0.18 0.12",
            "MEDIUM": "0.58 0.33 0.04", "LOW": "0.16 0.35 0.52",
            "UNKNOWN": MUTED}


class PdfLayout:
    """Page-aware layout with exact font metrics and repeated report chrome."""

    def __init__(self):
        self.pages = []
        self.rows = []
        self.y = 742
        self.alternate = False
        self.new_page()

    def rect(self, x, y, w, h, color):
        self.rows.append(f"{color} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f".encode())

    def text(self, x, y, value, size=10, color=INK, bold=False):
        self.rows.append(f"BT /F{2 if bold else 1} {size} Tf {color} rg {x:.2f} {y:.2f} Td (".encode()
                         + pdf_string(str(value)) + b") Tj ET")

    def new_page(self):
        if self.rows:
            self.pages.append(self.rows)
        self.rows = []
        self.rect(0, 773, 595, 69, INK)
        self.rect(0, 769, 595, 4, ACCENT)
        self.text(42, 812, "CLUTCH", 16, WHITE, True)
        self.text(42, 790, "DEVSECOPS  /  SECURITY AUDIT", 10, "0.87 0.89 0.92", True)
        self.text(487, 812, VERSION, 11, WHITE, True)
        self.y = 742
        self.alternate = False

    def ensure(self, height):
        if self.y - height < 55:
            self.new_page()
            return True
        return False

    @staticmethod
    def row_height(value):
        return 13 * len(pdf_wrap(value, 491, 9.5)) + 11

    def section(self, title, values=()):
        # Keep small sections intact; otherwise keep the first short row with
        # its heading. This avoids orphaned headings and one-line final pages.
        heights = [self.row_height(value) for value in values]
        if heights and sum(heights) <= 165:
            self.ensure(42 + sum(heights))
        elif heights:
            self.ensure(42 + min(heights[0], 76))
        else:
            self.ensure(66)
        self.y -= 8
        self.rect(42, self.y-22, 511, 24, PAPER)
        self.rect(42, self.y-22, 3, 24, ACCENT)
        self.text(52, self.y-14, title, 12, INK, True)
        self.y -= 32
        self.alternate = False

    def paragraph(self, value, color=MUTED):
        for line in pdf_wrap(value, 505, 9.5):
            self.ensure(15)
            self.text(44, self.y-10, line, 9.5, color)
            self.y -= 13
        self.y -= 6

    def metric(self, x, value, label, detail):
        self.rect(x, self.y-77, 161, 77, PAPER)
        self.rect(x, self.y-3, 161, 3, RULE)
        self.text(x+12, self.y-17, label, 8, MUTED, True)
        self.text(x+12, self.y-43, value, 20, INK, True)
        self.text(x+12, self.y-63, detail, 8.5, MUTED)

    def table_header(self):
        self.rect(42, self.y-22, 511, 22, INK)
        for x, label in ((50,"CHECK"), (224,"STATE"), (307,"FINDINGS"), (373,"SCOPE")):
            self.text(x, self.y-14, label, 8, WHITE, True)
        self.y -= 25

    def evidence_row(self, signal):
        values = [signal["name"], "Observed" if signal["state"]=="observed" else "Not checked",
                  str(signal["issues"]) if signal["issues"] is not None else "Unknown", signal["detail"]]
        blocks = [pdf_wrap(v,w,9) for v,w in zip(values,(166,75,59,172))]
        height = max(map(len,blocks))*12+12
        if self.ensure(height):
            self.table_header()
        if self.alternate:
            self.rect(42,self.y-height,511,height,PAPER)
        self.alternate = not self.alternate
        for i,(x,block) in enumerate(zip((50,224,307,373),blocks)):
            for j,line in enumerate(block):
                self.text(x,self.y-12-j*12,line,9,MUTED if i==3 else INK,bold=False)
        self.rect(42,self.y-height,511,0.5,RULE)
        self.y -= height

    def row(self, value):
        # Findings have visible severity labels as well as color, including in grayscale.
        first, _, _ = value.partition(" | ")
        severity = SEVERITY.get(first)
        lines = pdf_wrap(value, 491, 9.5)
        # Keep short evidence rows together; split genuinely long rows only.
        if len(lines) <= 5:
            self.ensure(self.row_height(value))
        i=0
        while i<len(lines):
            self.ensure(24)
            capacity=max(1,min(35,int((self.y-55-11)//13)))
            block=lines[i:i+capacity]
            height=len(block)*13+9
            if self.alternate or severity:
                self.rect(42,self.y-height,511,height,PAPER)
            if severity:
                self.rect(42,self.y-height,3,height,severity)
            self.alternate = not self.alternate
            for j,line in enumerate(block):
                self.text(52,self.y-11-13*j,line,9.5,severity if severity and i==j==0 else INK)
            self.rect(42,self.y-height,511,0.5,RULE)
            self.y-=height
            i+=len(block)
        self.y-=2

    def finish(self):
        if self.rows:
            self.pages.append(self.rows)
            self.rows = []
        for i,page in enumerate(self.pages,1):
            page.append(f"{RULE} rg 42 39 511 0.7 re f".encode())
            page.append(b"BT /F1 8 Tf "+MUTED.encode()+b" rg 42 25 Td (CLUTCH / Authorized assessment - review before sharing) Tj ET")
            page.append(b"BT /F2 8 Tf "+MUTED.encode()+f" rg 488 25 Td ({i} / {len(self.pages)}) Tj ET".encode())
        return self.pages


def to_pdf(report):
    """Generate an A4 audit report with a summary, evidence table and paginated detail."""
    layout=PdfLayout()
    score=report["posture"]
    layout.text(42,layout.y-13,"Security assessment",19,INK,True)
    layout.y-=29
    try:
        generated=datetime.fromisoformat(report["generated_at"]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError,TypeError):
        generated=str(report["generated_at"])
    layout.paragraph("Generated: "+generated)
    layout.paragraph("Repository scope: "+str((report.get("repository") or {}).get("repository","Not queried"))+
                     " | Local scope: "+str((report.get("local_audit") or {}).get("scope","Not scanned")))
    layout.ensure(90)
    layout.metric(42,str(score["score"])+" / 100" if score["score"] is not None else "Not measured","EVIDENCE INDEX","Not a security rating")
    layout.metric(217,f"{score['observed']} / {score['total']}","CHECKS OBSERVED","Available evidence")
    layout.metric(392,str(score["total"]-score["observed"]),"NOT OBSERVED","Excluded from index")
    layout.y-=90
    layout.section("Evidence and coverage")
    layout.paragraph(score["method"])
    layout.ensure(49)
    layout.table_header()
    for signal in score["signals"]:
        layout.evidence_row(signal)
    layout.y-=9
    # Reuse the canonical text sections so HTML/JSON/PDF cover the same evidence.
    sections = []
    detail = False
    for kind, value in report_lines(report):
        if kind == "heading" and value == "Repository and CI/CD":
            detail = True
        if not detail:
            continue
        if kind == "heading":
            sections.append((value, []))
        elif sections:
            sections[-1][1].append(value)
    for title, values in sections:
        layout.section(title, values)
        for value in values:
            layout.row(value)
    pages=layout.finish()
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",b"",
             b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
             b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
    kids=[]
    for commands in pages:
        page_id=len(objects)+1
        kids.append(f"{page_id} 0 R")
        stream=b"\n".join(commands)
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {page_id+1} 0 R >>".encode())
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
    # Reapply field selection at the disk boundary, including callers that
    # pass an earlier snapshot enriched with extra fields after construction.
    report = {
        "schema_version": 2,
        "generated_at": _text(report.get("generated_at")),
        "product": _text(report.get("product")),
        "repository": report.get("repository"),
        "local_audit": _local_metadata(report.get("local_audit")),
        "github_alerts": _alert_metadata(report.get("github_alerts")),
        "osv": report.get("osv"),
        "posture": report["posture"],
        "activity": report.get("activity", []),
        "limitations": report.get("limitations", []),
    }
    path=Path(path)
    suffix=path.suffix.lower()
    if suffix==".json":
        local = report["local_audit"]
        if local is not None:
            # Preserve the published schema v2 key for downstream JSON consumers.
            # Internally, the list contains only credential location evidence.
            report["local_audit"] = {
                "scope": local["scope"], "state": local["state"],
                "secrets": local["credential_evidence"],
                "code": local["code"], "packages": local["packages"],
                "dependency_skips": local["dependency_skips"], "coverage": local["coverage"],
            }
        path.write_text(json.dumps(report,indent=2,ensure_ascii=True),encoding="utf-8")
    elif suffix==".html":
        path.write_text(to_html(report),encoding="utf-8")
    elif suffix==".pdf":
        path.write_bytes(to_pdf(report))
    else:
        raise ValueError("Choose .json, .html or .pdf")
