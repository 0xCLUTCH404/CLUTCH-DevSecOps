"""CLUTCH Security Dashboard: native Windows/Linux Tk UI; no runtime dependencies."""
from __future__ import annotations

import argparse
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from brand import CLUTCH_BRAND_DATA
from github_status import repo_path
from dashboard_core import get_repository, get_alerts, osv_audit, posture, workflow_stats, ServiceError, VERSION
from local_audit import inspect_local
from audit_report import snapshot, export

BG="#0e0e12"; SIDEBAR="#15151b"; PANEL="#1a1a22"; EDGE="#2a2a35"
RED="#ee3148"; WHITE="#f3f2f6"; MUTED="#a2a2b3"; GREEN="#48d6a0"; AMBER="#f7be62"
COLORS={"critical":"#f33b52","high":"#fc8055","medium":"#e7b54a","low":"#8a9eb6","unknown":"#9493a7"}
NAV=[("Overview","Overview"),("Repositories","Repositories"),("CI/CD Monitor","CI/CD Monitor"),
     ("Security Alerts","Security Alerts"),("Vulnerability Scanner","Vulnerability Scanner"),
     ("Dependency Scanner","Dependency Scanner"),("Secret Scanner","Secret Scanner"),
     ("Code Analysis","Code Analysis"),("Security Score","Security Score"),("Audit Reports","Audit Reports"),
     ("Activity Monitor","Activity Monitor"),("Settings","Settings")]
DESCRIPTIONS={
    "Overview":"Selected repository and independent local project review.",
    "Repositories":"Read-only public metadata; authorized private access is optional.",
    "CI/CD Monitor":"Up to 30 recent runs on the repository's default branch.",
    "Security Alerts":"Open Dependabot, code scanning and secret scanning alerts, if accessible.",
    "Vulnerability Scanner":"Known OSV vulnerabilities and accessible GitHub security alerts.",
    "Dependency Scanner":"Inventory of exact versions from supported local manifests.",
    "Secret Scanner":"Credential pattern review; matched values are never displayed or exported.",
    "Code Analysis":"Non-executing Python AST review of selected high-risk API calls.",
    "Security Score":"Evidence index with explicit coverage. Not a security certification.",
    "Audit Reports":"Export a snapshot of the selected repository and independent local scan.",
    "Activity Monitor":"Actions in this session. No background telemetry or persistent token storage.",
    "Settings":"Connection preferences and session privacy.",
}


class Dashboard:
    def __init__(self,root):
        self.root=root
        self.events=queue.Queue()
        self.repos={}
        self.alerts={}
        self.local=None
        self.osv=None
        self.active_repo=""
        self.history=[]
        self.page="Overview"
        self.busy=False
        self.filter_severity=""
        self.repo_input=tk.StringVar(root,value="0xCLUTCH404/CLUTCH-DevSecOps")
        self.folder=tk.StringVar(root)
        self.exclude=tk.StringVar(root)
        self.token=tk.StringVar(root)
        self.reduce_motion=tk.BooleanVar(root,value=False)
        self.status=tk.StringVar(root,value="Ready • No data loaded")
        self.brand=tk.PhotoImage(master=root,data=CLUTCH_BRAND_DATA)
        root.iconphoto(True,self.brand)
        root.title("CLUTCH Security Dashboard " + VERSION)
        root.geometry("1320x850")
        root.minsize(1000,700)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.styles()
        self.sidebar=tk.Frame(root,bg=SIDEBAR,width=222,highlightthickness=1,highlightbackground=EDGE)
        self.sidebar.pack(side="left",fill="y")
        self.sidebar.pack_propagate(False)
        brand=tk.Frame(self.sidebar,bg=SIDEBAR)
        brand.pack(fill="x",padx=15,pady=(20,22))
        tk.Label(brand,image=self.brand,bg=SIDEBAR).pack(side="left",padx=(0,8))
        names=tk.Frame(brand,bg=SIDEBAR); names.pack(side="left")
        tk.Label(names,text="CLUTCH",font=("Segoe UI",18,"bold"),fg=WHITE,bg=SIDEBAR).pack(anchor="w")
        tk.Label(names,text="SECURITY DASHBOARD",font=("Segoe UI",8,"bold"),fg=RED,bg=SIDEBAR).pack(anchor="w")
        self.nav={}
        for i,(name,_) in enumerate(NAV):
            if i in (0,4,8,11):
                tk.Label(self.sidebar,text={0:"WORKSPACE",4:"ASSESSMENT",8:"INSIGHTS",11:"PREFERENCES"}[i],
                         fg=MUTED,bg=SIDEBAR,font=("Segoe UI",8,"bold")).pack(anchor="w",padx=17,pady=(11,4))
            btn=tk.Button(self.sidebar,text=name,anchor="w",relief="flat",bd=0,highlightthickness=0,
                          padx=15,pady=5,bg=SIDEBAR,fg=MUTED,activebackground="#29222b",activeforeground=WHITE,
                          font=("Segoe UI",10),command=lambda n=name:self.navigate(n))
            btn.pack(fill="x",padx=8,pady=1)
            btn.bind("<Enter>",lambda e,n=name:self.hover(n,True)); btn.bind("<Leave>",lambda e,n=name:self.hover(n,False))
            self.nav[name]=btn
        tk.Label(self.sidebar,text=VERSION + "  /  LOCAL-FIRST",fg=MUTED,bg=SIDEBAR,font=("Segoe UI",8)).pack(side="bottom",pady=14)
        area=tk.Frame(root,bg=BG);area.pack(fill="both",expand=True)
        top=tk.Frame(area,bg=SIDEBAR,highlightthickness=1,highlightbackground=EDGE)
        top.pack(fill="x")
        self.breadcrumb=tk.Label(top,text="Workspace / Overview",fg=MUTED,bg=SIDEBAR,font=("Segoe UI",10))
        self.breadcrumb.pack(side="left",padx=18,pady=12)
        self.scope=tk.Label(top,text="No repository selected",fg=WHITE,bg=SIDEBAR,font=("Segoe UI",10,"bold"))
        self.scope.pack(side="right",padx=18)
        footer=tk.Frame(area,bg=SIDEBAR)
        footer.pack(side="bottom",fill="x")
        tk.Label(footer,textvariable=self.status,fg=MUTED,bg=SIDEBAR,font=("Segoe UI",9),anchor="w").pack(side="left",padx=16,pady=9,fill="x",expand=True)
        self.progress=ttk.Progressbar(footer,mode="indeterminate",length=150)
        self.progress.pack(side="right",padx=16)
        body=tk.Frame(area,bg=BG);body.pack(fill="both",expand=True)
        self.canvas=tk.Canvas(body,bg=BG,highlightthickness=0)
        sc=ttk.Scrollbar(body,orient="vertical",command=self.canvas.yview)
        sc.pack(side="right",fill="y");self.canvas.pack(side="left",fill="both",expand=True)
        self.canvas.configure(yscrollcommand=sc.set)
        self.page_frame=tk.Frame(self.canvas,bg=BG)
        self.window=self.canvas.create_window((0,0),window=self.page_frame,anchor="nw")
        self.page_frame.bind("<Configure>",lambda e:self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",lambda e:self.canvas.itemconfigure(self.window,width=e.width))
        self.canvas.bind("<MouseWheel>",self.wheel)
        self.canvas.bind("<Button-4>",lambda e:self.canvas.yview_scroll(-3,"units"))
        self.canvas.bind("<Button-5>",lambda e:self.canvas.yview_scroll(3,"units"))
        root.bind("<Control-r>",lambda e:self.refresh())
        root.bind("<Control-l>",lambda e:self.navigate("Repositories"))
        self.render()
        self.poll_id=root.after(90,self.poll)

    def styles(self):
        st=ttk.Style(self.root);st.theme_use("clam")
        st.configure(".",font=("Segoe UI",10))
        st.configure("TButton",background="#292932",foreground=WHITE,borderwidth=0,padding=(11,8))
        st.map("TButton",background=[("active","#3a3944"),("disabled","#25252c")],foreground=[("disabled",MUTED)])
        st.configure("Accent.TButton",background=RED,foreground=WHITE,font=("Segoe UI",10,"bold"))
        st.map("Accent.TButton",background=[("active","#c82439"),("disabled","#542d36")])
        st.configure("TEntry",fieldbackground="#101016",foreground=WHITE,insertcolor=WHITE,padding=7,bordercolor=EDGE)
        st.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=WHITE,borderwidth=0,rowheight=29)
        st.configure("Treeview.Heading",background="#262630",foreground=MUTED,relief="flat",font=("Segoe UI",9,"bold"))
        st.map("Treeview",background=[("selected","#6b2635")],foreground=[("selected",WHITE)])
        st.configure("TScrollbar",background="#34343e",troughcolor=BG,borderwidth=0,arrowsize=12)
        st.configure("Horizontal.TProgressbar",background=RED,troughcolor="#292933",borderwidth=0)
        st.configure("TCheckbutton",background=PANEL,foreground=WHITE)
        st.map("TCheckbutton",background=[("active",PANEL)])

    def wheel(self,e):
        if e.delta:
            self.canvas.yview_scroll(-max(1,abs(e.delta)//120)*(1 if e.delta>0 else -1)*3,"units")

    def hover(self,name,active):
        if name!=self.page:
            self.nav[name].configure(bg="#24242e" if active else SIDEBAR,fg=WHITE if active else MUTED)

    def navigate(self,page):
        self.page=page
        if page!="Vulnerability Scanner":
            self.filter_severity=""
        self.render()

    def frame(self,parent,**kw):
        return tk.Frame(parent,bg=PANEL,highlightthickness=1,highlightbackground=EDGE,**kw)

    def label(self,parent,text,size=10,color=WHITE,bold=False,bg=BG,**kw):
        return tk.Label(parent,text=text,fg=color,bg=bg,font=("Segoe UI",size,"bold" if bold else "normal"),anchor="w",justify="left",**kw)

    def button(self,parent,text,command,accent=False):
        return ttk.Button(parent,text=text,command=command,style="Accent.TButton" if accent else "TButton")

    def section(self,parent,title,description=None):
        box=self.frame(parent)
        box.pack(fill="x",pady=(0,12))
        inside=tk.Frame(box,bg=PANEL);inside.pack(fill="both",expand=True,padx=15,pady=13)
        self.label(inside,title,12,WHITE,True,PANEL).pack(anchor="w")
        if description:
            self.label(inside,description,9,MUTED,False,PANEL,wraplength=730).pack(anchor="w",pady=(2,10))
        return inside

    def cards(self, parent, entries):
        row=tk.Frame(parent,bg=BG);row.pack(fill="x",pady=(0,12))
        for i,(label,value,detail,color) in enumerate(entries):
            row.columnconfigure(i,weight=1,uniform="cards")
            card=self.frame(row);card.grid(row=0,column=i,sticky="nsew",padx=(0 if i==0 else 6,0 if i==len(entries)-1 else 6))
            box=tk.Frame(card,bg=PANEL);box.pack(fill="both",expand=True,padx=14,pady=13)
            self.label(box,label,9,MUTED,True,PANEL).pack(anchor="w")
            self.label(box,str(value),24,color,True,PANEL).pack(anchor="w",pady=(7,4))
            self.label(box,detail,9,MUTED,False,PANEL,wraplength=180).pack(anchor="w")

    def table(self,parent,columns,rows,height=10):
        """Searchable, sortable, horizontally scrollable table; retains full row text."""
        toolbar=tk.Frame(parent,bg=PANEL);toolbar.pack(fill="x",pady=(7,6))
        self.label(toolbar,"Filter",9,MUTED,False,PANEL).pack(side="left",padx=(0,9))
        search=tk.StringVar(toolbar)
        ttk.Entry(toolbar,textvariable=search,width=27).pack(side="left")
        cnt=self.label(toolbar,"",9,MUTED,False,PANEL);cnt.pack(side="right")
        box=tk.Frame(parent,bg=PANEL);box.pack(fill="both",expand=True)
        keys=[str(i) for i in range(len(columns))]
        tv=ttk.Treeview(box,columns=keys,show="headings",height=height,selectmode="browse")
        v=ttk.Scrollbar(box,orient="vertical",command=tv.yview);v.pack(side="right",fill="y")
        h=ttk.Scrollbar(box,orient="horizontal",command=tv.xview);h.pack(side="bottom",fill="x")
        tv.configure(yscrollcommand=v.set,xscrollcommand=h.set);tv.pack(fill="both",expand=True)
        tv.tag_configure("odd",background="#1d1d26")
        for sev,color in COLORS.items():
            tv.tag_configure(sev,foreground=color)
        data=[tuple("" if x is None else str(x) for x in r) for r in rows]
        state={"sort":None,"reverse":False,"shown":[]}
        def refresh():
            term=search.get().casefold()
            shown=[r for r in data if term in " ".join(r).casefold()]
            if state["sort"] is not None:
                idx=state["sort"]
                shown.sort(key=lambda r:r[idx].casefold(),reverse=state["reverse"])
            state["shown"]=shown
            tv.delete(*tv.get_children())
            for i,r in enumerate(shown):
                tags=["odd"] if i%2 else []
                if r and r[0] in COLORS: tags.append(r[0])
                tv.insert("","end",iid=str(i),values=r,tags=tags)
            cnt.configure(text=f"{len(shown)} / {len(data)} rows")
        def sort(i):
            state["reverse"]=not state["reverse"] if state["sort"]==i else False
            state["sort"]=i;refresh()
        for i,(name,width) in enumerate(columns):
            tv.heading(str(i),text=name,command=lambda j=i:sort(j))
            tv.column(str(i),width=width,minwidth=60,stretch=i==len(columns)-1,anchor="w")
        def copy():
            selected=tv.selection()
            if selected:
                self.root.clipboard_clear()
                self.root.clipboard_append(" | ".join(state["shown"][int(selected[0])]))
                self.status.set("Selected row copied")
        self.button(toolbar,"Copy selected",copy).pack(side="left",padx=8)
        search.trace_add("write",lambda *a:refresh())
        refresh()
        return tv,state

    def empty(self,parent,message):
        self.label(parent,message,10,MUTED,False,PANEL,wraplength=730).pack(anchor="w",pady=(15,16))

    def get_current(self):
        return self.repos.get(self.active_repo)

    def get_current_alerts(self):
        return self.alerts.get(self.active_repo)

    def render(self):
        for name,btn in self.nav.items():
            btn.configure(bg="#44232d" if name==self.page else SIDEBAR,
                          fg=WHITE if name==self.page else MUTED)
        self.breadcrumb.configure(text="Workspace  /  "+self.page)
        self.scope.configure(text=self.active_repo or "No repository selected")
        for item in self.page_frame.winfo_children():
            item.destroy()
        content=tk.Frame(self.page_frame,bg=BG)
        content.pack(fill="both",expand=True,padx=22,pady=20)
        head=tk.Frame(content,bg=BG);head.pack(fill="x",pady=(0,15))
        self.label(head,self.page,25,WHITE,True).pack(anchor="w")
        self.label(head,DESCRIPTIONS[self.page],10,MUTED,wraplength=770).pack(anchor="w",pady=(4,0))
        handlers={"Overview":self.overview,"Repositories":self.repositories,"CI/CD Monitor":self.ci,
                  "Security Alerts":self.security_alerts,"Vulnerability Scanner":self.vulnerabilities,
                  "Dependency Scanner":self.dependencies,"Secret Scanner":lambda p:self.local_findings(p,"credential_evidence"),
                  "Code Analysis":lambda p:self.local_findings(p,"code"),"Security Score":self.score,
                  "Audit Reports":self.reports,"Activity Monitor":self.activity,"Settings":self.settings}
        handlers[self.page](content)
        self.canvas.yview_moveto(0)

    def chart(self,parent,values,action):
        width=500;height=34*len(values)+10
        c=tk.Canvas(parent,bg=PANEL,height=height,width=width,highlightthickness=0)
        c.pack(fill="x",pady=(8,0))
        maxvalue=max([n for _,n,_ in values]+[1])
        bars=[]
        for i,(label,n,color) in enumerate(values):
            y=i*34+9
            c.create_text(0,y+9,text=label,fill=MUTED,anchor="w",font=("Segoe UI",9))
            c.create_rectangle(125,y,405,y+18,fill="#2c2c37",outline="")
            bar=c.create_rectangle(125,y,125,y+18,fill=color,outline="",tags=(f"bar{i}",))
            bars.append((bar,125+280*n/maxvalue,y))
            c.create_text(425,y+9,text=str(n),fill=WHITE,anchor="w",font=("Segoe UI",10,"bold"))
            c.tag_bind(f"bar{i}","<Button-1>",lambda e,l=label:action(l))
            c.tag_bind(f"bar{i}","<Enter>",lambda e:c.configure(cursor="hand2"))
            c.tag_bind(f"bar{i}","<Leave>",lambda e:c.configure(cursor=""))
        def anim(step=0):
            if not c.winfo_exists():return
            fraction=1 if self.reduce_motion.get() else min(1,step/12)
            for bar,end,y in bars:
                c.coords(bar,125,y,125+(end-125)*fraction,y+18)
            if fraction<1:self.root.after(16,lambda:anim(step+1))
        anim()

    def has_vuln_data(self):
        return (self.osv or {}).get("state") in ("complete","partial") or any(
            x.get("state") in ("complete","partial") for x in (self.get_current_alerts() or {}).get("sources",{}).values())

    def overview(self,p):
        repo=self.get_current() or {}
        stats=workflow_stats(repo)
        index=posture(repo,self.local,self.get_current_alerts(),self.osv)
        allv=self.vuln_rows()
        hero=self.section(p,"Repository supervision","Refresh a repository, or scan a local project independently.")
        line=tk.Frame(hero,bg=PANEL);line.pack(fill="x")
        self.button(line,"Manage repositories",lambda:self.navigate("Repositories"),True).pack(side="left")
        self.button(line,"Scan local project",lambda:self.navigate("Secret Scanner")).pack(side="left",padx=7)
        self.button(line,"Refresh selected",self.refresh).pack(side="left")
        self.cards(p,[("EVIDENCE INDEX",index["score"] if index["score"] is not None else "—",f"{index['observed']}/{index['total']} checks observed",WHITE),
                      ("CI SUCCESS",f"{stats['rate']}%" if stats["rate"] is not None else "—","Decisive recent runs only",GREEN if stats["rate"] is not None else WHITE),
                      ("KNOWN FINDINGS",len(allv) if self.has_vuln_data() else "—","Returned alerts / OSV records",RED if allv else WHITE),
                      ("DEPENDENCIES",len(self.local["packages"]) if self.local else "—","Exact local versions",WHITE)])
        panel=self.section(p,"Recent workflow outcomes")
        if repo.get("workflows",{}).get("state")=="complete" and repo["workflows"]["runs"]:
            self.chart(panel,[("Success",stats["success"],GREEN),("Failure",stats["failure"],RED),
                              ("Pending",stats["pending"],AMBER),("Other",stats["other"],MUTED)],lambda x:self.navigate("CI/CD Monitor"))
        else:self.empty(panel,"No workflow samples available yet.")
        panel=self.section(p,"Security findings by severity","Click a bar to filter findings. Unknown means no source severity was available.")
        if self.has_vuln_data():
            self.chart(panel,[(s,sum(f.get("severity")==s for f in allv),COLORS[s]) for s in COLORS],self.select_severity)
        else:self.empty(panel,"Run an OSV check or load authorized GitHub alerts.")

    def select_severity(self,value):
        self.filter_severity=value
        self.navigate("Vulnerability Scanner")

    def repositories(self,p):
        box=self.section(p,"Load repository","Enter owner/name. A session token is optional for public metadata.")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x")
        ttk.Entry(row,textvariable=self.repo_input).pack(side="left",fill="x",expand=True,padx=(0,8))
        self.button(row,"Load repository",self.load_repository,True).pack(side="left")
        box=self.section(p,"Tracked repositories","Double-click a row to select; refreshes replace its cached snapshot.")
        tv,state=self.table(box,[("Repository",250),("Branch",110),("Stars",80),("Forks",80),("License",100),("CI source",130)],
            [(k,r["default_branch"],r["stars"],r["forks"],r["license"] or "Unknown",r["workflows"]["state"]) for k,r in self.repos.items()],6)
        def select(e=None):
            selected=tv.selection()
            if selected:
                self.active_repo=state["shown"][int(selected[0])][0]
                self.repo_input.set(self.active_repo)
                self.render()
        tv.bind("<Double-1>",select)
        self.button(box,"Select highlighted repository",select).pack(anchor="w",pady=(8,0))
        if self.get_current():
            r=self.get_current()
            self.cards(p,[("STARS",r["stars"] if r["stars"] is not None else "—","Public metadata",WHITE),
                          ("FORKS",r["forks"] if r["forks"] is not None else "—","Repository forks",WHITE),
                          ("OPEN ITEMS",r["open_issues_and_prs"] if r["open_issues_and_prs"] is not None else "—","Issues + pull requests",WHITE)])
            box=self.section(p,"Selected repository")
            self.label(box,f"{r['repository']}  |  {r['default_branch']}  |  {r['license'] or 'License unknown'}",11,WHITE,True,PANEL,wraplength=720).pack(anchor="w")
            self.label(box,f"Retrieved: {r.get('retrieved_at','Unknown')}",9,MUTED,False,PANEL).pack(anchor="w",pady=4)
            self.label(box,f"Last push: {r['last_push'] or 'Unknown'} | Archived: {r['archived']} | Private: {r['private']}",9,MUTED,False,PANEL).pack(anchor="w",pady=4)

    def ci(self,p):
        r=self.get_current() or {}; flow=r.get("workflows",{});s=workflow_stats(r)
        self.cards(p,[("SUCCESS",s["success"] if flow.get("state")=="complete" else "—","Recent completed",GREEN),
                      ("FAILURE",s["failure"] if flow.get("state")=="complete" else "—","Failed / timed out",RED),
                      ("PENDING",s["pending"] if flow.get("state")=="complete" else "—","Not completed",AMBER),
                      ("SUCCESS RATE",f"{s['rate']}%" if s["rate"] is not None else "—","Success / decisive runs",WHITE)])
        box=self.section(p,"Workflow runs",flow.get("reason") or flow.get("scope") or "Load a repository to query workflow runs.")
        self.button(box,"Refresh repository",self.refresh,True).pack(anchor="w")
        self.table(box,[("Workflow",225),("Event",95),("Status",110),("Conclusion",120),("Created",175),("Commit",110)],
                   [(x["name"],x["event"],x["status"],x["conclusion"] or "—",x["created_at"],x["head_sha"][:12]) for x in flow.get("runs",[])],13)

    def security_alerts(self,p):
        box=self.section(p,"Authorized alert sources","Requires a fine-grained GitHub token with appropriate read permissions and feature availability. Credential alerts show only references; values and provider labels are withheld.")
        self.button(box,"Fetch open alerts",self.load_alerts,True).pack(anchor="w")
        alert=self.get_current_alerts() or {}
        for source in ("Dependabot","Code scanning","Secret scanning"):
            v=alert.get("sources",{}).get(source,{})
            self.label(box,f"{source}  •  {v.get('state','Not queried')}  {v.get('count','')}  {v.get('reason','')}",10,MUTED,False,PANEL,wraplength=720).pack(anchor="w",pady=(6,0))
        box=self.section(p,"Returned alerts","Up to 100 open alerts per source; partial or inaccessible sources are explicitly marked.")
        self.table(box,[("Severity",95),("Source",130),("Number",80),("ID",160),("Summary",360)],
                   [(f["severity"],f["source"],f["number"],f["id"],f["title"]) for f in alert.get("findings",[])],13)

    def vuln_rows(self):
        return list((self.get_current_alerts() or {}).get("findings",[]))+list((self.osv or {}).get("findings",[]))

    def vulnerabilities(self,p):
        allv=self.vuln_rows()
        self.cards(p,[(s.upper(),sum(f.get("severity")==s for f in allv) if self.has_vuln_data() else "—","Returned findings",COLORS[s]) for s in ("critical","high","medium","unknown")])
        box=self.section(p,"Known vulnerabilities","Local exact versions matched against OSV; GitHub alerts may overlap. Counts are records, not unique vulnerabilities.")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x")
        self.button(row,"Check dependencies in OSV",self.check_osv,True).pack(side="left")
        self.button(row,"Fetch GitHub alerts",self.load_alerts).pack(side="left",padx=7)
        self.label(box,f"OSV: {(self.osv or {}).get('state','Not queried')} • {(self.osv or {}).get('reason','')}",9,MUTED,False,PANEL,wraplength=700).pack(anchor="w",pady=5)
        self.label(box,"GitHub: "+", ".join(f"{k}={v.get('state')}" for k,v in (self.get_current_alerts() or {}).get("sources",{}).items()) if self.get_current_alerts() else "GitHub: Not queried",9,MUTED,False,PANEL,wraplength=700).pack(anchor="w")
        if self.filter_severity:
            self.button(box,"Clear "+self.filter_severity+" filter",lambda:self.select_severity("")).pack(anchor="w")
            allv=[f for f in allv if f["severity"]==self.filter_severity]
        self.table(box,[("Severity",95),("Source",110),("ID",160),("Package / version",175),("Summary",325)],
                   [(f["severity"],f["source"],f.get("id",""),(f.get("package","")+" "+f.get("version","")).strip(),f["title"]) for f in allv],13)

    def local_controls(self,p):
        box=self.section(p,"Local project","Select a directory you own or are authorized to review. The scan does not execute project code.")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x",pady=(0,7))
        ttk.Entry(row,textvariable=self.folder).pack(side="left",fill="x",expand=True,padx=(0,8))
        self.button(row,"Browse",self.browse).pack(side="left")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x")
        self.label(row,"Exclude extra folder",9,MUTED,False,PANEL).pack(side="left",padx=(0,8))
        ttk.Entry(row,textvariable=self.exclude,width=24).pack(side="left")
        self.button(row,"Run local review",self.scan,True).pack(side="right")
        if self.local:
            c=self.local["coverage"]
            self.label(box,f"Scope: {self.local['scope']} | {self.local['state']} | {c['files']} files | {c['truncated']} truncated | {c['errors']} errors | {c['skipped']} skipped",9,MUTED,False,PANEL,wraplength=740).pack(anchor="w",pady=(9,0))
        return box

    def dependencies(self,p):
        self.local_controls(p)
        box=self.section(p,"Inventory","Exact Python and npm pins, plus public crates.io packages in Cargo.lock (Python 3.11+). Unsupported entries are not assessed.")
        if self.local is not None:
            self.label(box,f"{len(self.local['packages'])} exact versions | {self.local['dependency_skips']} unresolved / unsupported entries",10,WHITE,True,PANEL).pack(anchor="w")
        self.button(box,"Query OSV for exact versions",self.check_osv,True).pack(anchor="w",pady=(7,0))
        self.table(box,[("Ecosystem",100),("Package",240),("Version",140),("Manifest",300)],
                   [(d["ecosystem"],d["name"],d["version"],d["source"]) for d in (self.local or {}).get("packages",[])],10)

    def local_findings(self,p,kind):
        self.local_controls(p)
        rows=(self.local or {}).get(kind,[])
        descriptor="Potential secret markers — no credential values" if kind=="credential_evidence" else "Python AST review — findings require manual validation"
        box=self.section(p,descriptor,"No conclusions are drawn about files outside the selected scan limits.")
        self.label(box,f"{len(rows)} finding" + ("s" if len(rows)!=1 else "") if self.local else "Not scanned",11,RED if rows else MUTED,True,PANEL).pack(anchor="w")
        self.table(box,[("Severity",100),("Path",290),("Line",80),("Rule",250)],
                   [(f["severity"],f["path"],f["line"],f["rule"]) for f in rows],12)

    def score(self,p):
        s=posture(self.get_current(),self.local,self.get_current_alerts(),self.osv)
        self.cards(p,[("EVIDENCE INDEX",s["score"] if s["score"] is not None else "—","Not a security rating",WHITE),
                      ("OBSERVED",str(s["observed"])+"/"+str(s["total"]),"Coverage of this index",WHITE),
                      ("NOT OBSERVED",s["total"]-s["observed"],"Excluded from scoring",AMBER)])
        box=self.section(p,"Scoring methodology",s["method"])
        self.table(box,[("Check",230),("State",130),("Findings / failures",130),("Scope",300)],
                   [(x["name"],x["state"],x["issues"] if x["issues"] is not None else "Unknown",x["detail"]) for x in s["signals"]],8)

    def reports(self,p):
        box=self.section(p,"Export audit snapshot","PDF, standalone HTML and structured JSON. Review reports before sharing, especially private repository metadata and paths.")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x")
        for i,fmt in enumerate(("pdf","html","json")):
            self.button(row,"Export "+fmt.upper(),lambda f=fmt:self.save(f),i==0).pack(side="left",padx=(0,8))
        box=self.section(p,"Included sources")
        for name,present in (("Repository metadata + CI/CD",self.get_current()),("GitHub security alerts",self.get_current_alerts()),("Local patterns, code + inventory",self.local),("OSV vulnerabilities",self.osv),("Session activity",self.history)):
            self.label(box,("Included" if present else "Not loaded")+"  /  "+name,11,GREEN if present else MUTED,False,PANEL).pack(anchor="w",pady=6)
        self.label(box,"PDF uses a standard Latin font; unsupported characters may be replaced. HTML and JSON preserve Unicode.",9,MUTED,False,PANEL,wraplength=720).pack(anchor="w",pady=8)

    def activity(self,p):
        box=self.section(p,"Session activity","Bounded to the latest 200 events; export an audit report to retain history.")
        self.table(box,[("Time",180),("Action",310),("Status",285)],
                   [(a["time"],a["action"],a["status"]) for a in reversed(self.history)],16)

    def settings(self,p):
        box=self.section(p,"GitHub REST API","Optional fine-grained read-only token. It is held in memory for the session, never written to disk or exported. Only sent to api.github.com.")
        row=tk.Frame(box,bg=PANEL);row.pack(fill="x")
        ttk.Entry(row,textvariable=self.token,show="•").pack(side="left",fill="x",expand=True,padx=(0,8))
        self.button(row,"Forget token",self.forget_token).pack(side="left")
        self.button(box,"Load / verify repository access",lambda: self.load_repository(),True).pack(anchor="w",pady=(9,0))
        self.label(box,"Uses the owner/repository entered on the Repositories page. Successful metadata access does not guarantee access to security alerts.",9,MUTED,False,PANEL,wraplength=730).pack(anchor="w",pady=(4,0))
        self.label(box,"Public repository metadata works without a token. Alerts need appropriate repository and feature permissions.",9,MUTED,False,PANEL,wraplength=730).pack(anchor="w",pady=(7,0))
        box=self.section(p,"Display")
        ttk.Checkbutton(box,text="Reduce chart animation",variable=self.reduce_motion).pack(anchor="w")
        box=self.section(p,"Session privacy","Clear all cached repository data, local findings, OSV results, token and activity. Export first if needed.")
        self.button(box,"Clear session",self.clear_session).pack(anchor="w")
        box=self.section(p,"OSV API","Dependency vulnerability lookups are optional and require explicit consent. No API key is needed. Only exact package identifiers and versions are transmitted.")
        self.label(box,"CLUTCH-DevSecOps " + VERSION + " • Local-first dashboard",10,MUTED,False,PANEL).pack(anchor="w")

    def record(self,action,status):
        self.history.append({"time":datetime.now().astimezone().isoformat(timespec="seconds"),"action":action,"status":status})
        self.history=self.history[-200:]

    def work(self,action,function,success):
        if self.busy:
            self.status.set("An operation is already running")
            return
        self.busy=True
        self.status.set(action+"…")
        self.progress.start(14)
        self.record(action,"Started")
        def run():
            try:self.events.put((action,success,function(),None))
            except (ServiceError,ValueError,OSError) as exc:self.events.put((action,success,None,str(exc)))
            except Exception:
                self.events.put((action,success,None,"Unexpected operation error; no result was recorded"))
        threading.Thread(target=run,daemon=True).start()

    def poll(self):
        try:action,success,value,error=self.events.get_nowait()
        except queue.Empty:pass
        else:
            self.busy=False;self.progress.stop()
            if error:
                self.record(action,"Failed: "+error);self.status.set(error)
                messagebox.showerror("CLUTCH Security Dashboard",error,parent=self.root)
            else:
                success(value)
                self.record(action,"Completed; see source states")
                self.status.set(action+" completed • review coverage")
            self.render()
        self.poll_id=self.root.after(90,self.poll)

    def load_repository(self):
        name=self.repo_input.get().strip()
        try:repo_path(name)
        except ValueError as exc:
            self.status.set(str(exc));return
        token=self.token.get().strip()
        def accept(value):
            canonical=value["repository"]
            self.repos[canonical]=value;self.active_repo=canonical
            self.repo_input.set(canonical)
        self.work("Fetch GitHub repository",lambda:get_repository(name,token),accept)

    def refresh(self):
        if self.active_repo:
            self.repo_input.set(self.active_repo);self.load_repository()
        else:self.navigate("Repositories")

    def load_alerts(self):
        if not self.active_repo:
            self.status.set("Select a repository first");self.navigate("Repositories");return
        token=self.token.get().strip()
        if not token:
            self.status.set("Enter an authorized token to query security alerts");self.navigate("Settings");return
        name=self.active_repo
        self.work("Fetch GitHub security alerts",lambda:get_alerts(name,token),lambda v:self.alerts.__setitem__(name,v))

    def browse(self):
        folder=filedialog.askdirectory(parent=self.root)
        if folder:self.folder.set(folder)

    def scan(self):
        if not self.folder.get().strip():
            self.status.set("Select a local project directory");return
        path=self.folder.get()
        excluded=(self.exclude.get().strip(),) if self.exclude.get().strip() else ()
        def accept(result):
            self.local=result;self.osv=None
        self.work("Review local project",lambda:inspect_local(path,excluded),accept)

    def check_osv(self):
        if self.busy:
            self.status.set("An operation is already running");return
        if not self.local or not self.local["packages"]:
            self.status.set("Scan a local project with supported exact versions first");self.navigate("Dependency Scanner");return
        if not messagebox.askyesno("Query OSV","Send package names, exact versions and ecosystems from the selected local inventory to api.osv.dev? No paths or file contents are sent.",parent=self.root):
            return
        packages=list(self.local["packages"])
        self.work("Query OSV vulnerabilities",lambda:osv_audit(packages),lambda v:setattr(self,"osv",v))

    def save(self,format):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension="."+format,
                  filetypes=[(format.upper()+" report","*."+format)],initialfile="CLUTCH-Security-Audit."+format)
        if not path:return
        try:
            if Path(path).suffix.lower()!="."+format:raise ValueError("Selected file extension does not match the report format")
            data=snapshot(self.get_current(),self.local,self.get_current_alerts(),self.osv,self.history)
            export(data,path);self.record("Export "+format.upper(),"Saved");self.status.set("Audit report saved")
        except (ValueError,OSError) as exc:
            messagebox.showerror("Export report",str(exc),parent=self.root)

    def forget_token(self):
        if self.busy:self.status.set("Wait until the current request finishes");return
        self.token.set("")
        self.status.set("Token cleared from the session field")

    def clear_session(self):
        if self.busy:self.status.set("Wait until the current operation finishes");return
        if not messagebox.askyesno("Clear session","Clear cached data and token?",parent=self.root):return
        self.token.set("");self.repos.clear();self.alerts.clear();self.active_repo=""
        self.local=self.osv=None;self.history.clear();self.folder.set("");self.exclude.set("");self.repo_input.set("")
        self.status.set("Session cleared");self.render()

    def close(self):
        if self.busy:
            if not messagebox.askyesno("Operation running","Close the application? The current result will be discarded.",parent=self.root):return
        self.token.set("")
        self.root.after_cancel(self.poll_id)
        self.root.destroy()


def run():
    parser=argparse.ArgumentParser(description="CLUTCH Security Dashboard")
    parser.add_argument("--smoke",action="store_true",help="Construct and visit every dashboard page, then exit")
    args=parser.parse_args()
    root=tk.Tk()
    if args.smoke:root.withdraw()
    app=Dashboard(root)
    if args.smoke:
        app.reduce_motion.set(True)
        for name,_ in NAV:
            app.navigate(name);root.update_idletasks();root.update()
        # Exercise populated views with synthetic in-memory data. No live API.
        def iter_fetch(values):
            responses=iter(values)
            return lambda *a,**kw:next(responses)
        app.active_repo="fixture/project"
        app.repos[app.active_repo]=get_repository(app.active_repo,fetch=iter_fetch([
            {"full_name":"fixture/project","default_branch":"main","private":False,"stargazers_count":1},
            {"workflow_runs":[{"name":"CI","status":"completed","conclusion":"success"}]}]))
        app.alerts[app.active_repo]=get_alerts(app.active_repo,"fixture_token",fetch=iter_fetch([
            [{"number":1,"security_advisory":{"ghsa_id":"GHSA-fixture","severity":"high","summary":"Fixture"}}],[],[]]))
        app.local={"scope":"fixture","state":"complete","dependency_skips":0,
            "coverage":{"files":2,"text_files":2,"python_files":1,"bytes":100,"truncated":0,"errors":0,"skipped":0},
            "credential_evidence":[{"severity":"high","path":"fixture.txt","line":1,"rule":"fixture"}],"code":[],
            "packages":[{"ecosystem":"PyPI","name":"fixture-package","version":"1.0","source":"requirements.txt"}]}
        app.osv={"state":"complete","checked":1,"findings":[{"severity":"medium","source":"OSV","id":"GHSA-fixture","package":"fixture-package","version":"1.0","title":"Fixture"}]}
        app.record("Smoke test","Fixture")
        for name,_ in NAV:
            app.navigate(name);root.update_idletasks();root.update()
    if args.smoke:app.close()
    else:root.mainloop()


if __name__=="__main__":
    run()
