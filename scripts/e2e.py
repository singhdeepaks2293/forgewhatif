#!/usr/bin/env python3
import json, subprocess, sys, time, urllib.request, pathlib
root=pathlib.Path(__file__).resolve().parent.parent
bin=root/"target/debug/forgesimulator"
fails=0
def check(name,cond):
    global fails
    print(("PASS " if cond else "FAIL ")+name)
    if not cond: fails+=1
def run(*a): return subprocess.run([str(bin),*a],capture_output=True,text=True,cwd="/tmp")
r=run("check",str(root/"fixtures/poc-sample.json")); d=json.loads(r.stdout)
check("cli check poc verdict Unknown never Safe", d["verdict"]=="Unknown")
check("cli poc no model-gap", not [g for g in d["gaps"] if g["taxonomy"]=="model-gap"])
r=run("import",str(root/"fixtures/poc-sample.json"),"--store","/tmp/fs-store"); check("cli import",r.returncode==0)
stored=pathlib.Path("/tmp/fs-store/poc-sample.json").read_text(); check("stored redacted only","password" not in stored)
r=run("profile"); d=json.loads(r.stdout); check("cli profile matrix 24",len(d["capability_matrix"])==24)
for preset,exp in [("shutdown-uplink","Will-break"),("vlan-move","Will-break"),("acl-deny","Will-break"),
                   ("bgp-local-pref","Warning"),("static-route-remove","Warning")]:
    r=run("simulate",str(root/"fixtures/m2-sample.json"),"--preset",preset); d=json.loads(r.stdout)
    check(f"cli simulate {preset} predicted {exp} verdict Unknown-gated",
          d["predicted_outcome"]==exp and d["verdict"]=="Unknown")
r=run("simulate",str(root/"fixtures/m2-sample.json"),"--preset","shutdown-uplink","--lab-scope"); d=json.loads(r.stdout)
check("cli simulate lab-scope Will-break",d["verdict"]=="Will-break")
for mode,port in [([],18741),(["--no-ui"],18742)]:
    p=subprocess.Popen([str(bin),"serve","--port",str(port),*mode],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        ok=False
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=1) as resp:
                    ok=json.load(resp)["status"]=="ok"; break
            except Exception: time.sleep(0.1)
        check(f"serve {mode or 'ui'} health",ok)
        body=(root/"fixtures/broken-pbr.json").read_bytes()
        req=urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/check",data=body,headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=2) as resp: d=json.load(resp)
        check(f"serve {mode or 'ui'} check PBR Unknown",d["verdict"]=="Unknown" and "unsupported-config" in d["unknown_reasons"])
        snap=json.loads((root/"fixtures/m2-sample.json").read_text())
        body=json.dumps({"snapshot":snap,"preset":"acl-deny"}).encode()
        req=urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/simulate",data=body,headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=2) as resp: d=json.load(resp)
        check(f"serve {mode or 'ui'} simulate acl-deny",d["predicted_outcome"]=="Will-break" and d["verdict"]=="Unknown")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/",timeout=1); ui=True
        except Exception: ui=False
        check(f"serve {mode or 'ui'} root ui={not mode}",ui==(not mode))
    finally:
        p.terminate(); p.wait(timeout=5)
# --- M3: export contract, SQLite history/compare, RBAC, GUI both modes ---
import os, tempfile
db=os.path.join(tempfile.mkdtemp(),"fs.db")
r=run("molecule-export",str(root/"fixtures/m2-sample.json")); d=json.loads(r.stdout)
check("m3 molecule-export contract+source redaction", d["contract"]=="molecule-new-snapshot-export/1" and d["redaction"]["at_source"] is True)
r=run("import-export",str(root/"fixtures/molecule-export.json"),"--db",db); d=json.loads(r.stdout)
check("m3 cli import-export sqlite", r.returncode==0 and d["snapshot_id"]=="m2-sample")
r=run("import-export",str(root/"fixtures/molecule-export.json"),"--db",db,"--role","viewer")
check("m3 cli viewer import forbidden", r.returncode!=0)
r=run("simulate","m2-sample","--preset","shutdown-uplink","--db",db); d1=json.loads(r.stdout)
check("m3 cli simulate stored Unknown-gated", d1["predicted_outcome"]=="Will-break" and d1["verdict"]=="Unknown" and d1["run_id"])
r=run("simulate","m2-sample","--preset","shutdown-uplink","--db",db,"--lab-scope"); d2=json.loads(r.stdout)
r=run("history","--db",db); hist=json.loads(r.stdout)
check("m3 history 2 runs labelled", len(hist)==2 and all(h["evidence_revision"] for h in hist))
r=run("compare",d1["run_id"],d2["run_id"],"--db",db); cmp=json.loads(r.stdout)
check("m3 compare evidence-caused label", cmp["evidence_revision_differs"] and "evidence-caused" in cmp["verdict_difference_cause"])
for mode,port in [([],18743), (["--no-ui"],18744)]:
    db2=os.path.join(tempfile.mkdtemp(),"fs.db")
    p=subprocess.Popen([str(bin),"serve","--port",str(port),"--db",db2,*mode],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=1) as resp: break
            except Exception: time.sleep(0.1)
        def req(method,path,body=None,role="operator"):
            q=urllib.request.Request(f"http://127.0.0.1:{port}{path}",method=method,
                data=json.dumps(body).encode() if body is not None else None,
                headers={"Content-Type":"application/json","X-Forge-Role":role,"X-Forge-Actor":"e2e"})
            try:
                with urllib.request.urlopen(q,timeout=2) as resp: return resp.status,json.load(resp)
            except urllib.error.HTTPError as e: return e.code,json.load(e)
        exp=json.loads((root/"fixtures/molecule-export.json").read_text())
        code,d=req("POST","/api/v1/snapshots",exp,role="viewer")
        check(f"m3 serve {mode or 'ui'} viewer import 403", code==403)
        code,d=req("POST","/api/v1/snapshots",exp)
        check(f"m3 serve {mode or 'ui'} import export 201", code==201 and d["snapshot_id"]=="m2-sample")
        code,d=req("POST","/api/v1/simulations",{"snapshot_id":"m2-sample","preset":"shutdown-uplink"})
        check(f"m3 serve {mode or 'ui'} simulate shutdown", code==201 and d["predicted_outcome"]=="Will-break" and d["verdict"]=="Unknown")
        run_id=d["run_id"]
        code,d=req("GET",f"/api/v1/simulations/{run_id}",role="viewer")
        check(f"m3 serve {mode or 'ui'} viewer read report", code==200 and d["immutable"] is True)
        code,d=req("DELETE","/api/v1/snapshots/m2-sample",role="operator")
        check(f"m3 serve {mode or 'ui'} operator delete 403", code==403)
        code,d=req("GET","/api/v1/audit",role="admin")
        check(f"m3 serve {mode or 'ui'} audit admin", code==200 and len(d)>=3)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/",timeout=1) as resp: html=resp.read().decode()
            gui=("Simulate" in html and "Engine" in html and "SAMPLE" in html)
        except Exception: gui=False
        check(f"m3 serve {mode or 'ui'} gui poc structure={not mode}", gui==(not mode))
    finally:
        p.terminate(); p.wait(timeout=5)

# --- M4: protocol/report depth both modes ---
r=run("check",str(root/"fixtures/m4-scale.json")); d=json.loads(r.stdout)
check("m4 cli scale 26dev self-check gap-free Unknown-gated",
      d["verdict"]=="Unknown" and not [g for g in d["gaps"] if g["taxonomy"] in ("model-gap","self-check-unavailable")])
r=run("profile"); d=json.loads(r.stdout)
check("m4 matrix redistribution M4 forti U",
      any(x["feature"].startswith("Redistribution") and x["eos"]=="M4" and x["fortios"]=="U" for x in d["capability_matrix"]))
reqf="/tmp/fs-m4-req.json"
pathlib.Path(reqf).write_text(json.dumps({"edits":[],"generate_flows":True,"max_flows":4,"lab_verified_scope":True}))
r=run("simulate",str(root/"fixtures/m2-sample.json"),reqf); d=json.loads(r.stdout)
check("m4 cli flow generation bound + evidence chain",
      len(d["flows_after"])==4 and d["flow_generation"]["truncated"] is True and "evidence_chain" in d and "protocol_depth" in d)
for mode,port in [([],18745),(["--no-ui"],18746)]:
    db3=os.path.join(tempfile.mkdtemp(),"fs.db")
    p=subprocess.Popen([str(bin),"serve","--port",str(port),"--db",db3,*mode],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=1) as resp: break
            except Exception: time.sleep(0.1)
        snap=json.loads((root/"fixtures/m4-scale.json").read_text())
        body=json.dumps({"snapshot":snap,"edits":[],"flows":[]}).encode()
        q=urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/simulate",data=body,headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(q,timeout=5) as resp: d=json.load(resp)
        check(f"m4 serve {mode or 'ui'} scale simulate protocol_depth",
              d["status"]=="complete" and "protocol_depth" in d and "edit_attribution" in d)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/openapi.json",timeout=2) as resp: oa=json.load(resp)
        check(f"m4 serve {mode or 'ui'} openapi no push", oa["x-no-push-surface"] is True)
    finally:
        p.terminate(); p.wait(timeout=5)
# --- M5: oracle consistency + scale/work bounds both modes ---
r=run("oracle"); d=json.loads(r.stdout)
check("m5 cli oracle consistency-only 7/7", r.returncode==0 and d["claim"]=="consistency-only" and d["cases_passed"]==7 and d["lab_verified"] is False)
r=run("scale","--devices","501","--flows","10","--iterations","1"); d=json.loads(r.stdout)
check("m5 cli scale 501 rejected", r.returncode!=0 and d["status"]=="rejected")
r=run("scale","--devices","50","--flows","500","--iterations","2"); d=json.loads(r.stdout)
check("m5 cli scale soak deterministic Unknown", d["status"]=="complete" and d["evaluated_flows"]==500 and d["verdict"]=="Unknown" and d["soak"]["deterministic"] is True)
for mode,port in [([],18747),(["--no-ui"],18748)]:
    db4=os.path.join(tempfile.mkdtemp(),"fs.db")
    p=subprocess.Popen([str(bin),"serve","--port",str(port),"--db",db4,*mode],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=1) as resp: break
            except Exception: time.sleep(0.1)
        def req5(method,path,body=None,role="operator"):
            q=urllib.request.Request(f"http://127.0.0.1:{port}{path}",method=method,
                data=json.dumps(body).encode() if body is not None else None,
                headers={"Content-Type":"application/json","X-Forge-Role":role,"X-Forge-Actor":"e2e"})
            try:
                with urllib.request.urlopen(q,timeout=10) as resp: return resp.status,json.load(resp)
            except urllib.error.HTTPError as e: return e.code,json.load(e)
        code,d=req5("GET","/api/v1/oracle",role="viewer")
        check(f"m5 serve {mode or 'ui'} oracle metadata consistency-only", code==200 and d["claim"]=="consistency-only" and d["cases"]==7)
        code,d=req5("POST","/api/v1/oracle/run",{},role="viewer")
        check(f"m5 serve {mode or 'ui'} viewer oracle run 403", code==403)
        code,d=req5("POST","/api/v1/oracle/run",{})
        check(f"m5 serve {mode or 'ui'} oracle run 7/7", code==200 and d["cases_passed"]==7 and d["lab_verified"] is False)
        code,d=req5("POST","/api/v1/scale",{"devices":50,"flows":500,"iterations":2})
        check(f"m5 serve {mode or 'ui'} scale soak", code==200 and d["evaluated_flows"]==500 and d["soak"]["deterministic"] is True)
        code,d=req5("POST","/api/v1/scale",{"devices":501,"flows":10,"iterations":1})
        check(f"m5 serve {mode or 'ui'} scale 501 rejected", code==400 and d["status"]=="rejected")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/openapi.json",timeout=2) as resp: oa=json.load(resp)
        check(f"m5 serve {mode or 'ui'} openapi oracle+scale no push", "/api/v1/oracle/run" in oa["paths"] and "/api/v1/scale" in oa["paths"] and oa["x-no-push-surface"] is True)
    finally:
        p.terminate(); p.wait(timeout=5)
print(f"E2E failures={fails}"); sys.exit(1 if fails else 0)
