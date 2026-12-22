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
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/",timeout=1); ui=True
        except Exception: ui=False
        check(f"serve {mode or 'ui'} root ui={not mode}",ui==(not mode))
    finally:
        p.terminate(); p.wait(timeout=5)
print(f"E2E failures={fails}"); sys.exit(1 if fails else 0)
