#!/usr/bin/env python3
import pathlib, re, sys
root=pathlib.Path(__file__).resolve().parents[2]
bad=[]
for p in root.rglob("*"):
    if p.is_file() and "target" not in p.parts and ".git" not in p.parts and p.suffix in {".rs",".md",".py",".json",".toml"}:
        t=p.read_text(errors="ignore")
        if re.search(r"(password|secret)\s+\S*(hunter|real)",t) and "tests" not in str(p): bad.append(str(p))
        if "include_str!" in t and p.name!="check.py": bad.append(f"{p}: include_str audit - ensure Dockerfile COPY (no Dockerfile M1)")
print("hook failures:",bad); sys.exit(1 if bad else 0)
