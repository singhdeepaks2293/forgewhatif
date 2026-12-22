# ForgeSimulator (working name, not search-clean — rename gate before public)
What-if prediction over collected config/state. Real network never touched.
**M1 local only**: parser + model + baseline self-check, fixture EOS/IOS-XE.
Plan: `~/workspace/forgesimulator-plan-v2.5.md` §10.2 M1 floor.
## Run
```
cargo test --offline
cargo run -- check fixtures/poc-sample.json
cargo run -- import fixtures/poc-sample.json
cargo run -- profile
cargo run -- serve [--no-ui] [--port 8645]   # minimal API skeleton; GUI Simulate tab is M3
python3 scripts/e2e.py
```
## Honest scope
- Modelled M1: interfaces/VLAN/trunk/SVI, defaults/negation, static/connected/local+recursion.
- Junos/FortiOS: named failing divergence gaps (M2). OSPF/BGP/ACL compute: M2. GUI tab/live Molecule: M3.
- Verdict is always Unknown in M1 baseline: decisive profile cells are documentation-derived
  (EOS weight contradictory) and evidence gating (P0-24) blocks Safe/Will-break. Gap-free ≠ Safe.
- No push surface, no device session, no device credentials. Secrets field-redacted, never stored.
- Determinism key uses FNV hash (labelled, non-cryptographic) in M1.
