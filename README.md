# ForgeSimulator (working name, not search-clean — rename gate before public)
What-if prediction over collected config/state. Real network never touched.
**M4 local only**: protocol depth (redistribution, OSPF stub/NSSA/virtual-link/area-range, BGP aggregate/confed, MST, inheritance subset, NAT return) + report depth (evidence chain, multi-edit attribution, flow generation). M3 Molecule export/import/GUI retained.
Plan: `~/workspace/forgesimulator-plan-v2.5.md` §10.2 M4 floor. M1-M3 retained. Exit/gaps: docs/M4.md.
## Run
```
cargo test --offline
cargo run -- check fixtures/poc-sample.json
cargo run -- import fixtures/poc-sample.json
cargo run -- profile
cargo run -- simulate fixtures/m2-sample.json --preset shutdown-uplink [--lab-scope]
cargo run -- molecule-export fixtures/m2-sample.json > /tmp/export.json
cargo run -- import-export /tmp/export.json --db /tmp/fs.db
cargo run -- simulate m2-sample --preset shutdown-uplink --db /tmp/fs.db
cargo run -- history --db /tmp/fs.db
cargo run -- serve [--no-ui] [--port 8645] [--db forgesimulator.db]  # GUI Simulate+Engine at /
python3 scripts/e2e.py
```
## Honest scope
- Modelled M2: Junos/FortiOS parsers, OSPF SPF, BGP best-path/propagation, ACL/policy walk,
  five presets, cone/blast-radius, evidence-gated verdict (predicted outcome separate).
- Verdict Unknown without lab-verified scope: decisive cells documentation-derived
  (EOS weight contradictory), P0-24 blocks Safe/Will-break. Gap-free ≠ Safe.
- Live Molecule tab/capture: owed (fixture contract only). FHRP/MLAG/stack U (P0-13). Scale/oracle: M5.
- No push surface, no device session, no device credentials. Secrets field-redacted, never stored.
- Determinism key uses FNV hash (labelled, non-cryptographic) in M1.
