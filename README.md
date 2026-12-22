# ForgeWhatIf

What-if prediction over collected network config/state: clone a snapshot,
change X in the copy, recompute, and report what breaks, changes, stays OK,
or is Unknown. The real network is never touched — there is no push surface
and no device session, by design.

Former working name during design/build: ForgeSimulator (renamed before
public release; the pre-rename snapshot schema `forgesimulator-snapshot/1`
is still accepted on import and normalised to `forgewhatif-snapshot/1`).

## Status: M1–M5 built, fixture-verified

- **M1** EOS/IOS-XE parsers, model, baseline self-check, evidence
  provenance/status gating, topology confidence, determinism key.
- **M2** Calculation engine, five presets (shutdown uplink, VLAN move, ACL
  deny, BGP local-pref, remove static route), Junos/FortiOS parsers,
  OSPF/BGP/ACL-policy computation, change cone, blast radius, Safe
  composition, explanation chains.
- **M3** Molecule snapshot export/import contract (fixture client; source
  field-redaction, strict re-check at import), GUI Simulate + Engine,
  SQLite immutable snapshots/history/compare, RBAC skeleton, full API in
  `serve` and `serve --no-ui` modes.
- **M4** Protocol/report depth: redistribution, OSPF stub/NSSA/area-range/
  virtual-link, BGP aggregate/confederation subset, MST, NAT return walk,
  evidence chain, multi-edit attribution, bounded flow generation.
- **M5** Oracle consistency harness (hand-derived fixture corpus, three-way
  indictment), scale/work bounds (500 devices / 5,000 flows, canonical
  truncation, deterministic soak).

Exit/gaps per milestone: `docs/M1.md` … `docs/M5.md`.

## Honest scope — read before trusting a verdict

- **Fixture-verified, not lab-verified.** No real vendor control plane was
  run; no vendor VM image/licence is claimed. The oracle is consistency
  against hand-derived expectations, not real-vendor fidelity.
- **Verdict is Unknown without lab-verified evidence scope.** Decisive
  vendor-behaviour cells are documentation-derived (EOS BGP weight is
  recorded contradictory: manual vs lab observation), so Safe/Will-break
  are blocked by the evidence gate. `--lab-scope` is a test flag that
  exercises the decisive paths in goldens only; it is not evidence.
  Gap-free ≠ Safe. Unknown is never Safe.
- Live Molecule import/tab, packet capture, and GUI screenshot are still
  owed (fixture contract only). FHRP/MLAG/stack are unsupported (Unknown).
- No push surface, no device session, no device credentials. Secrets are
  field-redacted at export, re-checked at import, and never stored.
- Determinism key uses a labelled non-cryptographic FNV hash.

## Run

```
cargo test --offline
cargo run -- check fixtures/poc-sample.json
cargo run -- import fixtures/poc-sample.json
cargo run -- profile
cargo run -- simulate fixtures/m2-sample.json --preset shutdown-uplink
cargo run -- molecule-export fixtures/m2-sample.json > /tmp/export.json
cargo run -- import-export /tmp/export.json --db /tmp/fw.db
cargo run -- simulate m2-sample --preset shutdown-uplink --db /tmp/fw.db
cargo run -- history --db /tmp/fw.db
cargo run -- serve [--no-ui] [--port 8645] [--db forgewhatif.db]
cargo run -- oracle
cargo run -- scale --devices 500 --flows 5000 --iterations 3
python3 scripts/e2e.py
```

## Licence

Apache-2.0 — see [LICENSE](LICENSE).
