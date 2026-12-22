//! ForgeSimulator M5: oracle consistency harness + scale/work bounds.
//! Plan v2.5 §8.3/§9.1/§10.2. No real vendor control plane is contacted in
//! this local build, so the claim is explicitly consistency-only: fixture
//! agreement is fixture-tested / fixture-derived-unvalidated, never
//! lab-verified, and cannot by itself earn Safe or Will-break.
use crate::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Instant;

pub const MAX_FLOWS: usize = 5_000;
pub const MAX_GRAPH_NODES: usize = 50_000;
pub const MAX_OPERATIONS: usize = 2_000_000;
pub const ORACLE_CORPUS_JSON: &str = include_str!("../fixtures/oracle-corpus.json");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkBoundDecision {
    pub evaluated_flows: usize,
    pub truncated: bool,
    pub graph_nodes: usize,
    pub estimated_operations: usize,
    pub reasons: Vec<String>,
}

/// Deterministic work accounting (never wall-clock in report content).
/// Device overflow is handled by caller as rejected; flow/node/operation
/// overflow truncates evaluated scope canonically and remains complete with
/// Not-evaluated accounting, per plan §9.1.
pub fn evaluate_work_bounds(devices: usize, interfaces: usize, links: usize, hosts: usize, flows: usize) -> WorkBoundDecision {
    let graph_nodes = devices + interfaces + links + hosts;
    let base_ops = devices.saturating_mul(20)
        .saturating_add(interfaces.saturating_mul(5))
        .saturating_add(links.saturating_mul(10))
        .saturating_add(hosts.saturating_mul(2));
    let mut evaluated = flows.min(MAX_FLOWS);
    let mut reasons = Vec::new();
    if flows > MAX_FLOWS { reasons.push("work-bound-truncated".into()); }
    if graph_nodes > MAX_GRAPH_NODES {
        evaluated = 0;
        reasons.push("work-bound-truncated".into());
    }
    // 20 accounted operations per evaluated flow (base + after walks and
    // deterministic report accounting). Reduce canonically selected scope
    // until the pinned operation bound fits; never hang or silently omit.
    while evaluated > 0 && base_ops.saturating_add(evaluated.saturating_mul(20)) > MAX_OPERATIONS {
        evaluated -= 1;
        if !reasons.iter().any(|r| r == "work-bound-truncated") {
            reasons.push("work-bound-truncated".into());
        }
    }
    if base_ops > MAX_OPERATIONS && !reasons.iter().any(|r| r == "work-bound-truncated") {
        reasons.push("work-bound-truncated".into());
    }
    WorkBoundDecision {
        evaluated_flows: evaluated,
        truncated: evaluated < flows,
        graph_nodes,
        estimated_operations: base_ops.saturating_add(evaluated.saturating_mul(20)),
        reasons,
    }
}

pub fn work_bounds_report(devices: usize, interfaces: usize, links: usize, hosts: usize, input_flows: usize, d: &WorkBoundDecision) -> Value {
    json!({
        "limits": {"max_devices": MAX_DEVICES, "max_flows": MAX_FLOWS,
                   "max_graph_nodes": MAX_GRAPH_NODES, "max_operations": MAX_OPERATIONS,
                   "recursion_max_depth": RECURSION_MAX_DEPTH, "propagation_max_iterations": 64},
        "input": {"devices": devices, "interfaces": interfaces, "links": links, "hosts": hosts, "flows": input_flows},
        "graph_nodes": d.graph_nodes,
        "estimated_operations": d.estimated_operations,
        "evaluated_flows": d.evaluated_flows,
        "not_evaluated_flows": input_flows.saturating_sub(d.evaluated_flows),
        "truncated": d.truncated,
        "selection": "canonical sorted flow JSON; input order never decides truncation",
        "status_semantics": if d.truncated { "complete-with-not-evaluated" } else { "complete" },
        "safe_from_truncated_work": false,
        "reasons": d.reasons,
    })
}

pub fn oracle_corpus() -> Value {
    serde_json::from_str(ORACLE_CORPUS_JSON).expect("embedded oracle corpus is valid JSON")
}

fn resolve_snapshot(case: &Value) -> Result<Value, String> {
    match case.get("snapshot") {
        Some(Value::String(name)) if name == "embedded-m2-sample" => {
            let raw: Value = serde_json::from_str(crate::sample::SAMPLE_JSON).map_err(|e| e.to_string())?;
            Ok(import_snapshot(&raw, false)?["snapshot"].clone())
        }
        Some(v @ Value::Object(_)) => Ok(import_snapshot(v, false)?["snapshot"].clone()),
        _ => Err("oracle case snapshot must be embedded-m2-sample or inline snapshot object".into()),
    }
}

fn assertion_failures(case: &Value, actual: &Value) -> Vec<Value> {
    let exp = case.get("expected").cloned().unwrap_or_else(|| json!({}));
    let mut failures = Vec::new();
    for field in ["status", "predicted_outcome", "verdict"] {
        if let Some(want) = exp.get(field) {
            if actual.get(field) != Some(want) {
                failures.push(json!({"assertion": field, "expected": want, "actual": actual.get(field)}));
            }
        }
    }
    if let Some(want_map) = exp.get("flow_results").and_then(|x| x.as_object()) {
        for (label, want) in want_map {
            let got = actual.get("flows_after").and_then(|x| x.as_array())
                .and_then(|flows| flows.iter().find(|f| f.pointer("/flow/label").and_then(|x| x.as_str()) == Some(label)))
                .and_then(|f| f.get("result").cloned());
            if got.as_ref() != Some(want) {
                failures.push(json!({"assertion": format!("flow_results.{}", label), "expected": want, "actual": got}));
            }
        }
    }
    if let Some(wants) = exp.get("reasons_contains").and_then(|x| x.as_array()) {
        let reasons: BTreeSet<String> = actual.get("unknown_reasons").and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        for want in wants {
            if let Some(w) = want.as_str() {
                if !reasons.contains(w) {
                    failures.push(json!({"assertion": "reasons_contains", "expected": w, "actual": reasons}));
                }
            }
        }
    }
    if let Some(wants) = exp.get("rib_contains").and_then(|x| x.as_array()) {
        for want in wants {
            let dev = want.get("device").and_then(|x| x.as_str()).unwrap_or("");
            let found = actual.pointer(&format!("/rib_after/{}", dev)).and_then(|x| x.as_array())
                .map(|routes| routes.iter().any(|r|
                    r.get("prefix") == want.get("prefix")
                    && (want.get("source").is_none() || r.get("source") == want.get("source"))))
                .unwrap_or(false);
            if !found {
                failures.push(json!({"assertion": "rib_contains", "expected": want, "actual": "not found"}));
            }
        }
    }
    if let Some(wants) = exp.get("rib_absent").and_then(|x| x.as_array()) {
        for want in wants {
            let dev = want.get("device").and_then(|x| x.as_str()).unwrap_or("");
            let found = actual.pointer(&format!("/rib_after/{}", dev)).and_then(|x| x.as_array())
                .map(|routes| routes.iter().any(|r| r.get("prefix") == want.get("prefix")))
                .unwrap_or(false);
            if found {
                failures.push(json!({"assertion": "rib_absent", "expected": want, "actual": "present"}));
            }
        }
    }
    failures
}

/// Run a corpus. A mismatch is not silently assigned to the engine: the
/// three-way indictment remains unresolved among engine, oracle fixture, and
/// collector/snapshot until independently adjudicated. Raw case/request and
/// actual excerpt hashes are retained as ground-truth artifacts.
pub fn run_oracle_corpus(corpus: &Value) -> Value {
    let cases = corpus.get("cases").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut results = Vec::new();
    let mut passed = 0usize;
    for case in &cases {
        let id = case.get("id").and_then(|x| x.as_str()).unwrap_or("unnamed").to_string();
        let request = case.get("request").cloned().unwrap_or_else(|| json!({}));
        let (actual, mut failures) = match resolve_snapshot(case) {
            Ok(snapshot) => {
                let actual = crate::m2::simulate(&snapshot, &request);
                let failures = assertion_failures(case, &actual);
                (actual, failures)
            }
            Err(e) => (json!({"status": "rejected", "error": e}),
                       vec![json!({"assertion": "snapshot_resolution", "expected": "resolvable", "actual": e})]),
        };
        let ok = failures.is_empty();
        if ok { passed += 1; }
        let indictment = if ok {
            json!({"status": "not-applicable", "candidates": []})
        } else {
            json!({
                "status": "unresolved-three-way",
                "candidates": ["engine", "oracle-fixture", "collector-or-snapshot"],
                "rule": "fixture mismatch alone does not prove which side is wrong; decisive verdict downgraded to Unknown until adjudicated with independent evidence",
                "verdict_downgrade": "Unknown",
            })
        };
        if !ok && failures.is_empty() { failures.push(json!({"assertion": "unknown", "expected": "pass", "actual": "mismatch"})); }
        results.push(json!({
            "id": id,
            "oracle_kind": case.get("oracle_kind"),
            "status": if ok { "pass" } else { "mismatch" },
            "derivation": case.get("derivation"),
            "evidence_status": "fixture-tested",
            "provenance": "fixture-derived-unvalidated",
            "decisive": false,
            "expected": case.get("expected"),
            "actual": {"status": actual.get("status"), "predicted_outcome": actual.get("predicted_outcome"),
                       "verdict": actual.get("verdict"), "unknown_reasons": actual.get("unknown_reasons")},
            "failures": failures,
            "indictment": indictment,
            "artifact_hashes": {
                "case": fnv_hash(&canonical_json(case)),
                "request": fnv_hash(&canonical_json(&request)),
                "actual_report": fnv_hash(&canonical_json(&actual)),
            },
        }));
    }
    json!({
        "status": if passed == cases.len() { "complete" } else { "complete-with-mismatches" },
        "claim": "consistency-only",
        "fidelity": {
            "real_control_plane_subset": "not-run",
            "licence_entitlement": "no vendor VM image used or claimed in local M5 build",
            "downgrade": "explicit: agreement proves consistency with hand-derived fixture expectations, not real-vendor fidelity",
        },
        "evidence_status": "fixture-tested",
        "provenance": "fixture-derived-unvalidated",
        "lab_verified": false,
        "cases_total": cases.len(),
        "cases_passed": passed,
        "cases_mismatched": cases.len() - passed,
        "results": results,
        "no_push_surface": true,
        "no_device_session": true,
        "capture": "no wire traffic in fixture oracle run; packet capture not applicable and not claimed",
    })
}

pub fn run_oracle() -> Value { run_oracle_corpus(&oracle_corpus()) }

/// Deterministic sparse chain used for the stated scale target. Each device
/// has two routed interfaces; flows target a directly connected neighbour,
/// exercising parse/model/compute/walk/report accounting at bound size
/// without pretending this is a production topology.
pub fn generate_scale_snapshot(devices: usize) -> Value {
    let mut devs = Vec::new();
    let mut topo = Vec::new();
    for i in 0..devices {
        let prev_net = if i == 0 { devices - 1 } else { i - 1 };
        let cfg = format!(
            "hostname dev-{i:04}\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.{}.{}.2 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 10.{}.{}.1 255.255.255.0\n no shutdown\n",
            prev_net / 256, prev_net % 256, i / 256, i % 256);
        devs.push(json!({
            "id": format!("dev-{:04}", i), "vendor": "ios-xe", "version": "17.9",
            "collected_at": 1766000000, "config": cfg,
            "interfaces": [{"name": "GigabitEthernet0/1", "oper": "up"}, {"name": "GigabitEthernet0/2", "oper": "up"}],
            "neighbours": [], "arp": [], "mac": [], "routes": []
        }));
        if devices > 1 {
            let next = (i + 1) % devices;
            topo.push(json!({"device": format!("dev-{:04}", i), "interface": "GigabitEthernet0/2",
                             "neighbour_device": format!("dev-{:04}", next), "neighbour_interface": "GigabitEthernet0/1",
                             "kind": "physical"}));
            topo.push(json!({"device": format!("dev-{:04}", next), "interface": "GigabitEthernet0/1",
                             "neighbour_device": format!("dev-{:04}", i), "neighbour_interface": "GigabitEthernet0/2",
                             "kind": "physical"}));
        }
    }
    json!({
        "schema": SCHEMA, "snapshot_id": format!("m5-scale-{}", devices),
        "export_timestamp": 1766000000, "exporter_version": "fixture-generator/1",
        "devices": devs, "topology_evidence": topo, "hosts": [],
        "management": {"sources": ["10.99.0.10"], "fallback_local": true, "vrf": "default"},
        "provenance": "deterministic generated fixture; not a collected network",
    })
}

pub fn generate_scale_flows(devices: usize, flows: usize) -> Vec<Value> {
    if devices == 0 { return Vec::new(); }
    (0..flows).map(|n| {
        let src = n % devices;
        json!({
            "src_ip": format!("10.{}.{}.1", src / 256, src % 256),
            "dst_ip": format!("10.{}.{}.2", src / 256, src % 256),
            "proto": "tcp", "dport": 443 + (n / devices) as u64,
            "src_device": format!("dev-{:04}", src),
            "label": format!("scale-{:05}", n),
        })
    }).collect()
}

/// Scale + soak. Elapsed time is operational evidence only and is excluded
/// from the deterministic report hash; repeated identical hashes prove the
/// report content did not drift across iterations.
pub fn run_scale(devices: usize, flows: usize, iterations: usize) -> Value {
    let iterations = iterations.clamp(1, 10);
    if devices > MAX_DEVICES {
        return json!({
            "status": "rejected",
            "error": format!("device count {} > max_devices {} (work bound; truncated topology is never simulated)", devices, MAX_DEVICES),
            "claim": "fixture-scale-only", "lab_verified": false,
            "work_bounds": {"limits": {"max_devices": MAX_DEVICES, "max_flows": MAX_FLOWS,
                                       "max_graph_nodes": MAX_GRAPH_NODES, "max_operations": MAX_OPERATIONS}},
        });
    }
    let snapshot_raw = generate_scale_snapshot(devices);
    let snapshot = match import_snapshot(&snapshot_raw, false) {
        Ok(v) => v["snapshot"].clone(),
        Err(e) => return json!({"status": "rejected", "error": e, "claim": "fixture-scale-only"}),
    };
    let request = json!({"edits": [], "flows": generate_scale_flows(devices, flows),
                         "lab_verified_scope": false});
    let started = Instant::now();
    let mut hashes = Vec::new();
    let mut last = json!(null);
    for _ in 0..iterations {
        last = crate::m2::simulate(&snapshot, &request);
        hashes.push(fnv_hash(&canonical_json(&last)));
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let deterministic = hashes.windows(2).all(|w| w[0] == w[1]);
    json!({
        "status": last.get("status"),
        "claim": "fixture-scale-only",
        "lab_verified": false,
        "target": {"devices": devices, "flows": flows, "iterations": iterations,
                   "stated_before_test": "500 devices / 5000 evaluated flows within pinned bounds"},
        "evaluated_flows": last.pointer("/work_bounds/evaluated_flows"),
        "not_evaluated_flows": last.pointer("/work_bounds/not_evaluated_flows"),
        "truncated": last.pointer("/work_bounds/truncated"),
        "work_bounds": last.get("work_bounds"),
        "predicted_outcome": last.get("predicted_outcome"),
        "verdict": last.get("verdict"),
        "unknown_reasons": last.get("unknown_reasons"),
        "soak": {"iterations": iterations, "deterministic": deterministic,
                 "report_hashes": hashes, "elapsed_ms_operational_only": elapsed_ms,
                 "elapsed_in_report_hash": false},
        "topology": "deterministic generated sparse chain/ring fixture; not production, not collected, not lab-verified",
        "no_push_surface": true, "no_device_session": true,
    })
}
