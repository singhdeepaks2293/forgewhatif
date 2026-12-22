use forgesimulator::*;
use forgesimulator::m2::simulate;
use forgesimulator::m5::*;
use serde_json::{json, Value};

#[test]
fn oracle_corpus_consistency_only_all_presets() {
    let r = run_oracle();
    assert_eq!(r["claim"], "consistency-only");
    assert_eq!(r["lab_verified"], false);
    assert_eq!(r["fidelity"]["real_control_plane_subset"], "not-run");
    assert_eq!(r["cases_total"], 7);
    assert_eq!(r["cases_passed"], 7, "{:?}", r["results"]);
    assert_eq!(r["cases_mismatched"], 0);
    for id in ["preset-shutdown-uplink", "preset-vlan-move", "preset-acl-deny",
               "preset-bgp-local-pref", "preset-static-route-remove"] {
        let case = r["results"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap();
        assert_eq!(case["status"], "pass", "{}", id);
        assert_eq!(case["evidence_status"], "fixture-tested");
        assert_eq!(case["provenance"], "fixture-derived-unvalidated");
        assert_eq!(case["decisive"], false);
        assert_eq!(case["actual"]["verdict"], "Unknown", "fixture oracle never earns decisive verdict");
    }
}

#[test]
fn oracle_mismatch_three_way_indictment() {
    let mut corpus = oracle_corpus();
    corpus["cases"][0]["expected"]["predicted_outcome"] = json!("Safe");
    let r = run_oracle_corpus(&corpus);
    assert_eq!(r["cases_mismatched"], 1);
    let bad = &r["results"][0];
    assert_eq!(bad["status"], "mismatch");
    assert_eq!(bad["indictment"]["status"], "unresolved-three-way");
    assert_eq!(bad["indictment"]["candidates"],
               json!(["engine", "oracle-fixture", "collector-or-snapshot"]));
    assert_eq!(bad["indictment"]["verdict_downgrade"], "Unknown");
    assert!(bad["artifact_hashes"]["actual_report"].as_str().unwrap().starts_with("fnv1a128:"));
}

#[test]
fn work_bounds_device_rejected_flow_truncated_canonical() {
    // 501 devices: rejected, never truncated topology.
    let r = run_scale(501, 10, 1);
    assert_eq!(r["status"], "rejected");
    assert!(r["error"].as_str().unwrap().contains("max_devices 500"));

    // 5001 flows on small snapshot: complete-with-Not-evaluated, canonical
    // selection independent of input permutation, verdict Unknown.
    let imp = import_snapshot(&serde_json::from_str::<Value>(
        &std::fs::read_to_string("fixtures/m2-sample.json").unwrap()).unwrap(), false).unwrap();
    let flows: Vec<Value> = (0..5001).map(|i| json!({
        "src_ip": "10.20.10.15", "dst_ip": "10.30.0.25", "proto": "tcp",
        "dport": 443, "src_vlan": 10, "label": format!("f{:04}", i)})).collect();
    let req = json!({"edits": [], "flows": flows, "lab_verified_scope": true, "scope_complete": true});
    let a = simulate(&imp["snapshot"], &req);
    assert_eq!(a["status"], "complete");
    assert_eq!(a["work_bounds"]["evaluated_flows"], 5000);
    assert_eq!(a["work_bounds"]["not_evaluated_flows"], 1);
    assert_eq!(a["work_bounds"]["truncated"], true);
    assert_eq!(a["work_bounds"]["status_semantics"], "complete-with-not-evaluated");
    assert_eq!(a["verdict"], "Unknown", "no Safe from truncated work");
    assert!(a["unknown_reasons"].as_array().unwrap().iter().any(|x| x == "work-bound-truncated"));
    let labels_a: Vec<&str> = a["flows_after"].as_array().unwrap().iter()
        .map(|f| f["flow"]["label"].as_str().unwrap()).collect();
    assert_eq!(labels_a.first().copied(), Some("f0000"));
    assert_eq!(labels_a.last().copied(), Some("f4999"));

    let mut reversed = req.clone();
    reversed["flows"].as_array_mut().unwrap().reverse();
    let b = simulate(&imp["snapshot"], &reversed);
    let labels_b: Vec<&str> = b["flows_after"].as_array().unwrap().iter()
        .map(|f| f["flow"]["label"].as_str().unwrap()).collect();
    assert_eq!(labels_a, labels_b, "canonical truncation selection");
}

#[test]
fn work_bounds_node_and_operation_truncation() {
    let node = evaluate_work_bounds(500, 49_501, 0, 0, 10);
    assert_eq!(node.graph_nodes, 50_001);
    assert_eq!(node.evaluated_flows, 0);
    assert!(node.truncated);
    let ops = evaluate_work_bounds(500, 1000, 1000, 0, 5000);
    assert!(ops.estimated_operations <= MAX_OPERATIONS);
    assert_eq!(ops.evaluated_flows, 5000);
    let huge_base = evaluate_work_bounds(500, 100_000, 100_000, 0, 5000);
    assert_eq!(huge_base.evaluated_flows, 0);
    assert!(huge_base.truncated);
}

#[test]
fn scale_500_devices_5000_flows_soak_deterministic() {
    let r = run_scale(500, 5000, 2);
    assert_eq!(r["status"], "complete", "{:?}", r);
    assert_eq!(r["evaluated_flows"], 5000);
    assert_eq!(r["not_evaluated_flows"], 0);
    assert_eq!(r["truncated"], false);
    assert_eq!(r["verdict"], "Unknown", "fixture scale is not lab-verified");
    assert_eq!(r["lab_verified"], false);
    assert_eq!(r["soak"]["deterministic"], true);
    assert_eq!(r["soak"]["report_hashes"].as_array().unwrap().len(), 2);
    assert_eq!(r["soak"]["report_hashes"][0], r["soak"]["report_hashes"][1]);
    assert_eq!(r["soak"]["elapsed_in_report_hash"], false);
}
