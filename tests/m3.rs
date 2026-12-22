use forgesimulator::*;
use m3::{Role, Store};
use serde_json::{json, Value};

fn sample() -> Value { serde_json::from_str(sample::SAMPLE_JSON).unwrap() }
fn tmpdb(name: &str) -> String {
    let p = format!("/tmp/fs-m3-{}-{}.db", name, std::process::id());
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn export_contract_source_redaction_and_import_recheck() {
    let mut s = sample();
    s["devices"][0]["config"] = json!(format!("{}\nusername admin password 5 $1$hashvalue\n",
        s["devices"][0]["config"].as_str().unwrap()));
    // bare import into store is strict: unredacted rejected, material not echoed
    let store = Store::open(&tmpdb("strict")).unwrap();
    let err = store.put_snapshot(&s, &json!({})).unwrap_err();
    assert!(err.contains("unredacted"), "{}", err);
    assert!(!err.contains("hashvalue"));
    // source-side export redacts, envelope imports clean
    let env = m3::make_export(&s, "fixture-molecule-new").unwrap();
    assert_eq!(env["contract"], m3::EXPORT_CONTRACT);
    assert_eq!(env["redaction"]["at_source"], true);
    assert!(!env.to_string().contains("hashvalue"));
    let (snap, meta) = m3::unwrap_import(&env).unwrap();
    let r = store.put_snapshot(&snap, &meta).unwrap();
    assert_eq!(r["snapshot_id"], "m2-sample");
    // envelope without source attestation refused; wrong contract refused
    let mut bad = env.clone(); bad["redaction"]["at_source"] = json!(false);
    assert!(m3::unwrap_import(&bad).is_err());
    let mut bad2 = env.clone(); bad2["contract"] = json!("other/9");
    assert!(m3::unwrap_import(&bad2).is_err());
}

#[test]
fn snapshot_immutable_and_history_compare_labels() {
    let store = Store::open(&tmpdb("hist")).unwrap();
    let env = m3::make_export(&sample(), "fixture").unwrap();
    let (snap, meta) = m3::unwrap_import(&env).unwrap();
    store.put_snapshot(&snap, &meta).unwrap();
    // idempotent same content; different content same id refused
    assert_eq!(store.put_snapshot(&snap, &meta).unwrap()["idempotent"], true);
    let mut changed = snap.clone();
    changed["export_timestamp"] = json!(1766000001);
    assert!(store.put_snapshot(&changed, &meta).unwrap_err().contains("immutable"));
    // shutdown simulation hand-check: predicted Will-break, verdict Unknown-gated
    let r1 = store.run_simulation("m2-sample", &json!({"preset": "shutdown-uplink"})).unwrap();
    assert_eq!(r1["predicted_outcome"], "Will-break");
    assert_eq!(r1["verdict"], "Unknown");
    assert_eq!(r1["immutable"], true);
    let r2 = store.run_simulation("m2-sample",
        &json!({"preset": "shutdown-uplink", "lab_verified_scope": true})).unwrap();
    assert_eq!(r2["verdict"], "Will-break");
    let hist = store.list_simulations();
    assert_eq!(hist.as_array().unwrap().len(), 2);
    assert!(hist[0]["profile_version"].is_string() && hist[0]["evidence_revision"].is_string());
    let cmp = store.compare(r1["run_id"].as_str().unwrap(), r2["run_id"].as_str().unwrap()).unwrap();
    assert_eq!(cmp["cross_snapshot"], false);
    assert_eq!(cmp["evidence_revision_differs"], true);
    assert!(cmp["verdict_difference_cause"].as_str().unwrap().contains("evidence-caused"));
    assert_eq!(cmp["historical_reports_rewritten"], false);
    // stored report unchanged after compare
    assert_eq!(store.get_simulation(r1["run_id"].as_str().unwrap()).unwrap()["verdict"], "Unknown");
}

#[test]
fn rbac_skeleton_and_audit() {
    assert!(Role::Viewer.can("read") && !Role::Viewer.can("import") && !Role::Viewer.can("simulate"));
    assert!(Role::Operator.can("import") && Role::Operator.can("simulate") && !Role::Operator.can("delete"));
    assert!(Role::Admin.can("delete") && Role::Admin.can("audit"));
    assert!(Role::parse("bogus").is_none());
    let store = Store::open(&tmpdb("audit")).unwrap();
    store.audit("alice", Role::Operator, "import", "m2-sample", "ok");
    let log = store.audit_log();
    assert_eq!(log[0]["actor"], "alice");
    assert_eq!(log[0]["action"], "import");
}

#[test]
fn no_session_boundary_proof() {
    // §9.4: dependency tree has no device-client crate; OpenAPI has no push/device route
    let cargo = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    for bad in ["ssh", "snmp", "netconf", "telnet", "russh"] {
        assert!(!cargo.to_lowercase().contains(bad), "device-client dep {}", bad);
    }
    let api = openapi().to_string().to_lowercase();
    for bad in ["push", "apply", "deploy", "device-session", "ssh"] {
        // only allowed inside x-no-* proof flags / descriptions saying none
        let stripped = api.replace("no push", "").replace("x-no-push-surface", "")
            .replace("x-no-device-session", "");
        assert!(!stripped.contains(bad), "openapi surface {}", bad);
    }
    assert_eq!(openapi()["x-serve-egress"], "none");
}

#[test]
fn gui_poc_structure_and_unknown_first_class() {
    for needle in ["Simulate", "Engine", "SAMPLE", "Topology", "Run simulation",
                   "Blast radius", "History + compare", "Unknown is never Safe",
                   "Closed-world limit", "No push surface", "shutdown-uplink"] {
        assert!(m3::GUI_HTML.contains(needle), "gui missing {}", needle);
    }
    assert!(!m3::GUI_HTML.to_lowercase().contains("apply to device"));
}
