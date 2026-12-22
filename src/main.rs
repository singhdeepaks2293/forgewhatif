use forgesimulator::*;
use m3::{Role, Store};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn read_json(path: &str) -> Value {
    let s = std::fs::read_to_string(path)
        .unwrap_or_else(|e| { eprintln!("read {}: {}", path, e); std::process::exit(2) });
    serde_json::from_str(&s)
        .unwrap_or_else(|e| { eprintln!("json {}: {}", path, e); std::process::exit(2) })
}
fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}
fn db_path(args: &[String]) -> String {
    opt(args, "--db").unwrap_or_else(|| "forgesimulator.db".into())
}
fn role_of(args: &[String]) -> Role {
    opt(args, "--role").and_then(|s| Role::parse(&s)).unwrap_or(Role::Operator)
}
fn print(v: &Value) { println!("{}", serde_json::to_string_pretty(v).unwrap()); }
fn die(e: String) -> ! { eprintln!("{}", e); std::process::exit(1); }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("import") => {
            let strict = args.iter().any(|a| a == "--strict");
            let v = read_json(&args[2]);
            match import_snapshot(&v, strict) {
                Ok(r) => {
                    let id = r["snapshot"]["snapshot_id"].as_str().unwrap_or("snapshot").to_string();
                    let dir = opt(&args, "--store").unwrap_or_else(|| "forgesimulator-store".into());
                    std::fs::create_dir_all(&dir).ok();
                    std::fs::write(format!("{}/{}.json", dir, id),
                        serde_json::to_string_pretty(&r["snapshot"]).unwrap()).ok();
                    print(&r["import_report"]);
                }
                Err(e) => die(e),
            }
        }
        // Fixture Molecule export client: source-side redaction envelope.
        Some("molecule-export") => {
            let v = read_json(&args[2]);
            let instance = opt(&args, "--instance").unwrap_or_else(|| "fixture-molecule-new".into());
            match m3::make_export(&v, &instance) { Ok(e) => print(&e), Err(e) => die(e) }
        }
        // Import export envelope or bare snapshot into SQLite (operator+).
        Some("import-export") => {
            let role = role_of(&args);
            if !role.can("import") { die("forbidden: import requires operator+".into()); }
            let v = read_json(&args[2]);
            let (snap, meta) = m3::unwrap_import(&v).unwrap_or_else(|e| die(e));
            let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
            store.audit("cli", role, "import", snap["snapshot_id"].as_str().unwrap_or("?"), "attempt");
            match store.put_snapshot(&snap, &meta) {
                Ok(r) => { store.audit("cli", role, "import", r["snapshot_id"].as_str().unwrap_or("?"), "ok"); print(&r); }
                Err(e) => { store.audit("cli", role, "import", "?", "rejected"); die(e); }
            }
        }
        Some("snapshots") => {
            let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
            print(&store.list_snapshots());
        }
        Some("history") => {
            let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
            print(&store.list_simulations());
        }
        Some("report") => {
            let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
            match store.get_simulation(&args[2]) {
                Some(r) => print(&r),
                None => die(format!("run {} not found", args[2])),
            }
        }
        Some("compare") => {
            let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
            match store.compare(&args[2], &args[3]) { Ok(r) => print(&r), Err(e) => die(e) }
        }
        Some("check") => {
            let v = read_json(&args[2]);
            let imp = import_snapshot(&v, false).unwrap_or_else(|e| die(e));
            let rrt = opt(&args, "--run-reference-time").and_then(|s| s.parse::<i64>().ok());
            print(&check_snapshot(&imp["snapshot"], rrt));
        }
        Some("simulate") => {
            // simulate <snapshot.json> <request.json>|--preset <name> [--lab-scope] [--db path]
            // with --db: snapshot arg is a stored snapshot_id, run persisted to history.
            let req = if args.get(3).map(|a| a == "--preset").unwrap_or(false) {
                json!({"preset": args.get(4),
                       "lab_verified_scope": args.iter().any(|a| a == "--lab-scope")})
            } else { read_json(&args[3]) };
            if args.iter().any(|a| a == "--db") {
                let role = role_of(&args);
                if !role.can("simulate") { die("forbidden: simulate requires operator+".into()); }
                let store = Store::open(&db_path(&args)).unwrap_or_else(|e| die(e));
                match store.run_simulation(&args[2], &req) {
                    Ok(out) => { print(&out); if out["status"] == "rejected" { std::process::exit(1); } }
                    Err(e) => die(e),
                }
            } else {
                let v = read_json(&args[2]);
                let imp = import_snapshot(&v, false).unwrap_or_else(|e| die(e));
                let out = m2::simulate(&imp["snapshot"], &req);
                print(&out);
                if out["status"] == "rejected" { std::process::exit(1); }
            }
        }
        Some("oracle") => {
            let corpus = args.get(2).map(|path| read_json(path)).unwrap_or_else(|| m5::oracle_corpus());
            let out = m5::run_oracle_corpus(&corpus);
            let mismatched = out["cases_mismatched"].as_u64().unwrap_or(0);
            print(&out);
            if mismatched > 0 { std::process::exit(1); }
        }
        Some("scale") => {
            let devices: usize = opt(&args, "--devices").and_then(|x| x.parse().ok()).unwrap_or(500);
            let flows: usize = opt(&args, "--flows").and_then(|x| x.parse().ok()).unwrap_or(5000);
            let iterations: usize = opt(&args, "--iterations").and_then(|x| x.parse().ok()).unwrap_or(3);
            let out = m5::run_scale(devices, flows, iterations);
            let rejected = out["status"] == "rejected";
            print(&out);
            if rejected { std::process::exit(1); }
        }
        Some("profile") => {
            print(&json!({"capability_matrix": capability_matrix(),
                "profile_cells": profile_cells(), "known_inert_allowlist": known_inert_allowlist(),
                "divergence_gaps": divergence_gaps(), "profile_version": PROFILE_VERSION}));
        }
        Some("serve") => {
            let no_ui = args.iter().any(|a| a == "--no-ui");
            let port: u16 = opt(&args, "--port").and_then(|s| s.parse().ok()).unwrap_or(8645);
            serve(port, no_ui, &db_path(&args));
        }
        _ => {
            eprintln!("ForgeSimulator M5 (local only, no push, no device session, serve egress: none)\nusage:\n  forgesimulator molecule-export <snapshot.json> [--instance name]\n  forgesimulator import-export <export-or-snapshot.json> [--db forgesimulator.db] [--role operator]\n  forgesimulator snapshots|history [--db path]\n  forgesimulator simulate <snapshot_id> --preset <name> --db path [--lab-scope]\n  forgesimulator report <run-id> --db path\n  forgesimulator compare <run-a> <run-b> --db path\n  forgesimulator import|check|simulate <snapshot.json> ... (stateless M1/M2)\n  forgesimulator profile\n  forgesimulator oracle [corpus.json]\n  forgesimulator scale [--devices 500] [--flows 5000] [--iterations 3]\n  forgesimulator serve [--no-ui] [--port 8645] [--db forgesimulator.db]");
            std::process::exit(2);
        }
    }
}

fn serve(port: u16, no_ui: bool, db: &str) {
    // Loopback only; serve makes no outbound connections (deny-all egress by construction).
    let listener = TcpListener::bind(("127.0.0.1", port))
        .unwrap_or_else(|e| { eprintln!("bind {}: {}", port, e); std::process::exit(1) });
    let store = Arc::new(Mutex::new(Store::open(db).unwrap_or_else(|e| die(e))));
    println!("forgesimulator serve{} http://127.0.0.1:{} db={}", if no_ui { " --no-ui" } else { "" }, port, db);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let store = store.clone();
        std::thread::spawn(move || {
            let mut buf = Vec::new(); let mut chunk = [0u8; 8192];
            loop {
                let n = s.read(&mut chunk).unwrap_or(0); if n == 0 { break; }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(pos) = text.find("\r\n\r\n") {
                    let clen = text[..pos].lines().find_map(|l| l.to_lowercase()
                        .strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + clen { break; }
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let (code, ctype, payload) = route(&req, no_ui, &store);
            let resp = format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                code, ctype, payload.len(), payload);
            let _ = s.write_all(resp.as_bytes());
        });
    }
}

fn header(req: &str, name: &str) -> Option<String> {
    req.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) { Some(v.trim().to_string()) } else { None }
    })
}
type Resp = (&'static str, &'static str, String);
fn jresp(code: &'static str, v: Value) -> Resp { (code, "application/json", v.to_string()) }
fn forbidden(action: &str) -> Resp {
    jresp("403 Forbidden", json!({"error": format!("forbidden: {} not permitted for role", action),
                                  "rbac": "viewer<operator<admin via X-Forge-Role"}))
}

fn route(req: &str, no_ui: bool, store: &Arc<Mutex<Store>>) -> Resp {
    let first = req.lines().next().unwrap_or("").to_string();
    let parts: Vec<&str> = first.split_whitespace().collect();
    let (method, path) = (parts.get(0).cloned().unwrap_or(""), parts.get(1).cloned().unwrap_or(""));
    let path = path.split('?').next().unwrap_or(path);
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    let role = header(req, "x-forge-role").and_then(|s| Role::parse(&s)).unwrap_or(Role::Viewer);
    let actor = header(req, "x-forge-actor").unwrap_or_else(|| "anonymous".into());
    let parse = |b: &str| serde_json::from_str::<Value>(b);
    let st = store.lock().unwrap();
    match (method, path) {
        ("GET", "/health") => jresp("200 OK", json!({"status": "ok", "engine": ENGINE_VERSION,
            "no_ui": no_ui, "egress": "none", "no_push_surface": true, "no_device_session": true})),
        ("GET", "/openapi.json") => jresp("200 OK", openapi()),
        ("GET", "/api/v1/profile") => jresp("200 OK",
            json!({"capability_matrix": capability_matrix(), "profile_cells": profile_cells()})),
        ("GET", "/api/v1/sample") => ("200 OK", "application/json", sample::SAMPLE_JSON.to_string()),
        ("GET", "/api/v1/oracle") => jresp("200 OK", json!({
            "claim": "consistency-only", "lab_verified": false,
            "corpus": m5::oracle_corpus().get("corpus"),
            "cases": m5::oracle_corpus().get("cases").and_then(|x| x.as_array()).map(|a| a.len()),
            "fidelity": m5::oracle_corpus().get("fidelity")})),
        ("POST", "/api/v1/oracle/run") => {
            if !role.can("simulate") { st.audit(&actor, role, "oracle", "fixture-corpus", "forbidden"); return forbidden("oracle"); }
            let corpus = if body.trim().is_empty() { m5::oracle_corpus() }
                else { match parse(&body) {
                    Ok(v) if v.get("cases").and_then(|x| x.as_array()).map(|a| !a.is_empty()).unwrap_or(false) => v,
                    Ok(_) => m5::oracle_corpus(),
                    Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string(), "status": "rejected"})) } };
            let out = m5::run_oracle_corpus(&corpus);
            st.audit(&actor, role, "oracle", "fixture-corpus",
                     if out["cases_mismatched"].as_u64().unwrap_or(0) == 0 { "ok" } else { "mismatch" });
            jresp("200 OK", out)
        }
        ("POST", "/api/v1/scale") => {
            if !role.can("simulate") { st.audit(&actor, role, "scale", "fixture", "forbidden"); return forbidden("scale"); }
            let v = if body.trim().is_empty() { json!({}) }
                else { match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string(), "status": "rejected"})) } };
            let devices = v.get("devices").and_then(|x| x.as_u64()).unwrap_or(500) as usize;
            let flows = v.get("flows").and_then(|x| x.as_u64()).unwrap_or(5000) as usize;
            let iterations = v.get("iterations").and_then(|x| x.as_u64()).unwrap_or(3) as usize;
            if flows > 10000 || iterations > 10 {
                return jresp("400 Bad Request", json!({"status": "rejected",
                    "error": "scale request exceeds local test envelope flows<=10000 iterations<=10"}));
            }
            let out = m5::run_scale(devices, flows, iterations);
            st.audit(&actor, role, "scale", "fixture", if out["status"] == "rejected" { "rejected" } else { "ok" });
            jresp(if out["status"] == "rejected" { "400 Bad Request" } else { "200 OK" }, out)
        }
        ("GET", "/api/v1/snapshots") => jresp("200 OK", st.list_snapshots()),
        ("POST", "/api/v1/snapshots") => {
            if !role.can("import") { st.audit(&actor, role, "import", "?", "forbidden"); return forbidden("import"); }
            let v = match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string(), "status": "rejected"})) };
            let (snap, meta) = match m3::unwrap_import(&v) {
                Ok(x) => x, Err(e) => { st.audit(&actor, role, "import", "?", "rejected");
                    return jresp("400 Bad Request", json!({"error": e, "status": "rejected"})); } };
            match st.put_snapshot(&snap, &meta) {
                Ok(r) => { st.audit(&actor, role, "import", r["snapshot_id"].as_str().unwrap_or("?"), "ok");
                           jresp("201 Created", r) }
                Err(e) => { st.audit(&actor, role, "import", "?", "rejected");
                            jresp("400 Bad Request", json!({"error": e, "status": "rejected"})) }
            }
        }
        ("GET", "/api/v1/simulations") => jresp("200 OK", st.list_simulations()),
        ("POST", "/api/v1/simulations") => {
            if !role.can("simulate") { st.audit(&actor, role, "simulate", "?", "forbidden"); return forbidden("simulate"); }
            let v = match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string(), "status": "rejected"})) };
            let sid = v.get("snapshot_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            match st.run_simulation(&sid, &v) {
                Ok(out) => { st.audit(&actor, role, "simulate", &sid,
                                 if out["status"] == "rejected" { "rejected" } else { "ok" });
                             jresp(if out["status"] == "rejected" { "400 Bad Request" } else { "201 Created" }, out) }
                Err(e) => jresp("404 Not Found", json!({"error": e, "status": "rejected"})),
            }
        }
        ("POST", "/api/v1/simulations/compare") => {
            let v = match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string()})) };
            match st.compare(v["a"].as_str().unwrap_or(""), v["b"].as_str().unwrap_or("")) {
                Ok(r) => jresp("200 OK", r),
                Err(e) => jresp("404 Not Found", json!({"error": e})),
            }
        }
        ("GET", "/api/v1/audit") => {
            if !role.can("audit") { return forbidden("audit"); }
            jresp("200 OK", st.audit_log())
        }
        ("POST", "/api/v1/simulate") => {
            let v = match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string()})) };
            let snap = v.get("snapshot").cloned().unwrap_or_else(|| v.clone());
            match import_snapshot(&snap, false) {
                Ok(r) => { let out = m2::simulate(&r["snapshot"], &v);
                    jresp(if out["status"] == "rejected" { "400 Bad Request" } else { "200 OK" }, out) }
                Err(e) => jresp("400 Bad Request", json!({"error": e, "status": "rejected"})),
            }
        }
        ("POST", "/api/v1/check") | ("POST", "/api/v1/import") => {
            let v = match parse(&body) { Ok(v) => v, Err(e) => return jresp("400 Bad Request", json!({"error": e.to_string()})) };
            match import_snapshot(&v, false) {
                Ok(r) => jresp("200 OK", if path.ends_with("check") {
                    check_snapshot(&r["snapshot"], None) } else { r["import_report"].clone() }),
                Err(e) => jresp("400 Bad Request", json!({"error": e, "status": "rejected"})),
            }
        }
        ("GET", "/") if !no_ui => ("200 OK", "text/html", m3::GUI_HTML.to_string()),
        ("GET", "/") => jresp("404 Not Found", json!({"error": "no-ui mode"})),
        _ => {
            if let Some(id) = path.strip_prefix("/api/v1/snapshots/") {
                match method {
                    "GET" => match st.get_snapshot(id) {
                        Some(r) => jresp("200 OK", r),
                        None => jresp("404 Not Found", json!({"error": "snapshot not found"})),
                    },
                    "DELETE" => {
                        if !role.can("delete") { st.audit(&actor, role, "delete", id, "forbidden"); return forbidden("delete"); }
                        let ok = st.delete_snapshot(id);
                        st.audit(&actor, role, "delete", id, if ok { "ok" } else { "not-found" });
                        jresp(if ok { "200 OK" } else { "404 Not Found" },
                              json!({"deleted": ok, "snapshot_id": id,
                                     "retention": "admin delete; simulation history retained immutable"}))
                    }
                    _ => jresp("405 Method Not Allowed", json!({"error": "method not allowed"})),
                }
            } else if let Some(id) = path.strip_prefix("/api/v1/simulations/") {
                match method {
                    "GET" => match st.get_simulation(id) {
                        Some(r) => jresp("200 OK", r),
                        None => jresp("404 Not Found", json!({"error": "run not found"})),
                    },
                    _ => jresp("405 Method Not Allowed",
                               json!({"error": "reports are immutable; no update/delete route"})),
                }
            } else {
                jresp("404 Not Found", json!({"error": "not found", "note": "no push/device route exists"}))
            }
        }
    }
}
