//! M3: molecule-new export/import contract, SQLite history, RBAC/audit, GUI.
//! Local only: no live Molecule/device, no egress from serve, no push surface.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

pub const EXPORT_CONTRACT: &str = "molecule-new-snapshot-export/1";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Role { Viewer, Operator, Admin }
impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s.to_ascii_lowercase().as_str() {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self { Role::Viewer => "viewer", Role::Operator => "operator", Role::Admin => "admin" }
    }
    pub fn can(&self, action: &str) -> bool {
        match action {
            "read" => true,
            "import" | "simulate" => *self >= Role::Operator,
            "delete" | "audit" => *self >= Role::Admin,
            _ => false,
        }
    }
}

/// Source-side redaction (D2): molecule-new export envelope. Fixture client —
/// in production molecule-new produces this; here it proves the contract.
pub fn make_export(snapshot: &Value, source_instance: &str) -> Result<Value, String> {
    if !matches!(snapshot.get("schema").and_then(|x| x.as_str()), Some(SCHEMA) | Some(LEGACY_SCHEMA)) {
        return Err(format!("export refused: schema must be {}", SCHEMA));
    }
    let mut snap = snapshot.clone(); snap.as_object_mut().unwrap().insert("schema".into(), Value::String(SCHEMA.into()));
    let mut total = 0usize;
    if let Some(devs) = snap.get_mut("devices").and_then(|x| x.as_array_mut()) {
        for d in devs {
            if let Some(cfg) = d.get("config").and_then(|x| x.as_str()).map(|s| s.to_string()) {
                let (red, n) = redact_config(&cfg);
                total += n;
                d.as_object_mut().unwrap().insert("config".into(), Value::String(red));
            }
        }
    }
    Ok(json!({
        "contract": EXPORT_CONTRACT,
        "source": {"system": "molecule-new", "instance": source_instance,
                   "note": "fixture client; no live Molecule contact in M3 local build"},
        "redaction": {"at_source": true, "method": "field-scoped (§2.1)",
                      "redactions": total, "credentials_included": false},
        "snapshot": snap,
    }))
}

/// Accept export envelope or bare snapshot file. Import re-checks redaction
/// (defence in depth): unredacted secret material rejects, never echoes.
pub fn unwrap_import(v: &Value) -> Result<(Value, Value), String> {
    if let Some(c) = v.get("contract").and_then(|x| x.as_str()) {
        if c != EXPORT_CONTRACT {
            return Err(format!("import refused: unknown export contract '{}'", c));
        }
        if v.pointer("/redaction/at_source").and_then(|x| x.as_bool()) != Some(true) {
            return Err("import refused: export envelope lacks source redaction attestation".into());
        }
        if v.pointer("/redaction/credentials_included").and_then(|x| x.as_bool()) == Some(true) {
            return Err("import refused: credentials must never be exported".into());
        }
        let snap = v.get("snapshot").cloned().ok_or("export envelope missing snapshot")?;
        let meta = json!({"source": v.get("source"), "redaction": v.get("redaction"),
                          "contract": EXPORT_CONTRACT});
        Ok((snap, meta))
    } else {
        Ok((v.clone(), json!({"source": {"system": "file"}, "contract": null})))
    }
}

pub struct Store { conn: Connection }
impl Store {
    pub fn open(path: &str) -> Result<Store, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS snapshots(
               id TEXT PRIMARY KEY, content_hash TEXT NOT NULL, export_timestamp INTEGER,
               source_json TEXT NOT NULL, snapshot_json TEXT NOT NULL, report_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS simulations(
               id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL, request_json TEXT NOT NULL,
               report_json TEXT NOT NULL, profile_version TEXT NOT NULL,
               evidence_revision TEXT NOT NULL, seq INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS audit(
               seq INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, role TEXT,
               action TEXT, target TEXT, result TEXT);",
        ).map_err(|e| e.to_string())?;
        Ok(Store { conn })
    }
    pub fn audit(&self, actor: &str, role: Role, action: &str, target: &str, result: &str) {
        let _ = self.conn.execute(
            "INSERT INTO audit(actor,role,action,target,result) VALUES(?1,?2,?3,?4,?5)",
            params![actor, role.name(), action, target, result]);
    }
    pub fn audit_log(&self) -> Value {
        let mut st = self.conn.prepare("SELECT seq,actor,role,action,target,result FROM audit ORDER BY seq").unwrap();
        let rows = st.query_map([], |r| Ok(json!({"seq": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?,
            "role": r.get::<_, String>(2)?, "action": r.get::<_, String>(3)?,
            "target": r.get::<_, String>(4)?, "result": r.get::<_, String>(5)?})))
            .map(|it| it.filter_map(|x| x.ok()).collect::<Vec<_>>()).unwrap_or_default();
        json!(rows)
    }
    /// Immutable snapshot: same id + same content = idempotent; same id +
    /// different content = refused (re-import creates a new snapshot id).
    pub fn put_snapshot(&self, snap: &Value, meta: &Value) -> Result<Value, String> {
        let imp = import_snapshot(snap, true)?; // strict: reject unredacted
        let stored = &imp["snapshot"];
        let id = stored.get("snapshot_id").and_then(|x| x.as_str())
            .ok_or("snapshot_id required")?.to_string();
        let hash = fnv_hash(&canonical_json(stored));
        if let Ok(existing) = self.conn.query_row(
            "SELECT content_hash FROM snapshots WHERE id=?1", params![id],
            |r| r.get::<_, String>(0)) {
            if existing == hash {
                return Ok(json!({"snapshot_id": id, "content_hash": hash, "idempotent": true,
                                 "import_report": imp["import_report"]}));
            }
            return Err(format!("snapshot {} already exists with different content; snapshots are immutable, use a new id", id));
        }
        let check = check_snapshot(stored, None);
        let report = json!({"import_report": imp["import_report"], "completeness":
            check["devices"].as_array().map(|ds| ds.iter().map(|d| json!({
                "device": d["device"], "completeness": d["completeness"],
                "age_hours": d["age_hours"], "classification": d["classification"]})).collect::<Vec<_>>()),
            "links": check["links"], "gaps": check["gaps"],
            "unknown_reasons": check["unknown_reasons"], "verdict": check["verdict"]});
        self.conn.execute(
            "INSERT INTO snapshots(id,content_hash,export_timestamp,source_json,snapshot_json,report_json)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![id, hash, stored.get("export_timestamp").and_then(|x| x.as_i64()),
                    meta.to_string(), stored.to_string(), report.to_string()])
            .map_err(|e| e.to_string())?;
        Ok(json!({"snapshot_id": id, "content_hash": hash, "idempotent": false,
                  "source": meta, "report": report}))
    }
    pub fn get_snapshot(&self, id: &str) -> Option<Value> {
        self.conn.query_row(
            "SELECT content_hash,source_json,snapshot_json,report_json FROM snapshots WHERE id=?1",
            params![id], |r| Ok(json!({"snapshot_id": id, "content_hash": r.get::<_, String>(0)?,
                "source": serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap_or(json!(null)),
                "snapshot": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(json!(null)),
                "report": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or(json!(null))})))
            .ok()
    }
    pub fn list_snapshots(&self) -> Value {
        let mut st = self.conn.prepare("SELECT id,content_hash,export_timestamp FROM snapshots ORDER BY id").unwrap();
        let rows = st.query_map([], |r| Ok(json!({"snapshot_id": r.get::<_, String>(0)?,
            "content_hash": r.get::<_, String>(1)?, "export_timestamp": r.get::<_, Option<i64>>(2)?})))
            .map(|it| it.filter_map(|x| x.ok()).collect::<Vec<_>>()).unwrap_or_default();
        json!(rows)
    }
    pub fn delete_snapshot(&self, id: &str) -> bool {
        self.conn.execute("DELETE FROM snapshots WHERE id=?1", params![id]).unwrap_or(0) > 0
    }
    pub fn run_simulation(&self, snapshot_id: &str, request: &Value) -> Result<Value, String> {
        let rec = self.get_snapshot(snapshot_id)
            .ok_or_else(|| format!("snapshot {} not found", snapshot_id))?;
        let snap = rec["snapshot"].clone();
        let mut report = m2::simulate(&snap, request);
        if report["status"] == "rejected" { return Ok(report); }
        let seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq),0)+1 FROM simulations", [], |r| r.get(0)).unwrap_or(1);
        let evidence_revision = if request.get("lab_verified_scope").and_then(|x| x.as_bool()).unwrap_or(false)
            { "lab1" } else { "doc1" };
        let run_id = format!("run-{}-{}", seq,
            &fnv_hash(&format!("{}|{}", canonical_json(&snap), canonical_json(request)))[9..21]);
        if let Some(o) = report.as_object_mut() {
            o.insert("run_id".into(), json!(run_id));
            o.insert("evidence_revision".into(), json!(evidence_revision));
            o.insert("immutable".into(), json!(true));
        }
        self.conn.execute(
            "INSERT INTO simulations(id,snapshot_id,request_json,report_json,profile_version,evidence_revision,seq)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![run_id, snapshot_id, request.to_string(), report.to_string(),
                    PROFILE_VERSION, evidence_revision, seq])
            .map_err(|e| e.to_string())?;
        Ok(report)
    }
    pub fn get_simulation(&self, id: &str) -> Option<Value> {
        self.conn.query_row("SELECT report_json FROM simulations WHERE id=?1", params![id],
            |r| r.get::<_, String>(0)).ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }
    pub fn list_simulations(&self) -> Value {
        let mut st = self.conn.prepare(
            "SELECT id,snapshot_id,profile_version,evidence_revision,report_json FROM simulations ORDER BY seq").unwrap();
        let rows = st.query_map([], |r| {
            let rep: Value = serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or(json!(null));
            Ok(json!({"run_id": r.get::<_, String>(0)?, "snapshot_id": r.get::<_, String>(1)?,
                "profile_version": r.get::<_, String>(2)?, "evidence_revision": r.get::<_, String>(3)?,
                "verdict": rep["verdict"], "predicted_outcome": rep["predicted_outcome"],
                "edits": rep["edits"]}))
        }).map(|it| it.filter_map(|x| x.ok()).collect::<Vec<_>>()).unwrap_or_default();
        json!(rows)
    }
    pub fn compare(&self, a: &str, b: &str) -> Result<Value, String> {
        let ra = self.get_simulation(a).ok_or_else(|| format!("run {} not found", a))?;
        let rb = self.get_simulation(b).ok_or_else(|| format!("run {} not found", b))?;
        let cross = ra["snapshot_id"] != rb["snapshot_id"];
        let evidence_diff = ra["evidence_revision"] != rb["evidence_revision"]
            || ra["profile_version"] != rb["profile_version"];
        let verdict_diff = ra["verdict"] != rb["verdict"];
        Ok(json!({
            "a": {"run_id": a, "snapshot_id": ra["snapshot_id"], "verdict": ra["verdict"],
                  "predicted_outcome": ra["predicted_outcome"],
                  "profile_version": ra["profile_version"], "evidence_revision": ra["evidence_revision"]},
            "b": {"run_id": b, "snapshot_id": rb["snapshot_id"], "verdict": rb["verdict"],
                  "predicted_outcome": rb["predicted_outcome"],
                  "profile_version": rb["profile_version"], "evidence_revision": rb["evidence_revision"]},
            "cross_snapshot": cross,
            "label": if cross { "cross-snapshot compare: conflates network + model change" }
                     else { "same snapshot" },
            "evidence_revision_differs": evidence_diff,
            "verdict_difference_cause": if verdict_diff && evidence_diff {
                    "evidence-caused (labelled, never presented as network change, E9)" }
                else if verdict_diff { "edit/model difference under same evidence revision" }
                else { "no verdict difference" },
            "historical_reports_rewritten": false,
            "flows_changed_a": ra["blast_radius"]["flows_changed"],
            "flows_changed_b": rb["blast_radius"]["flows_changed"],
        }))
    }
}

pub fn openapi_m3() -> Value {
    json!({"openapi": "3.0.0",
      "info": {"title": "ForgeWhatIf M4", "version": "0.4.0",
               "description": "What-if prediction. No push route, no device session, serve makes no egress."},
      "paths": {
        "/health": {"get": {"summary": "health"}},
        "/api/v1/profile": {"get": {"summary": "capability matrix + evidence cells"}},
        "/api/v1/sample": {"get": {"summary": "SAMPLE fixture snapshot (labelled)"}},
        "/api/v1/snapshots": {
          "post": {"summary": "import molecule-new export envelope or snapshot file (operator+); source+import redaction"},
          "get": {"summary": "list snapshots"}},
        "/api/v1/snapshots/{id}": {
          "get": {"summary": "snapshot + completeness/classification report"},
          "delete": {"summary": "delete snapshot (admin only)"}},
        "/api/v1/simulations": {
          "post": {"summary": "run simulation {snapshot_id, preset|edits} (operator+), immutable report"},
          "get": {"summary": "history list with profile/evidence revision labels"}},
        "/api/v1/simulations/{id}": {"get": {"summary": "immutable report"}},
        "/api/v1/simulations/compare": {"post": {"summary": "compare {a,b}, cross-snapshot + evidence labels"}},
        "/api/v1/check": {"post": {"summary": "baseline self-check (stateless)"}},
        "/api/v1/import": {"post": {"summary": "stateless import report (legacy M1)"}},
        "/api/v1/simulate": {"post": {"summary": "stateless simulate (legacy M2)"}},
        "/api/v1/audit": {"get": {"summary": "audit log (admin only)"}}},
      "x-no-push-surface": true, "x-no-device-session": true, "x-serve-egress": "none",
      "x-rbac": "X-Forge-Role: viewer|operator|admin (skeleton; SSO is Molecule IAM later)"})
}

pub const GUI_HTML: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ForgeWhatIf — Simulate (M4)</title><style>
body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{padding:12px 20px;background:#1e293b;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
h1{font-size:18px;margin:0}.badge{background:#b45309;color:#fff;padding:2px 8px;border-radius:8px;font-size:12px}
nav button{background:#334155;color:#e2e8f0;border:0;padding:8px 16px;border-radius:8px;cursor:pointer}
nav button.on{background:#2563eb}main{padding:16px 20px;display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){main{grid-template-columns:1fr}}
.card{background:#1e293b;border-radius:12px;padding:14px}h2{font-size:15px;margin:0 0 10px}
.dev{display:inline-block;background:#334155;border:2px solid #475569;border-radius:10px;padding:8px 12px;margin:4px;cursor:pointer}
.dev.sel{border-color:#38bdf8}.preset{display:block;width:100%;text-align:left;margin:4px 0;background:#334155;color:#e2e8f0;border:0;padding:9px;border-radius:8px;cursor:pointer}
.preset.sel{background:#2563eb}button.run{background:#16a34a;color:#fff;border:0;padding:10px 22px;border-radius:8px;font-size:15px;cursor:pointer}
pre{white-space:pre-wrap;font-size:12px;background:#0b1220;padding:10px;border-radius:8px;max-height:420px;overflow:auto}
.verdict{font-size:20px;font-weight:700}.Unknown{color:#fbbf24}.Safe{color:#4ade80}
[class*="Will-break"]{color:#f87171}.Warning{color:#fb923c}table{border-collapse:collapse;font-size:12px}
td,th{border:1px solid #475569;padding:4px 8px}select,input{background:#0b1220;color:#e2e8f0;border:1px solid #475569;border-radius:6px;padding:6px}
</style></head><body>
<header><h1>ForgeWhatIf</h1><span class="badge" id="sampleBadge">SAMPLE fixture</span>
<nav><button id="tabSim" class="on" onclick="show('sim')">Simulate</button>
<button id="tabEng" onclick="show('eng')">Engine</button></nav>
<label>Role <select id="role"><option>viewer</option><option selected>operator</option><option>admin</option></select></label>
<span id="snapInfo">no snapshot</span></header>
<main id="sim">
<section class="card"><h2>Topology — click device</h2><div id="topo">loading…</div>
<h2 style="margin-top:14px">Device snapshot</h2><pre id="devPanel">select a device</pre></section>
<section class="card"><h2>Change X (presets)</h2><div id="presets"></div>
<p><button class="run" onclick="runSim()">Run simulation</button>
<label><input type="checkbox" id="labScope"> lab-verified scope (test flag)</label></p>
<div class="verdict" id="verdict"></div><div id="predicted"></div>
<h2 style="margin-top:12px">Blast radius / reasons / Not-evaluated</h2><pre id="blast">—</pre>
<h2>Reachability before → after</h2><div id="matrix">—</div>
<h2 style="margin-top:12px">History + compare</h2><div id="history">—</div>
<p><button onclick="compareRuns()">Compare selected two</button></p><pre id="compareOut"></pre></section>
</main>
<main id="eng" style="display:none"><section class="card"><h2>How the engine knows</h2>
<ol><li>Parse config (fail-closed classification)</li><li>Merge observed state + topology (boundary nodes for uncollected)</li>
<li>Baseline compute + self-check vs observed</li><li>Apply change X to a copy — real network untouched</li>
<li>Recompute (steady state)</li><li>Diff: Broken / Changed / Still OK / Unknown + blast radius</li></ol>
<p><b>Unknown is never Safe.</b> Documentation-derived decisive evidence cannot earn Safe or Will-break (P0-24).
Safe-within-evaluated-scope is never rendered green-as-Safe. Not-evaluated space is listed, not hidden.</p>
<p><b>Closed-world limit:</b> unmanaged switches, provider L2 clouds and external peers exist.
Anything outside the collected snapshot is a boundary node; paths through it are Unknown.</p>
<p>No push surface exists. No device session is ever opened. Secrets are redacted at Molecule export and re-checked at import, never stored.</p>
</section></main>
<script>
let snap=null,snapId=null,preset='shutdown-uplink',runs=[];
const PRESETS=['shutdown-uplink','vlan-move','acl-deny','bgp-local-pref','static-route-remove'];
function hdr(){return {'Content-Type':'application/json','X-Forge-Role':document.getElementById('role').value,'X-Forge-Actor':'gui'}}
function show(t){document.getElementById('sim').style.display=t=='sim'?'grid':'none';
 document.getElementById('eng').style.display=t=='eng'?'grid':'none';
 document.getElementById('tabSim').className=t=='sim'?'on':'';document.getElementById('tabEng').className=t=='eng'?'on':''}
async function boot(){
 snap=await (await fetch('/api/v1/sample')).json();
 const topo=document.getElementById('topo');topo.innerHTML='';
 snap.devices.forEach(d=>{const el=document.createElement('span');el.className='dev';
  el.textContent=d.id+' ('+d.vendor+')';el.onclick=()=>{document.querySelectorAll('.dev').forEach(x=>x.classList.remove('sel'));
  el.classList.add('sel');document.getElementById('devPanel').textContent=
   d.id+' '+d.vendor+' '+(d.version||'version unknown')+'\ninterfaces: '+(d.interfaces||[]).map(i=>i.name+':'+i.oper).join(', ')+
   '\nroutes observed: '+(d.routes||[]).length+'\n--- redacted config ---\n'+d.config};topo.appendChild(el)});
 (snap.hosts||[]).forEach(h=>{const el=document.createElement('span');el.className='dev';
  el.textContent=h.id+' '+h.ip+' VLAN'+h.vlan;topo.appendChild(el)});
 const pr=document.getElementById('presets');
 PRESETS.forEach(p=>{const b=document.createElement('button');b.className='preset'+(p==preset?' sel':'');
  b.textContent=p;b.onclick=()=>{preset=p;document.querySelectorAll('.preset').forEach(x=>x.classList.remove('sel'));b.classList.add('sel')};pr.appendChild(b)});
 const r=await fetch('/api/v1/snapshots',{method:'POST',headers:hdr(),body:JSON.stringify(snap)});
 const j=await r.json();snapId=j.snapshot_id;
 document.getElementById('snapInfo').textContent='snapshot '+(snapId||JSON.stringify(j))+' age/quality in report';
 loadHistory();}
async function runSim(){
 const r=await fetch('/api/v1/simulations',{method:'POST',headers:hdr(),
  body:JSON.stringify({snapshot_id:snapId,preset:preset,lab_verified_scope:document.getElementById('labScope').checked})});
 const j=await r.json();const v=document.getElementById('verdict');
 v.textContent='Verdict: '+(j.verdict||j.error);v.className='verdict '+(j.verdict||'');
 document.getElementById('predicted').textContent='Predicted outcome (calculation): '+(j.predicted_outcome||'—')+
  ' · run '+(j.run_id||'—')+' · evidence '+(j.evidence_revision||'—');
 document.getElementById('blast').textContent=JSON.stringify({blast_radius:j.blast_radius,
  unknown_reasons:j.unknown_reasons,not_evaluated:j.not_evaluated,change_cone:j.change_cone},null,1);
 let rows='<table><tr><th>flow</th><th>before</th><th>after</th></tr>';
 (j.flows_before||[]).forEach((f,i)=>{rows+='<tr><td>'+(f.label||i)+'</td><td>'+f.result+'</td><td>'+(j.flows_after[i]||{}).result+'</td></tr>'});
 document.getElementById('matrix').innerHTML=rows+'</table>';loadHistory();}
async function loadHistory(){
 const j=await (await fetch('/api/v1/simulations',{headers:hdr()})).json();runs=j;
 document.getElementById('history').innerHTML=j.map((r,i)=>'<label><input type="checkbox" class="cmp" value="'+r.run_id+'"> '+
  r.run_id+' '+r.snapshot_id+' verdict='+r.verdict+' predicted='+r.predicted_outcome+
  ' profile='+r.profile_version+' evidence='+r.evidence_revision+'</label><br>').join('')||'none';}
async function compareRuns(){
 const sel=[...document.querySelectorAll('.cmp:checked')].map(x=>x.value);
 if(sel.length!=2){alert('pick exactly two runs');return}
 const r=await fetch('/api/v1/simulations/compare',{method:'POST',headers:hdr(),body:JSON.stringify({a:sel[0],b:sel[1]})});
 document.getElementById('compareOut').textContent=JSON.stringify(await r.json(),null,1);}
boot();
</script></body></html>"#;
