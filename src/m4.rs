//! ForgeSimulator M4: protocol depth + report depth (plan v2.5 §10.2).
//! Matrix M4 cells modelled with goldens; FHRP/MLAG/stack stay U (P0-13),
//! FortiOS redistribution/stub/confed/aggregate stay U per matrix.
//! No device session, no push surface. Unknown is never Safe.
use crate::*;
use crate::m2::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn area_num(s: &str) -> u32 {
    if let Some(rest) = s.strip_prefix("0.0.0.") { rest.parse().unwrap_or(0) }
    else { s.parse().unwrap_or(0) }
}

/// Parse M4 constructs into the overlay. Called at end of parse_overlay.
pub fn extend_overlay(d: &DeviceModel, o: &mut Overlay) {
    match d.vendor.as_str() {
        "eos" | "ios-xe" => extend_cisco(d, o),
        "junos" => extend_junos(d, o),
        "fortios" => extend_forti(d, o),
        _ => {}
    }
    o.redistribute.sort(); o.redistribute.dedup();
    o.bgp_aggregates.sort(); o.bgp_aggregates.dedup();
}

fn extend_cisco(d: &DeviceModel, o: &mut Overlay) {
    let mut ctx = ""; // ospf|bgp
    for raw in d.redacted_config.lines() {
        let t = raw.trim(); let low = t.to_lowercase();
        let p: Vec<&str> = t.split_whitespace().collect();
        if t.is_empty() || t == "!" { continue; }
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if !indented {
            ctx = if low.starts_with("router ospf") { "ospf" }
                  else if low.starts_with("router bgp") { "bgp" } else { "" };
            if low.starts_with("spanning-tree mode mst") { o.stp_mode = Some("mst".into()); }
            else if low.starts_with("spanning-tree mst configuration") { /* block follows indented */ ctx = "mst"; }
            else if low.starts_with("spanning-tree mst ") && low.contains("priority") {
                // spanning-tree mst <instance> priority <n>
                if let (Some(i), Some(pr)) = (p.get(2).and_then(|x| x.parse::<u32>().ok()),
                                              p.last().and_then(|x| x.parse::<u32>().ok())) {
                    o.mst_priority.insert(i, pr);
                }
            } else if low.starts_with("ip nat inside source") {
                o.nat_source = true;
                // list <acl> interface <iface> overload | list <acl> pool <name> | static <inside> <global>
                let mut rule = json!({"kind": "source", "raw": t, "overload": low.contains("overload")});
                if let Some(j) = p.iter().position(|x| *x == "interface") {
                    rule["outside_iface"] = json!(canonical_iface(p.get(j + 1).cloned().unwrap_or("")));
                }
                if let Some(j) = p.iter().position(|x| *x == "pool") {
                    rule["pool"] = json!(p.get(j + 1).cloned().unwrap_or(""));
                }
                if p.get(4) == Some(&"static") {
                    rule["kind"] = json!("static");
                    rule["inside"] = json!(p.get(5).cloned().unwrap_or(""));
                    rule["global"] = json!(p.get(6).cloned().unwrap_or(""));
                }
                if let Some(j) = p.iter().position(|x| *x == "list") {
                    rule["acl"] = json!(p.get(j + 1).cloned().unwrap_or(""));
                }
                o.nat_rules.push(rule);
            } else if low.starts_with("ip nat pool") {
                o.nat_rules.push(json!({"kind": "pool", "name": p.get(3).cloned().unwrap_or(""),
                    "start": p.get(4).cloned().unwrap_or(""), "end": p.get(5).cloned().unwrap_or("")}));
            }
            continue;
        }
        match ctx {
            "ospf" => {
                if low.starts_with("redistribute ") && p.len() >= 2 {
                    let metric = p.iter().position(|x| *x == "metric")
                        .and_then(|j| p.get(j + 1)).and_then(|x| x.parse().ok()).unwrap_or(20);
                    o.redistribute.push(("ospf".into(), p[1].to_lowercase(), metric));
                } else if low.starts_with("area ") && p.len() >= 3 {
                    let area = area_num(p[1]);
                    if p[2] == "stub" { o.ospf_area_types.insert(area, "stub".into()); }
                    else if p[2] == "nssa" { o.ospf_area_types.insert(area, "nssa".into()); }
                    else if p[2] == "range" && p.len() >= 5 {
                        if let (Some(n), Some(m)) = (parse_ipv4(p[3]), parse_ipv4(p[4])) {
                            o.ospf_area_ranges.push((area, fmt_prefix((prefix_of(n, mask_len(m)), mask_len(m)))));
                        }
                    } else if p[2] == "virtual-link" && p.len() >= 4 {
                        o.ospf_virtual_links.push((area, p[3].into()));
                    }
                }
            }
            "bgp" => {
                if low.starts_with("redistribute ") && p.len() >= 2 {
                    o.redistribute.push(("bgp".into(), p[1].to_lowercase(), 0));
                } else if low.starts_with("aggregate-address ") && p.len() >= 3 {
                    if let (Some(n), Some(m)) = (parse_ipv4(p[1]), parse_ipv4(p[2])) {
                        o.bgp_aggregates.push((fmt_prefix((prefix_of(n, mask_len(m)), mask_len(m))),
                            low.contains("summary-only"), low.contains("as-set")));
                    } else if let Some(pfx) = parse_prefix(p[1]) {
                        o.bgp_aggregates.push((fmt_prefix(pfx), low.contains("summary-only"), low.contains("as-set")));
                    }
                } else if low.starts_with("bgp confederation identifier") {
                    o.bgp_confed_as = p.last().and_then(|x| x.parse().ok());
                } else if low.starts_with("bgp confederation peers") {
                    for x in &p[3..] { if let Ok(v) = x.parse::<u32>() { o.bgp_confed_peers.push(v); } }
                }
            }
            "mst" => {
                if low.starts_with("name ") {
                    let rev = o.mst_region.as_ref().map(|r| r.1).unwrap_or(0);
                    o.mst_region = Some((p[1].into(), rev));
                } else if low.starts_with("revision ") {
                    let name = o.mst_region.as_ref().map(|r| r.0.clone()).unwrap_or_default();
                    o.mst_region = Some((name, p[1].parse().unwrap_or(0)));
                } else if low.starts_with("instance ") && low.contains("vlan") {
                    // instance <n> vlan <list>
                    if let Some(inst) = p.get(1).and_then(|x| x.parse::<u32>().ok()) {
                        if let Some(j) = p.iter().position(|x| *x == "vlan") {
                            let mut vlans = vec![];
                            for part in p[j + 1].split(',') {
                                if let Some((a, b)) = part.split_once('-') {
                                    if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) { vlans.extend(a..=b); }
                                } else if let Ok(v) = part.parse::<u32>() { vlans.push(v); }
                            }
                            o.mst_instances.insert(inst, vlans);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if o.stp_mode.as_deref() == Some("mst") && o.mst_instances.is_empty() {
        o.unsupported.push("unsupported-config".into()); // MST mode without instance map: U
    }
}

fn extend_junos(d: &DeviceModel, o: &mut Overlay) {
    // policy-statement name -> from-protocol (redistribution subset)
    let mut policies: BTreeMap<String, String> = BTreeMap::new();
    for raw in d.redacted_config.lines() {
        let t = raw.trim(); let p: Vec<&str> = t.split_whitespace().collect();
        if t.starts_with("set policy-options policy-statement") && t.contains("from protocol") {
            if let Some(j) = p.iter().position(|x| *x == "protocol") {
                if let Some(proto) = p.get(j + 1) { policies.insert(p[3].into(), proto.to_string()); }
            }
        }
    }
    for raw in d.redacted_config.lines() {
        let t = raw.trim(); let p: Vec<&str> = t.split_whitespace().collect();
        if t.starts_with("set protocols ospf area") && p.len() >= 6 {
            let area = area_num(p[4]);
            if p[5] == "stub" { o.ospf_area_types.insert(area, "stub".into()); }
            else if p[5] == "nssa" { o.ospf_area_types.insert(area, "nssa".into()); }
            else if p[5] == "area-range" && p.len() >= 7 {
                if let Some(pfx) = parse_prefix(p[6]) { o.ospf_area_ranges.push((area, fmt_prefix(pfx))); }
            } else if p[5] == "virtual-link" {
                if let Some(j) = p.iter().position(|x| *x == "neighbor-id") {
                    if let Some(rid) = p.get(j + 1) { o.ospf_virtual_links.push((area, rid.to_string())); }
                }
            }
        } else if t.starts_with("set protocols ospf export") {
            if let Some(proto) = p.last().and_then(|name| policies.get(*name)) {
                o.redistribute.push(("ospf".into(), proto.clone(), 20));
            } else { o.unsupported.push("unsupported-config".into()); }
        } else if t.starts_with("set protocols bgp group") && t.contains(" export ") {
            if let Some(proto) = p.last().and_then(|name| policies.get(*name)) {
                o.redistribute.push(("bgp".into(), proto.clone(), 0));
            } else { o.unsupported.push("unsupported-config".into()); }
        } else if t.starts_with("set routing-options aggregate route") && p.len() >= 6 {
            if let Some(pfx) = parse_prefix(p[5]) {
                o.bgp_aggregates.push((fmt_prefix(pfx), t.contains("discard") == false && t.contains("summary-only"),
                    t.contains("as-set")));
            }
        } else if t.starts_with("set routing-options confederation") {
            // set routing-options confederation <as> members <as...>
            if let Some(v) = p.get(4).and_then(|x| x.parse::<u32>().ok()) { o.bgp_confed_as = Some(v); }
            if let Some(j) = p.iter().position(|x| *x == "members") {
                for x in &p[j + 1..] { if let Ok(v) = x.parse::<u32>() { o.bgp_confed_peers.push(v); } }
            }
        } else if t.starts_with("set protocols mstp") {
            o.stp_mode = Some("mst".into());
            if t.contains("configuration-name") {
                let rev = o.mst_region.as_ref().map(|r| r.1).unwrap_or(0);
                o.mst_region = Some((p.last().cloned().unwrap_or("").into(), rev));
            } else if t.contains("revision-level") {
                let name = o.mst_region.as_ref().map(|r| r.0.clone()).unwrap_or_default();
                o.mst_region = Some((name, p.last().and_then(|x| x.parse().ok()).unwrap_or(0)));
            } else if t.contains("msti") {
                if let Some(j) = p.iter().position(|x| *x == "msti") {
                    if let Some(inst) = p.get(j + 1).and_then(|x| x.parse::<u32>().ok()) {
                        if t.contains("vlan") {
                            if let Some(k) = p.iter().position(|x| *x == "vlan") {
                                let mut vlans = vec![];
                                for part in p[k + 1].trim_matches(|c| c == '[' || c == ']').split(',') {
                                    if let Ok(v) = part.parse::<u32>() { vlans.push(v); }
                                }
                                o.mst_instances.insert(inst, vlans);
                            }
                        }
                        if t.contains("bridge-priority") {
                            if let Some(pr) = p.last().and_then(|x| x.parse::<u32>().ok()) {
                                o.mst_priority.insert(inst, pr);
                            }
                        }
                    }
                }
            }
        } else if t.starts_with("set security nat source") {
            o.nat_source = true;
            if o.nat_rules.is_empty() {
                o.nat_rules.push(json!({"kind": "source", "raw": "junos security nat source rule-set"}));
            }
        } else if t.starts_with("set chassis redundancy") || t.starts_with("set virtual-chassis")
            || t.contains("mc-lag") || t.starts_with("set protocols vrrp") {
            o.unsupported.push("unsupported-redundancy".into());
        }
    }
}

fn extend_forti(d: &DeviceModel, o: &mut Overlay) {
    // Matrix: FortiOS redistribution/stub/confed/aggregate = U; NAT return M4.
    let cfg = d.redacted_config.to_lowercase();
    for kw in ["redistribute", "aggregate-address", "confederation", "set stub", "set nssa"] {
        if cfg.contains(kw) { o.unsupported.push("unsupported-config".into()); }
    }
    if cfg.contains("config system ha") { o.unsupported.push("unsupported-redundancy".into()); }
    if o.policies.iter().any(|p| p["nat"] == json!(true)) {
        o.nat_source = true;
        o.nat_rules.push(json!({"kind": "policy-nat", "raw": "forti policy nat enable (stateful return)"}));
    }
}

/// Junos apply-groups expansion (M4 inheritance subset): group lines
/// `set groups <G> <rest>` applied by `set apply-groups <G>` expand to
/// `set <rest>`. Returns expanded config; unknown group stays (fail-closed
/// classification downstream). Wildcard groups are U: left unexpanded.
pub fn expand_apply_groups(cfg: &str) -> String {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut applied: Vec<String> = vec![];
    for raw in cfg.lines() {
        let t = raw.trim(); let p: Vec<&str> = t.split_whitespace().collect();
        if p.len() >= 4 && p[0] == "set" && p[1] == "groups" && !p[2].contains('<') {
            groups.entry(p[2].into()).or_default().push(format!("set {}", p[3..].join(" ")));
        } else if p.len() >= 3 && p[0] == "set" && p[1] == "apply-groups" {
            applied.push(p[2].into());
        }
    }
    if applied.is_empty() { return cfg.to_string(); }
    let mut out: Vec<String> = vec![];
    for raw in cfg.lines() {
        let t = raw.trim();
        if t.starts_with("set groups ") { continue; } // definition, not applied state
        if t.starts_with("set apply-groups") {
            let g = t.split_whitespace().nth(2).unwrap_or("");
            match groups.get(g) {
                Some(lines) => out.extend(lines.iter().cloned()),
                None => out.push(raw.to_string()), // unknown group: fail-closed downstream
            }
            continue;
        }
        out.push(raw.to_string());
    }
    out.join("\n")
}

/// MST report: per-instance roots + region mismatch across links.
pub fn mst_report(devs: &BTreeMap<String, SimDevice>, snapshot: &Value) -> Value {
    let mut instances: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    let mut reasons: BTreeSet<String> = BTreeSet::new();
    for (id, sd) in devs {
        for inst in sd.overlay.mst_instances.keys() {
            let pr = sd.overlay.mst_priority.get(inst).cloned().unwrap_or(32768);
            instances.entry(*inst).or_default().push((pr, id.clone()));
        }
    }
    let roots: BTreeMap<String, String> = instances.iter().map(|(i, c)| {
        let mut c = c.clone(); c.sort(); (i.to_string(), c[0].1.clone())
    }).collect();
    // region mismatch on a link: instance mapping not shared => Unknown in cone
    let mut mismatches = vec![];
    for l in topology(snapshot) {
        let (a, b) = (l["a"].as_str().unwrap_or(""), l["b"].as_str().unwrap_or(""));
        if let (Some(da), Some(db)) = (devs.get(a), devs.get(b)) {
            if da.overlay.stp_mode.as_deref() == Some("mst") && db.overlay.stp_mode.as_deref() == Some("mst")
                && da.overlay.mst_region != db.overlay.mst_region {
                reasons.insert("unsupported-config".into());
                mismatches.push(json!({"a": a, "b": b, "detail": "MST region name/revision mismatch: boundary, instance roots not shared"}));
            }
        }
    }
    json!({"instances": devs.iter().map(|(id, sd)| json!({"device": id,
            "region": sd.overlay.mst_region.as_ref().map(|r| json!({"name": r.0, "revision": r.1})),
            "instance_vlans": sd.overlay.mst_instances})).collect::<Vec<_>>(),
        "roots": roots, "region_mismatches": mismatches,
        "reasons": reasons.into_iter().collect::<Vec<_>>(),
        "rule": "root = lowest instance priority then device id (pinned); mismatch = Unknown"})
}

/// Report-depth evidence chain (M4): layers, weakest provenance, reasons
/// preserved, composition rule stated. Never upgrades Unknown.
pub fn evidence_chain(lab_scope: bool, reasons: &BTreeSet<String>, cone: &BTreeSet<String>) -> Value {
    json!({
        "layers": [
            {"layer": "parse/classification", "status": "computed", "provenance": "fixture-derived-unvalidated"},
            {"layer": "topology/boundary", "status": "computed", "provenance": "documentation-derived"},
            {"layer": "protocol-computation", "status": "computed",
             "provenance": if lab_scope { "lab-verified" } else { "documentation-derived" }},
            {"layer": "evidence-gate", "status": if lab_scope { "lab scope supplied" } else { "blocks Safe/Will-break" },
             "provenance": if lab_scope { "lab-verified" } else { "documentation-derived" }},
            {"layer": "verdict-composition", "status": "weakest decisive layer governs (P0-19/P0-25)",
             "provenance": if lab_scope { "lab-verified" } else { "documentation-derived" }}],
        "weakest_decisive_provenance": if lab_scope { "lab-verified" } else { "documentation-derived" },
        "unknown_reasons_preserved": reasons.iter().collect::<Vec<_>>(),
        "change_cone": cone.iter().collect::<Vec<_>>(),
        "rule": "Safe_final iff every required cone layer Safe/complete/valid; any Unknown blocks; no downstream upgrade"})
}

/// Flow generation within D4 bound: declared host pairs + cone-derived
/// host->device-subnet representatives, capped; rest Not-evaluated.
pub fn generate_flows(snapshot: &Value, max: usize) -> (Vec<Value>, Value) {
    let hosts = snapshot.get("hosts").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut flows = vec![];
    for a in &hosts { for b in &hosts { if a["id"] != b["id"] {
        flows.push(json!({"src_ip": a["ip"], "dst_ip": b["ip"], "proto": "tcp", "dport": 443,
            "src_vlan": a.get("vlan"), "label": format!("{}->{}",
                a["id"].as_str().unwrap_or(""), b["id"].as_str().unwrap_or("")),
            "origin": "declared-host-pair"}));
    } } }
    // cone-derived representatives: each host -> each device interface subnet gateway
    if let Some(devs) = snapshot.get("devices").and_then(|x| x.as_array()) {
        for a in &hosts { for d in devs {
            if let Some(cfg) = d.get("config").and_then(|x| x.as_str()) {
                for line in cfg.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("ip address ") {
                        if let Some(ip) = rest.split_whitespace().next() {
                            if parse_ipv4(ip).is_some() && ip != a["ip"].as_str().unwrap_or("") {
                                flows.push(json!({"src_ip": a["ip"], "dst_ip": ip, "proto": "tcp", "dport": 443,
                                    "src_vlan": a.get("vlan"),
                                    "label": format!("{}->{}-gw", a["id"].as_str().unwrap_or(""),
                                        d["id"].as_str().unwrap_or("")),
                                    "origin": "cone-derived-representative"}));
                            }
                        }
                    }
                }
            }
        } }
    }
    flows.sort_by(|x, y| x["label"].as_str().cmp(&y["label"].as_str()));
    flows.dedup_by(|x, y| x["label"] == y["label"]);
    let total = flows.len();
    let truncated = total > max;
    flows.truncate(max);
    (flows, json!({"generated": total, "evaluated": total.min(max), "bound": max,
        "truncated": truncated,
        "not_evaluated": "header space outside declared + cone-derived representatives (D4); representatives never discharge Safe (P1-22)"}))
}
