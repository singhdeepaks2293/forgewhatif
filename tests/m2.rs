use forgesimulator::*;
use forgesimulator::m2::*;
use serde_json::{json, Value};
fn fixture(name:&str)->Value{ serde_json::from_str(&std::fs::read_to_string(format!("fixtures/{}",name)).unwrap()).unwrap() }
fn sim(preset:&str,lab:bool)->Value{
    let imp=import_snapshot(&fixture("m2-sample.json"),false).unwrap();
    simulate(&imp["snapshot"],&json!({"preset":preset,"lab_verified_scope":lab}))
}
#[test] fn five_presets_hand_derived(){
    // shutdown / vlan-move / acl-deny break host-a->app; verdict evidence-gated Unknown
    for p in ["shutdown-uplink","vlan-move","acl-deny"]{
        let r=sim(p,false);
        assert_eq!(r["predicted_outcome"],"Will-break","{}",p);
        assert_eq!(r["verdict"],"Unknown","{} evidence gate P0-24",p);
        assert_eq!(r["flows_before"][0]["result"],"reachable","{}",p);
        assert_eq!(r["flows_after"][0]["result"],"blocked","{}",p);
        // lab-verified scope earns Will-break
        assert_eq!(sim(p,true)["verdict"],"Will-break","{} lab scope",p);
    }
    // bgp local-pref: path unchanged, decision changed => Warning predicted
    let r=sim("bgp-local-pref",false);
    assert_eq!(r["predicted_outcome"],"Warning");
    assert!(r["bgp_decisions"].as_array().unwrap().iter().any(|d|d["device"]=="core-1"));
    // static remove: BGP backup route keeps reachability (POC verdict re-derived, not copied)
    let r=sim("static-route-remove",false);
    assert_eq!(r["flows_after"][0]["result"],"reachable");
    assert!(r["flows_after"][0]["chain"].as_array().unwrap().iter()
        .any(|c|c["step"]=="route-lookup"&&c["source"]=="ebgp"),"BGP backup explanation");
    assert_eq!(r["predicted_outcome"],"Warning");
}
#[test] fn junos_fortios_parsers_and_flow(){
    let imp=import_snapshot(&fixture("m2-sample.json"),false).unwrap();
    let devs=load_devices(&imp["snapshot"]);
    assert!(devs["branch-1"].model.interfaces.contains_key("ge-0/0/0"));
    assert!(devs["branch-1"].model.interfaces.contains_key("irb.30"));
    assert_eq!(devs["branch-1"].model.statics[0].preference,5,"Junos static preference 5");
    assert!(devs["fw-1"].model.interfaces.contains_key("port1"));
    assert_eq!(devs["fw-1"].overlay.policies.len(),1);
    assert_eq!(preference("fortios","static"),10);
    assert_eq!(preference("eos","ebgp"),200);
    // host-c -> fw port2 subnet via branch static default + forti policy accept
    let r=simulate(&imp["snapshot"],&json!({"edits":[],"lab_verified_scope":true,
        "flows":[{"src_ip":"10.40.30.15","dst_ip":"10.50.0.25","proto":"tcp","dport":443,"src_device":"branch-1"}]}));
    assert_eq!(r["flows_after"][0]["result"],"reachable","{:?}",r["flows_after"][0]["chain"]);
}
#[test] fn ospf_spf_and_bgp_weight_goldens(){
    // iosxe-no-knob-weight (E7): local 32768 beats received 0, decisive weight, explanation
    let mk=|peer:&str,w:u32,local:bool| BgpPath{prefix:"10.0.0.0/24".into(),peer:peer.into(),peer_as:65001,
        weight:w,weight_origin:if local{"locally-originated default".into()}else{"received default 0".into()},
        local_pref:100,locally_originated:local,as_path:vec![],med:0,peer_type:"ebgp".into(),
        igp_metric:0,router_id:"1.1.1.1".into(),currently_active:false};
    let (win,dec,unk)=bgp_best_path("ios-xe",&[mk("peer",0,false),mk("local",32768,true)],true);
    assert_eq!(win.unwrap().peer,"local"); assert_eq!(dec,"weight"); assert!(unk.is_none());
    // EOS weight decisive without lab scope => contradictory Unknown (P0-21)
    let (_,_,unk)=bgp_best_path("eos",&[mk("peer",0,false),mk("local",32768,true)],false);
    assert_eq!(unk.as_deref(),Some("evidence-contradictory"));
    // Junos currently-active seed absent => missing-observation
    let (mut a,mut b)=(mk("a",0,false),mk("b",0,false)); a.router_id="2.2.2.2".into(); b.router_id="1.1.1.1".into();
    let (_,_,unk)=bgp_best_path("junos",&[a,b],true);
    assert_eq!(unk.as_deref(),Some("missing-observation"));
}
#[test] fn negative_goldens(){
    let imp=import_snapshot(&fixture("m2-sample.json"),false).unwrap();
    // unrecognised edit rejected whole run
    let r=simulate(&imp["snapshot"],&json!({"edits":[{"type":"teleport","device":"leaf-1"}]}));
    assert_eq!(r["status"],"rejected");
    // invalid structured edit rejected
    let r=simulate(&imp["snapshot"],&json!({"edits":[{"type":"interface_admin","device":"leaf-1","iface":"Ethernet99","state":"down"}]}));
    assert_eq!(r["status"],"rejected");
    // access_vlan refused on FortiOS
    let r=simulate(&imp["snapshot"],&json!({"edits":[{"type":"access_vlan","device":"fw-1","iface":"port1","vlan":10}]}));
    assert_eq!(r["status"],"rejected");
    // UTM policy => Unknown
    let mut snap=imp["snapshot"].clone();
    for d in snap["devices"].as_array_mut().unwrap(){ if d["id"]=="fw-1"{
        d["config"]=json!(d["config"].as_str().unwrap().replace("set action accept","set action accept\n  set utm-status enable")); } }
    let r=simulate(&snap,&json!({"edits":[],"lab_verified_scope":true,
        "flows":[{"src_ip":"10.40.30.15","dst_ip":"10.50.0.25","proto":"tcp","dport":443,"src_device":"branch-1"}]}));
    assert_eq!(r["flows_after"][0]["result"],"unknown","UTM U cone");
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="unsupported-config"));
    // management absent => Unknown reason preserved
    let mut snap2=imp["snapshot"].clone(); snap2.as_object_mut().unwrap().remove("management");
    let r=simulate(&snap2,&json!({"preset":"bgp-local-pref","lab_verified_scope":true}));
    assert_eq!(r["management"]["result"],"unknown");
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="missing-observation"));
    // dual-stack => ipv6 reason
    let mut snap3=imp["snapshot"].clone();
    for d in snap3["devices"].as_array_mut().unwrap(){ if d["id"]=="core-1"{
        d["config"]=json!(format!("{}\ninterface GigabitEthernet0/1\n ipv6 address 2001:db8::1/64\n",d["config"].as_str().unwrap())); } }
    let r=simulate(&snap3,&json!({"preset":"bgp-local-pref","lab_verified_scope":true}));
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="ipv6-not-modelled"),"{:?}",r["unknown_reasons"]);
}
#[test] fn ingress_acl_reason_preservation_invalidation(){
    // ingress ACL deny at first L3 hop (P0-7) via acl preset chain
    let r=sim("acl-deny",false);
    assert!(r["flows_after"][0]["chain"].as_array().unwrap().iter()
        .any(|c|c["step"]=="ingress-acl"&&c["action"]=="deny"));
    // reason preservation: multi-cause reasons survive to report (P1-32)
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="evidence-status-unverified"));
    // invalidation: evidence revision change changes cache key, reuse refused (P1-40)
    let snap=fixture("m2-sample.json"); let edits=json!([]);
    let k1=verdict_cache_key(&snap,&edits,PROFILE_VERSION,"doc1");
    let k2=verdict_cache_key(&snap,&edits,PROFILE_VERSION,"lab1");
    assert_ne!(k1,k2); assert!(!cache_reusable(&k1,&k2)); assert!(cache_reusable(&k1,&k1));
}
#[test] fn metamorphic_independent_edits_commute(){
    let imp=import_snapshot(&fixture("m2-sample.json"),false).unwrap();
    let e1=json!({"type":"acl_insert","device":"leaf-1","acl":"SIM-DENY","position":0,
        "entry":{"action":"deny","proto":"tcp","src":"10.20.10.15/32","dst":"10.30.0.25/32","dport":443},
        "bind_iface":"Vlan10","direction":"in"});
    let e2=json!({"type":"bgp_local_pref","device":"core-1","neighbour":"10.20.10.1","value":50});
    let a=simulate(&imp["snapshot"],&json!({"edits":[e1.clone(),e2.clone()]}));
    let b=simulate(&imp["snapshot"],&json!({"edits":[e2,e1]}));
    assert_eq!(a["predicted_outcome"],b["predicted_outcome"]);
    assert_eq!(a["flows_after"][0]["result"],b["flows_after"][0]["result"]);
}
#[test] fn safe_only_lab_and_scope_complete(){
    let imp=import_snapshot(&fixture("m2-sample.json"),false).unwrap();
    let flow=json!([{"src_ip":"10.20.10.15","dst_ip":"10.30.0.25","proto":"tcp","dport":443,"src_vlan":10}]);
    let r=simulate(&imp["snapshot"],&json!({"edits":[],"flows":flow,"lab_verified_scope":true,"scope_complete":true}));
    assert_eq!(r["verdict"],"Safe","{:?}",r["unknown_reasons"]);
    let r=simulate(&imp["snapshot"],&json!({"edits":[],"flows":flow,"lab_verified_scope":true}));
    assert_eq!(r["verdict"],"Safe-within-evaluated-scope");
    let r=simulate(&imp["snapshot"],&json!({"edits":[],"flows":flow,"scope_complete":true}));
    assert_eq!(r["verdict"],"Unknown","doc-derived never Safe");
}
