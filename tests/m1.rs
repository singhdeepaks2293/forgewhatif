use forgesimulator::*;
use serde_json::{json, Value};
fn fixture(name:&str)->Value{ serde_json::from_str(&std::fs::read_to_string(format!("fixtures/{}",name)).unwrap()).unwrap() }
fn checked(name:&str)->Value{ let imp=import_snapshot(&fixture(name),false).unwrap(); check_snapshot(&imp["snapshot"],None) }

#[test] fn parse_defaults_negation(){
    let d=parse_device("x","eos",Some("4.36".into()),
      "hostname x\ninterface Ethernet1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n no switchport trunk allowed vlan\n no shutdown\n");
    assert_eq!(d.interfaces["Ethernet1"].trunk_allowed,None,"deletion restores all VLANs");
    let d2=parse_device("x","ios-xe",Some("17.9".into()),
      "hostname x\ninterface GigabitEthernet0/1\n shutdown\n no shutdown\n ip address 10.0.0.1 255.255.255.0\n no ip address\n");
    assert!(d2.interfaces["GigabitEthernet0/1"].admin_up);
    assert!(d2.interfaces["GigabitEthernet0/1"].addresses.is_empty());
    assert_eq!(canonical_iface("Et1"),"Ethernet1"); assert_eq!(canonical_iface("Gi0/1"),"GigabitEthernet0/1");
}
#[test] fn parse_inheritance_failclosed(){
    // M4: interface range expanded (inheritance subset); defaults construct stays U
    let d=parse_device("x","ios-xe",Some("17.9".into()),"hostname x\ninterface range Gi0/1-2\n shutdown\n");
    assert!(!d.interfaces["GigabitEthernet0/1"].admin_up && !d.interfaces["GigabitEthernet0/2"].admin_up,
        "range subcommand applies to all members");
    let d=parse_device("x","ios-xe",Some("17.9".into()),"hostname x\ninterface defaults\n shutdown\n");
    assert!(d.classified.iter().any(|c|c.class=="unsupported"),"defaults construct U");
    let j=parse_device("b","junos",None,"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n");
    assert!(j.interfaces.contains_key("ge-0/0/0"),"M2: Junos parser modelled");
}
#[test] fn redaction_field_scoped(){
    let (r,n)=redact_config("router ospf 1\n area 0 authentication message-digest\ninterface Ethernet1\n ip ospf message-digest-key 7 md5 s3cr3tvalue\nusername admin password 5 $1$hashvalue\nsnmp-server community publicstring RO\n");
    assert!(n>=3); assert!(r.contains("message-digest-key 7 md5 <redacted>"),"{}",r);
    assert!(r.contains("password 5 <redacted>")); assert!(!r.contains("s3cr3tvalue")&&!r.contains("hashvalue")&&!r.contains("publicstring"));
    assert!(!marker_eq(REDACTED,REDACTED),"markers incomparable");
    assert!(contains_unredacted_secret("username a password hunter2"));
}
#[test] fn classification_failclosed_pbr(){
    let r=checked("broken-pbr.json");
    assert_eq!(r["verdict"],"Unknown");
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="unsupported-config"));
    let d=parse_device("x","eos",Some("4.36".into()),"hostname x\nunknown-section foo\n bar baz\n");
    assert!(d.classified.iter().filter(|c|c.class=="unsupported").count()>=2,"subtree fail-closed");
}
#[test] fn poc_baseline_gap_free_in_scope_never_safe(){
    let r=checked("poc-sample.json");
    let model_gaps:Vec<_>=r["gaps"].as_array().unwrap().iter().filter(|g|g["taxonomy"]=="model-gap").collect();
    assert!(model_gaps.is_empty(),"model gaps: {:?}",model_gaps);
    assert_eq!(r["verdict"],"Unknown","evidence gate: doc-derived cells never Safe M1");
    assert!(r["links"].as_array().unwrap().iter().any(|l|l["confidence"]=="Confirmed"));
    // static selection explanation
    let routes:Vec<ComputedRoute>=serde_json::from_value(r["computed_routes"].clone()).unwrap();
    let leaf:Vec<_>=routes.iter().filter(|x|x.device=="leaf-1").cloned().collect();
    let sel=select_route(&leaf,"default","10.30.0.25");
    assert_eq!(sel.len(),1); assert_eq!(sel[0].source,"static");
}
#[test] fn broken_fixtures_named_gaps_unknown(){
    for f in ["broken-missing-link.json","broken-indirect.json","broken-missing-observation.json"]{
        let r=checked(f); assert_eq!(r["verdict"],"Unknown","{}",f);
        assert!(!r["gaps"].as_array().unwrap().is_empty(),"{}",f);
    }
    let r=checked("broken-missing-observation.json");
    assert!(r["gaps"].as_array().unwrap().iter().any(|g|g["taxonomy"]=="self-check-unavailable"));
    let r=checked("broken-indirect.json");
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="indirect-topology"));
}
#[test] fn seed_echo_killed(){
    // observed route that config cannot produce must gap, not echo
    let mut v=fixture("poc-sample.json");
    v["devices"][0]["routes"].as_array_mut().unwrap().push(json!({"source":"static","prefix":"10.99.0.0/24","table":"rib"}));
    let imp=import_snapshot(&v,false).unwrap(); let r=check_snapshot(&imp["snapshot"],None);
    assert!(r["gaps"].as_array().unwrap().iter().any(|g|g["fact"].as_str().unwrap_or("").contains("10.99")));
}
#[test] fn evidence_gating_e11(){
    use EvidenceStatus::*;
    assert_eq!(decisive_unknown(&Documented,&Provenance::DocumentationDerived,false),Some("evidence-status-unverified"));
    assert_eq!(decisive_unknown(&FixtureTested,&Provenance::FixtureDerivedUnvalidated,false),Some("evidence-status-unverified"));
    assert_eq!(decisive_unknown(&LabVerified,&Provenance::LabVerified,false),None);
    assert_eq!(decisive_unknown(&FixtureTested,&Provenance::LabVerified,false),None);
    assert_eq!(decisive_unknown(&Documented,&Provenance::NormativeStandard,false),Some("evidence-status-unverified"));
    assert_eq!(decisive_unknown(&Documented,&Provenance::NormativeStandard,true),None);
    assert_eq!(decisive_unknown(&Contradictory,&Provenance::LabVerified,true),Some("evidence-contradictory"));
    assert_eq!(Provenance::weakest([&Provenance::LabVerified,&Provenance::DocumentationDerived]),Some(Provenance::DocumentationDerived));
    // EOS weight cell contradictory, FortiOS 102401 unresolved
    let cells=profile_cells();
    assert!(cells.iter().any(|c|c.vendor=="eos"&&c.attribute=="bgp-weight"&&c.evidence_status==Contradictory));
    assert!(cells.iter().any(|c|c.citation.as_ref().map(|x|x.state.as_str())==Some("unresolved-citation")));
    assert!(cells.iter().any(|c|c.vendor=="fortios"&&c.documented_value=="32768"));
    // known-inert: justification-only fails bar
    let e=KnownInertEntry{vendor:"eos".into(),version:"4.36".into(),feature:"description".into(),context:"interface".into(),
        evidence_status:Documented,provenance:Provenance::DocumentationDerived,validated_scope:"".into(),
        computation_scope:"baseline".into(),justification:"looks inert".into()};
    assert!(!e.meets_bar("eos","4.36","baseline"));
    assert!(known_inert_allowlist().is_empty());
}
#[test] fn determinism_permutation(){
    let v=fixture("poc-sample.json");
    let a=checked("poc-sample.json");
    let mut v2=v.clone(); v2["devices"].as_array_mut().unwrap().reverse();
    let imp=import_snapshot(&v2,false).unwrap(); let b=check_snapshot(&imp["snapshot"],None);
    // device order permutation: same gap set + verdict (key differs by snapshot order, report content sorted where claimed)
    assert_eq!(a["verdict"],b["verdict"]); assert_eq!(a["unknown_reasons"],b["unknown_reasons"]);
    let a2=checked("poc-sample.json");
    assert_eq!(a.to_string(),a2.to_string(),"byte-identical repeat");
}
#[test] fn import_schema_and_strict(){
    assert!(import_snapshot(&json!({"schema":"x/9","devices":[]}),false).is_err());
    let mut v=fixture("poc-sample.json");
    v["devices"][0]["config"]=json!("hostname leaf-1\nusername admin password hunter2\n");
    assert!(import_snapshot(&v,true).is_err(),"strict rejects unredacted");
    let r=import_snapshot(&v,false).unwrap();
    assert!(!r["snapshot"].to_string().contains("hunter2"),"never stored");
}
#[test] fn recursion_and_inactive_static(){
    let d=parse_device("x","eos",Some("4.36".into()),
      "hostname x\ninterface Ethernet1\n no switchport\n ip address 10.0.0.1 255.255.255.0\n no shutdown\nip route 10.1.0.0 255.255.255.0 10.0.0.254\nip route 10.2.0.0 255.255.255.0 10.1.0.1\nip route 10.3.0.0 255.255.255.0 192.0.2.1\n");
    let dev=json!({"interfaces":[{"name":"Ethernet1","oper":"up"}]});
    let routes=baseline_routes(&d,&dev);
    let get=|p:&str|routes.iter().find(|r|r.prefix==p).unwrap().active;
    assert!(get("10.1.0.0/24")); assert!(get("10.2.0.0/24"),"recursive");
    assert!(!get("10.3.0.0/24"),"unresolvable inactive, no default assumption");
}
#[test] fn matrix_and_divergence_gaps(){
    assert_eq!(capability_matrix().len(),24);
    assert!(divergence_gaps().iter().any(|g|g["name"]=="junos-divergence"));
    let oa=openapi().to_string();
    assert!(!oa.contains("push")||oa.contains("x-no-push"));
}
