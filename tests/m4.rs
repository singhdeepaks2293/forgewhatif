use forgesimulator::*;
use forgesimulator::m2::*;
use serde_json::{json, Value};
fn dev(id:&str,vendor:&str,version:&str,cfg:&str,ifaces:&[&str])->Value{
    json!({"id":id,"vendor":vendor,"version":version,"collected_at":1766000000,"config":cfg,
      "interfaces":ifaces.iter().map(|n|json!({"name":n,"oper":"up"})).collect::<Vec<_>>(),
      "neighbours":[],"arp":[],"mac":[],"routes":[]})
}
fn snap(devs:Vec<Value>,links:&[(&str,&str,&str,&str)])->Value{
    let mut topo=vec![];
    for (a,ai,b,bi) in links{
        topo.push(json!({"device":a,"interface":ai,"neighbour_device":b,"neighbour_interface":bi,"kind":"physical"}));
        topo.push(json!({"device":b,"interface":bi,"neighbour_device":a,"neighbour_interface":ai,"kind":"physical"}));
    }
    let s=json!({"schema":SCHEMA,"snapshot_id":"m4-test","export_timestamp":1766000000,
      "devices":devs,"topology_evidence":topo,"hosts":[],
      "management":{"sources":["10.99.0.10"],"fallback_local":true,"vrf":"default"}});
    import_snapshot(&s,false).unwrap()["snapshot"].clone()
}
fn rib_has(r:&Value,dev:&str,prefix:&str)->bool{
    r["rib_after"][dev].as_array().map(|a|a.iter().any(|e|e["prefix"]==prefix)).unwrap_or(false)
}
fn rib_expl(r:&Value,dev:&str,prefix:&str)->String{
    r["rib_after"][dev].as_array().and_then(|a|a.iter().find(|e|e["prefix"]==prefix))
        .and_then(|e|e["explanation"].as_str()).unwrap_or("").to_string()
}

#[test] fn redistribution_stub_nssa_area_range(){
    // abr (area0+stub1) -- stub1 ; asbr redistributes static into ospf area0
    let abr=dev("abr","ios-xe","17.9",
      "hostname abr\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 10.2.0.1 255.255.255.0\n no shutdown\nrouter ospf 1\n router-id 10.1.0.1\n network 10.1.0.0 0.0.0.255 area 0\n network 10.2.0.0 0.0.0.255 area 1\n area 1 stub\n area 1 range 10.2.0.0 255.255.0.0\n",
      &["GigabitEthernet0/1","GigabitEthernet0/2"]);
    let stub=dev("stub1","ios-xe","17.9",
      "hostname stub1\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.2.0.2 255.255.255.0\n no shutdown\ninterface Loopback0\n ip address 10.2.5.1 255.255.255.255\n no shutdown\nrouter ospf 1\n router-id 10.2.0.2\n network 10.2.0.0 0.0.0.255 area 1\n area 1 stub\n",
      &["GigabitEthernet0/1","Loopback0"]);
    let asbr=dev("asbr","ios-xe","17.9",
      "hostname asbr\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.2 255.255.255.0\n no shutdown\nip route 192.168.50.0 255.255.255.0 10.1.0.1\nrouter ospf 1\n router-id 10.1.0.2\n network 10.1.0.0 0.0.0.255 area 0\n redistribute static metric 30\n",
      &["GigabitEthernet0/1"]);
    let s=snap(vec![abr,stub,asbr],
      &[("abr","GigabitEthernet0/2","stub1","GigabitEthernet0/1"),
        ("abr","GigabitEthernet0/1","asbr","GigabitEthernet0/1")]);
    let r=simulate(&s,&json!({"edits":[],"lab_verified_scope":true,
        "flows":[{"src_ip":"10.2.0.2","dst_ip":"10.1.0.2","proto":"tcp","dport":443,"src_device":"stub1"}]}));
    // external redistributed route reaches ABR, suppressed into stub
    assert!(rib_has(&r,"abr","192.168.50.0/24"),"redistributed external on abr: {:?}",r["rib_after"]["abr"]);
    assert!(rib_expl(&r,"abr","192.168.50.0/24").contains("redistributed static"));
    assert!(!rib_has(&r,"stub1","192.168.50.0/24"),"stub suppresses externals");
    // stub default injected by ABR
    assert!(rib_has(&r,"stub1","0.0.0.0/0"),"stub default");
    assert!(rib_expl(&r,"stub1","0.0.0.0/0").contains("default injected by ABR"));
    // area-range summary seen outside area, components suppressed there
    assert!(rib_has(&r,"asbr","10.2.0.0/16"),"area-range summary: {:?}",r["rib_after"]["asbr"]);
    assert_eq!(r["protocol_depth"]["ospf_areas"][0]["area_types"]["1"],"stub");
}

#[test] fn ospf_area_type_mismatch_and_virtual_link(){
    let a=dev("a","ios-xe","17.9",
      "hostname a\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\nrouter ospf 1\n router-id 1.1.1.1\n network 10.1.0.0 0.0.0.255 area 1\n area 1 stub\n area 1 virtual-link 2.2.2.2\n",
      &["GigabitEthernet0/1"]);
    let b=dev("b","ios-xe","17.9",
      "hostname b\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.2 255.255.255.0\n no shutdown\nrouter ospf 1\n router-id 2.2.2.2\n network 10.1.0.0 0.0.0.255 area 1\n area 1 nssa\n area 1 virtual-link 1.1.1.1\n",
      &["GigabitEthernet0/1"]);
    let s=snap(vec![a,b],&[("a","GigabitEthernet0/1","b","GigabitEthernet0/1")]);
    let devs=load_devices(&s); let comp=compute(&devs,&s,true);
    // stub vs nssa mismatch: no normal adjacency (virtual-link still needs transit adjacency path config)
    assert!(!comp.adjacencies.iter().any(|x|x["protocol"]=="ospf"&&x["interface"]=="GigabitEthernet0/1"),
        "area type mismatch blocks adjacency: {:?}",comp.adjacencies);
    // matching types + virtual-link reciprocal => virtual-link adjacency up
    let a2=dev("a","ios-xe","17.9",
      "hostname a\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\nrouter ospf 1\n router-id 1.1.1.1\n network 10.1.0.0 0.0.0.255 area 1\n area 1 virtual-link 2.2.2.2\n",
      &["GigabitEthernet0/1"]);
    let b2=dev("b","ios-xe","17.9",
      "hostname b\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.2 255.255.255.0\n no shutdown\nrouter ospf 1\n router-id 2.2.2.2\n network 10.1.0.0 0.0.0.255 area 1\n area 1 virtual-link 1.1.1.1\n",
      &["GigabitEthernet0/1"]);
    let s2=snap(vec![a2,b2],&[("a","GigabitEthernet0/1","b","GigabitEthernet0/1")]);
    let devs2=load_devices(&s2); let comp2=compute(&devs2,&s2,true);
    assert!(comp2.adjacencies.iter().any(|x|x["interface"]=="virtual-link"&&x["state"]=="up"),
        "virtual-link up: {:?}",comp2.adjacencies);
}

#[test] fn bgp_aggregate_summary_only_and_confed(){
    // agg AS65001 aggregates 10.30.0.0/16 summary-only; peer sees aggregate not component
    let agg=dev("agg","ios-xe","17.9",
      "hostname agg\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 10.30.1.1 255.255.255.0\n no shutdown\nrouter bgp 65001\n bgp router-id 10.1.0.1\n neighbor 10.1.0.2 remote-as 65002\n network 10.30.1.0 mask 255.255.255.0\n aggregate-address 10.30.0.0 255.255.0.0 summary-only as-set\n",
      &["GigabitEthernet0/1","GigabitEthernet0/2"]);
    let peer=dev("peer","ios-xe","17.9",
      "hostname peer\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.2 255.255.255.0\n no shutdown\nrouter bgp 65002\n bgp router-id 10.1.0.2\n neighbor 10.1.0.1 remote-as 65001\n",
      &["GigabitEthernet0/1"]);
    let s=snap(vec![agg,peer.clone()],&[("agg","GigabitEthernet0/1","peer","GigabitEthernet0/1")]);
    let r=simulate(&s,&json!({"edits":[],"lab_verified_scope":true,"flows":[]}));
    assert!(rib_has(&r,"peer","10.30.0.0/16"),"aggregate advertised: {:?}",r["rib_after"]["peer"]);
    assert!(!r["rib_after"]["peer"].as_array().unwrap().iter()
        .any(|e|e["prefix"]=="10.30.1.0/24"&&e["source"]=="ebgp"),"summary-only suppresses component");
    // aggregate without component does not originate
    let agg2=dev("agg","ios-xe","17.9",
      "hostname agg\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\nrouter bgp 65001\n bgp router-id 10.1.0.1\n neighbor 10.1.0.2 remote-as 65002\n aggregate-address 10.99.0.0 255.255.0.0 summary-only\n",
      &["GigabitEthernet0/1"]);
    let s2=snap(vec![agg2,peer.clone()],&[("agg","GigabitEthernet0/1","peer","GigabitEthernet0/1")]);
    let r2=simulate(&s2,&json!({"edits":[],"lab_verified_scope":true,"flows":[]}));
    assert!(!rib_has(&r2,"peer","10.99.0.0/16"),"no component => no aggregate");
    // confederation: sub-AS 65001 <-> 65002 in confed 65000, local-pref preserved
    let c1=dev("c1","ios-xe","17.9",
      "hostname c1\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 10.40.0.1 255.255.255.0\n no shutdown\nrouter bgp 65001\n bgp router-id 10.1.0.1\n bgp confederation identifier 65000\n bgp confederation peers 65002\n neighbor 10.1.0.2 remote-as 65002\n network 10.40.0.0 mask 255.255.255.0\n",
      &["GigabitEthernet0/1","GigabitEthernet0/2"]);
    let c2=dev("c2","ios-xe","17.9",
      "hostname c2\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.1.0.2 255.255.255.0\n no shutdown\nrouter bgp 65002\n bgp router-id 10.1.0.2\n bgp confederation identifier 65000\n bgp confederation peers 65001\n neighbor 10.1.0.1 remote-as 65001\n",
      &["GigabitEthernet0/1"]);
    let s3=snap(vec![c1,c2],&[("c1","GigabitEthernet0/1","c2","GigabitEthernet0/1")]);
    let r3=simulate(&s3,&json!({"edits":[],"lab_verified_scope":true,"flows":[]}));
    let e=r3["rib_after"]["c2"].as_array().unwrap().iter().find(|e|e["prefix"]=="10.40.0.0/24")
        .expect("confed route");
    assert_eq!(e["source"],"ibgp","confed preference like iBGP");
    assert!(e["explanation"].as_str().unwrap().contains("local-pref 100"));
}

#[test] fn nat_return_walk(){
    let fw=dev("fw","ios-xe","17.9",
      "hostname fw\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.10.0.1 255.255.255.0\n ip nat inside\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 203.0.113.1 255.255.255.0\n ip nat outside\n no shutdown\nip access-list extended NAT-ACL\n permit ip 10.10.0.0 0.0.0.255 any\nip nat inside source list NAT-ACL interface GigabitEthernet0/2 overload\nip route 198.51.100.0 255.255.255.0 203.0.113.254\n",
      &["GigabitEthernet0/1","GigabitEthernet0/2"]);
    let s=snap(vec![fw],&[]);
    let r=simulate(&s,&json!({"edits":[],"lab_verified_scope":true,
        "flows":[{"src_ip":"10.10.0.15","dst_ip":"198.51.100.25","proto":"tcp","dport":443,"src_device":"fw"}]}));
    let chain=r["flows_after"][0]["chain"].as_array().unwrap();
    assert!(chain.iter().any(|c|c["step"]=="nat-translation"),"{:?}",chain);
    assert!(chain.iter().any(|c|c["step"]=="nat-return"),"return walk modelled");
    assert!(!r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="nat-return-not-modelled"));
}

#[test] fn mst_roots_region_mismatch_and_inheritance(){
    let mk=|id:&str,region:&str,pr:u32| dev(id,"eos","4.36",&format!(
      "hostname {id}\nvlan 10\ninterface Ethernet1\n switchport mode trunk\n no shutdown\nspanning-tree mode mst\nspanning-tree mst configuration\n name {region}\n revision 1\n instance 1 vlan 10\nspanning-tree mst 1 priority {pr}\n"),
      &["Ethernet1"]);
    let s=snap(vec![mk("sw1","R1",4096),mk("sw2","R1",8192)],
        &[("sw1","Ethernet1","sw2","Ethernet1")]);
    let r=simulate(&s,&json!({"edits":[],"lab_verified_scope":true,"flows":[]}));
    assert_eq!(r["mst"]["roots"]["1"],"sw1","lowest priority root");
    assert!(r["mst"]["region_mismatches"].as_array().unwrap().is_empty());
    let s2=snap(vec![mk("sw1","R1",4096),mk("sw2","OTHER",8192)],
        &[("sw1","Ethernet1","sw2","Ethernet1")]);
    let r2=simulate(&s2,&json!({"edits":[],"lab_verified_scope":true,"flows":[]}));
    assert_eq!(r2["mst"]["region_mismatches"].as_array().unwrap().len(),1);
    assert_eq!(r2["verdict"],"Unknown","region mismatch Unknown");
    // Junos apply-groups expansion
    let j=parse_device("b","junos",Some("23.4".into()),
      "set groups BASE interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\nset apply-groups BASE\nset system host-name b\n");
    assert!(j.interfaces.contains_key("ge-0/0/0"),"apply-groups expanded: {:?}",j.interfaces.keys().collect::<Vec<_>>());
    let j2=parse_device("b","junos",Some("23.4".into()),"set apply-groups MISSING\n");
    assert!(j2.classified.iter().any(|c|c.class=="unsupported"),"unknown group fail-closed");
}

#[test] fn fhrp_mlag_stay_unknown(){
    let d=dev("sw","eos","4.36",
      "hostname sw\ninterface Vlan10\n ip address 10.10.0.2 255.255.255.0\n standby 1 ip 10.10.0.1\n no shutdown\nmlag configuration\n",
      &["Vlan10"]);
    let s=snap(vec![d],&[]);
    let r=simulate(&s,&json!({"edits":[],"lab_verified_scope":true,
        "flows":[{"src_ip":"10.10.0.15","dst_ip":"10.10.0.1","proto":"tcp","dport":443,"src_device":"sw"}]}));
    assert!(r["unknown_reasons"].as_array().unwrap().iter().any(|x|x=="unsupported-redundancy"),
        "FHRP/MLAG U: {:?}",r["unknown_reasons"]);
    assert_eq!(r["verdict"],"Unknown");
    let m=capability_matrix();
    assert!(m.iter().any(|r|r["feature"]=="FHRP HSRP/VRRP/GLBP"&&r["eos"]=="U"));
    assert!(m.iter().any(|r|r["feature"]=="Redistribution (modelled subset)"&&r["eos"]=="M4"&&r["fortios"]=="U"));
}

#[test] fn multi_edit_attribution_and_flow_generation(){
    let imp=import_snapshot(&serde_json::from_str::<Value>(
        &std::fs::read_to_string("fixtures/m2-sample.json").unwrap()).unwrap(),false).unwrap();
    let r=simulate(&imp["snapshot"],&json!({"edits":[
        {"type":"acl_insert","device":"leaf-1","acl":"SIM-DENY","position":0,
         "entry":{"action":"deny","proto":"tcp","src":"10.20.10.15/32","dst":"10.30.0.25/32","dport":443},
         "bind_iface":"Vlan10","direction":"in"},
        {"type":"bgp_local_pref","device":"core-1","neighbour":"10.20.10.1","value":50}],
        "lab_verified_scope":true}));
    assert_eq!(r["edit_attribution"].as_array().unwrap().len(),2);
    assert!(!r["edit_attribution"][0]["flows_changed_alone"].as_array().unwrap().is_empty(),
        "acl edit alone breaks flow");
    assert!(r["evidence_chain"]["unknown_reasons_preserved"].is_array());
    assert_eq!(r["evidence_chain"]["weakest_decisive_provenance"],"lab-verified");
    let r2=simulate(&imp["snapshot"],&json!({"edits":[],"generate_flows":true,"max_flows":4}));
    assert_eq!(r2["flows_after"].as_array().unwrap().len(),4,"D4 bound cap");
    assert_eq!(r2["flow_generation"]["truncated"],true);
}

#[test] fn scale_fixture_25plus_self_check_gap_free(){
    let v:Value=serde_json::from_str(&std::fs::read_to_string("fixtures/m4-scale.json").unwrap()).unwrap();
    assert!(v["devices"].as_array().unwrap().len()>=25);
    let imp=import_snapshot(&v,false).unwrap();
    let r=check_snapshot(&imp["snapshot"],None);
    let bad:Vec<&Value>=r["gaps"].as_array().unwrap().iter()
        .filter(|g|g["taxonomy"]=="model-gap"||g["taxonomy"]=="self-check-unavailable").collect();
    assert!(bad.is_empty(),"gap-free in scope: {:?}",bad);
    assert_eq!(r["verdict"],"Unknown","evidence gate still blocks Safe");
    // OSPF multi-area adjacency exists across areas
    let devs=load_devices(&imp["snapshot"]); let comp=compute(&devs,&imp["snapshot"],true);
    assert!(comp.adjacencies.iter().filter(|a|a["protocol"]=="ospf").count()>=40,
        "multi-area OSPF adjacencies: {}",comp.adjacencies.len());
}
