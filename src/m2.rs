//! ForgeSimulator M2: calculation, five presets, four vendors per matrix.
//! Plan v2.5 §10.2 M2 floor. No device session, no push surface.
//! Predicted outcome is computed; verdict is evidence-gated (P0-24):
//! documentation-derived decisive cells => Unknown, never Safe/Will-break,
//! unless caller supplies lab-verified scope for the cone.
use crate::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AclEntry { pub action:String, pub proto:String, pub src:String, pub dst:String, pub dport:Option<u32> }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BgpNeighbor { pub ip:String, pub remote_as:Option<u32>, pub local_pref:Option<u32>,
    pub weight:Option<u32>, pub route_reflector_client:bool }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BgpCfg { pub asn:Option<u32>, pub router_id:Option<String>,
    pub neighbors:Vec<BgpNeighbor>, pub networks:Vec<String> }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Overlay {
    pub acls:BTreeMap<String,Vec<AclEntry>>,               // acl/filter name -> entries
    pub acl_bindings:Vec<(String,String,String)>,          // iface, acl, in|out
    pub ospf_ifaces:BTreeMap<String,(u32,u32)>,            // iface -> (area,cost)
    pub ospf_router_id:Option<String>,
    pub bgp:BgpCfg,
    pub nat_inside:Vec<String>, pub nat_outside:Vec<String>, pub nat_source:bool,
    pub stp_mode:Option<String>, pub stp_priority:BTreeMap<u32,u32>,
    pub lag:BTreeMap<String,(u32,String)>,                 // iface -> (group,mode)
    pub zones:BTreeMap<String,String>,                     // forti iface -> zone/role
    pub policies:Vec<Value>,                               // forti policy rows
    pub unsupported:Vec<String>,                           // reason codes in cone
    pub route_maps:BTreeMap<String,u32>,                   // name -> set local-preference
    // M4 protocol depth
    pub redistribute:Vec<(String,String,u32)>,             // into, from, metric
    pub ospf_area_types:BTreeMap<u32,String>,              // area -> stub|nssa|normal
    pub ospf_area_ranges:Vec<(u32,String)>,                // area, summary prefix
    pub ospf_virtual_links:Vec<(u32,String)>,              // transit area, neighbour router-id
    pub bgp_aggregates:Vec<(String,bool,bool)>,           // prefix, summary-only, as-set
    pub bgp_confed_as:Option<u32>, pub bgp_confed_peers:Vec<u32>,
    pub nat_rules:Vec<Value>,                              // modelled NAT rules
    pub mst_instances:BTreeMap<u32,Vec<u32>>, pub mst_region:Option<(String,u32)>,
    pub mst_priority:BTreeMap<u32,u32>,
    #[serde(skip)] pub pending_rm:Vec<(String,String)>,
}
impl Overlay{ fn pending_rm_push(&mut self,ip:String,rm:String){ self.pending_rm.push((ip,rm)); } }
pub fn preference(vendor:&str, source:&str)->u32{
    match (vendor,source){
        (_,"connected")|(_,"local")=>0,
        ("junos","static")=>5, ("fortios","static")=>10, (_,"static")=>1,
        ("junos","ospf")=>10, (_,"ospf")=>110,
        ("eos","ebgp")=>200, ("junos","ebgp")=>170, (_,"ebgp")=>20,
        ("junos","ibgp")=>170, (_,"ibgp")=>200,
        _=>255 }
}
fn iface_mut<'a>(d:&'a mut DeviceModel,name:&str,mode:&str)->&'a mut Iface{
    let n=canonical_iface(name);
    d.interfaces.entry(n.clone()).or_insert(Iface{name:n.clone(),aliases:vec![name.into()],
        admin_up:true,admin_provenance:"defaulted".into(),mode:mode.into(),access_vlan:None,
        trunk_allowed:None,native_vlan:1,addresses:vec![],mtu:None,vrf:"default".into(),ipv6:false,line_ref:0})
}
fn cl2(d:&mut DeviceModel,line:usize,text:&str,class:&str,reason:&str){
    d.classified.push(ClassifiedLine{line,text:text.into(),class:class.into(),reason:reason.into()});
}
// ---------- Junos / FortiOS parsers (matrix M2 cells) ----------
pub fn parse_vendor_device(id:&str,vendor:&str,version:Option<String>,config:&str)->DeviceModel{
    let (redacted,redactions)=redact_config(config);
    let mut d=DeviceModel{id:id.into(),vendor:vendor.into(),version,redacted_config:redacted.clone(),redactions,..Default::default()};
    if vendor=="junos" { let expanded=crate::m4::expand_apply_groups(&redacted);
        if expanded!=redacted { d.redacted_config=expanded.clone(); }
        parse_junos(&mut d,&expanded); } else { parse_fortios(&mut d,&redacted); }
    if d.hostname.is_empty(){ d.hostname=id.into(); }
    d
}
fn parse_junos(d:&mut DeviceModel,cfg:&str){
    for (i,raw) in cfg.lines().enumerate(){
        let t=raw.trim(); let line=i+1; if t.is_empty(){continue;}
        let p:Vec<&str>=t.split_whitespace().collect();
        let mut modelled:Option<&str>=None;
        if t.contains("apply-groups"){ cl2(d,line,t,"unsupported","apply-groups unknown/wildcard group U fail-closed (M4 subset: named groups expanded)"); continue; }
        if p.len()>=4 && p[0]=="set" && p[1]=="system" && p[2]=="host-name" { d.hostname=p[3].into(); modelled=Some("hostname"); }
        else if p.len()>=6 && p[0]=="set" && p[1]=="interfaces" {
            let name=p[2];
            if p[3]=="unit" {
                let unit=p[4];
                if p.len()>=9 && p[5]=="family" && p[6]=="inet" && p[7]=="address" {
                    if let Some((ip,len))=p[8].split_once('/'){
                        let iname=if name=="irb"{format!("irb.{}",unit)}else{name.to_string()};
                        let mode=if name=="irb"{"svi"}else{"routed"};
                        let f=iface_mut(d,&iname,mode);
                        if name=="irb"{ f.access_vlan=unit.parse().ok(); }
                        f.addresses.push((ip.into(),len.parse().unwrap_or(32),false)); modelled=Some("junos inet address");
                    }
                } else if p.len()>=7 && p[5]=="family" && p[6]=="inet6" { d.dual_stack=true; }
                else if p.len()>=7 && p[5]=="vlan-id" { let f=iface_mut(d,name,"access"); f.access_vlan=p[6].parse().ok(); modelled=Some("junos vlan-id"); }
                else if p.len()>=9 && p[5]=="family" && p[6]=="ethernet-switching" {
                    let f=iface_mut(d,name,"access");
                    if p[7]=="interface-mode" { f.mode=p[8].into(); }
                    if p[7]=="vlan" && p.len()>=10 && p[8]=="members" { f.access_vlan=p[9].trim_matches(|c|c=='['||c==']').parse().ok(); }
                    modelled=Some("junos ethernet-switching");
                }
            } else if p[3]=="disable" { iface_mut(d,name,"routed").admin_up=false; modelled=Some("junos disable"); }
            else if p[3]=="vlan-tagging" { iface_mut(d,name,"trunk"); modelled=Some("junos vlan-tagging"); }
        }
        else if p.len()>=6 && p[0]=="set" && p[1]=="vlans" && p[3]=="vlan-id" {
            if let Ok(v)=p[4].parse::<u32>(){ d.vlans.insert(v); } modelled=Some("junos vlan");
        }
        else if p.len()>=7 && p[0]=="set" && p[1]=="routing-options" && p[2]=="static" && p[3]=="route" {
            // set routing-options static route <pfx> next-hop <ip> [preference N]
            let pref=p.iter().position(|x|*x=="preference").and_then(|j|p.get(j+1)).and_then(|x|x.parse().ok()).unwrap_or(5);
            let nh=p.iter().position(|x|*x=="next-hop").and_then(|j|p.get(j+1)).map(|s|s.to_string());
            d.statics.push(StaticRoute{vrf:"default".into(),prefix:p[4].into(),next_hop:nh,egress:None,preference:pref,provenance:"explicit".into(),line_ref:line});
            modelled=Some("junos static");
        }
        match modelled { Some(r)=>cl2(d,line,t,"modelled",r),
            None=>{
                // protocols/policy/firewall lines are overlay-modelled; rest fail-closed
                if t.starts_with("set protocols ospf")||t.starts_with("set protocols bgp")
                    ||t.starts_with("set policy-options")||t.starts_with("set firewall")
                    ||t.starts_with("set protocols rstp")||t.starts_with("set protocols mstp")
                    ||t.starts_with("set chassis aggregated-devices")||t.contains("802.3ad")
                    ||t.starts_with("set routing-options aggregate")||t.starts_with("set routing-options confederation")
                    ||t.starts_with("set security nat") {
                    cl2(d,line,t,"modelled","junos M2 overlay");
                } else if t.contains("family inet6") { cl2(d,line,t,"unsupported","ipv6-not-modelled"); }
                else { cl2(d,line,t,"unsupported","junos construct not modelled M2 fail-closed"); }
            } }
    }
}
fn parse_fortios(d:&mut DeviceModel,cfg:&str){
    // config blocks with edit/next/end; fields collected per edit
    let mut block:Vec<String>=vec![]; let mut edit_name=String::new();
    let mut fields:BTreeMap<String,Vec<String>>=BTreeMap::new();
    let flush=|d:&mut DeviceModel,block:&Vec<String>,edit:&str,fields:&BTreeMap<String,Vec<String>>|{
        if fields.is_empty(){return;}
        let path=block.join(" ");
        let get=|k:&str| fields.get(k).and_then(|v|v.first()).cloned();
        if path=="config system interface" {
            let f=iface_mut(d,edit,"routed");
            if let Some(ip)=get("ip"){ let parts:Vec<&str>=ip.split_whitespace().collect();
                // stored as "a.b.c.d mask" joined in one field value list
                let all=fields.get("ip").cloned().unwrap_or_default();
                if all.len()>=2 { if let Some(m)=parse_ipv4(&all[1]){ f.addresses.push((all[0].clone(),mask_len(m),false)); } }
                let _=parts; }
            if let Some(v)=get("vlanid"){ f.access_vlan=v.parse().ok(); f.mode="svi".into(); }
            if get("status").as_deref()==Some("down"){ f.admin_up=false; }
        } else if path=="config router static" {
            if let (Some(dst),Some(gw))=(fields.get("dst"),get("gateway")){
                if dst.len()>=2 { if let (Some(net),Some(m))=(parse_ipv4(&dst[0]),parse_ipv4(&dst[1])){
                    d.statics.push(StaticRoute{vrf:"default".into(),prefix:fmt_prefix((prefix_of(net,mask_len(m)),mask_len(m))),
                        next_hop:Some(gw),egress:get("device"),preference:get("distance").and_then(|x|x.parse().ok()).unwrap_or(10),
                        provenance:"explicit".into(),line_ref:0}); } }
            }
        }
    };
    for (i,raw) in cfg.lines().enumerate(){
        let t=raw.trim(); let line=i+1; if t.is_empty(){continue;}
        let p:Vec<&str>=t.split_whitespace().collect();
        if p[0]=="config" { block.push(t.into()); cl2(d,line,t,"modelled","fortios block"); continue; }
        if p[0]=="edit" { edit_name=t[4..].trim().trim_matches('"').into(); fields.clear(); cl2(d,line,t,"modelled","fortios edit"); continue; }
        if p[0]=="next" { flush(d,&block,&edit_name,&fields); fields.clear(); continue; }
        if p[0]=="end" { flush(d,&block,&edit_name,&fields); fields.clear(); block.pop(); continue; }
        if p[0]=="set" && p.len()>=3 {
            fields.insert(p[1].into(),p[2..].iter().map(|s|s.trim_matches('"').to_string()).collect());
            let path=block.join(" ");
            let known=["config system interface","config router static","config router ospf","config router bgp",
                "config firewall policy","config firewall address","config system global","config system stp",
                "config system zone","config router ospf area","config router ospf network","config router ospf interface",
                "config router bgp neighbor","config router bgp network","config firewall ippool","config system ha"];
            if known.contains(&path.as_str()){ cl2(d,line,t,"modelled","fortios M2 overlay"); }
            else { cl2(d,line,t,"unsupported","fortios construct not modelled M2 fail-closed"); }
            continue;
        }
        if p[0]=="unset" { cl2(d,line,t,"modelled","fortios unset default restored"); continue; }
        cl2(d,line,t,"unsupported","fortios line not modelled M2");
    }
    // hostname
    for raw in cfg.lines(){ let t=raw.trim();
        if t.starts_with("set hostname"){ d.hostname=t.split_whitespace().last().unwrap_or("").trim_matches('"').into(); } }
}
// ---------- overlay parse (all vendors) ----------
pub fn parse_overlay(d:&DeviceModel)->Overlay{
    let mut o=Overlay::default(); let cfg=&d.redacted_config;
    match d.vendor.as_str(){
        "eos"|"ios-xe"=>parse_overlay_cisco(d,cfg,&mut o),
        "junos"=>parse_overlay_junos(cfg,&mut o),
        "fortios"=>parse_overlay_forti(cfg,&mut o),
        _=>{ o.unsupported.push("unsupported-config".into()); }
    }
    crate::m4::extend_overlay(d,&mut o);
    o
}
fn acl_entry(toks:&[&str])->Option<AclEntry>{
    // permit|deny proto src [wildcard] dst [wildcard] [eq port] ; src/dst: any|host ip|ip wildcard
    if toks.len()<4{return None;}
    let action=toks[0].into(); let proto=toks[1].into(); let mut i=2;
    let mut read_addr=|i:&mut usize|->String{
        if toks.get(*i)==Some(&"any"){ *i+=1; "0.0.0.0/0".into() }
        else if toks.get(*i)==Some(&"host"){ let ip=toks.get(*i+1).cloned().unwrap_or("0.0.0.0"); *i+=2; format!("{}/32",ip) }
        else { let ip=toks.get(*i).cloned().unwrap_or("0.0.0.0"); let wc=toks.get(*i+1).and_then(|w|parse_ipv4(w)).unwrap_or(0);
            *i+=2; fmt_prefix((parse_ipv4(ip).unwrap_or(0),32-wc.count_ones())) }
    };
    let src=read_addr(&mut i); let dst=read_addr(&mut i);
    let dport=toks.windows(2).find(|w|w[0]=="eq").and_then(|w|w[1].parse().ok());
    Some(AclEntry{action,proto,src,dst,dport})
}
fn parse_overlay_cisco(d:&DeviceModel,cfg:&str,o:&mut Overlay){
    let mut cur_iface:Option<String>=None; let mut cur_acl:Option<String>=None;
    let mut in_bgp=false; let mut in_ospf=false; let mut cur_rm:Option<String>=None;
    for raw in cfg.lines(){
        let t=raw.trim(); let low=t.to_lowercase(); let p:Vec<&str>=t.split_whitespace().collect();
        if t.is_empty()||t=="!"{continue;}
        let indented=raw.starts_with(' ')||raw.starts_with('\t');
        if !indented {
            cur_iface=None; cur_acl=None; in_bgp=false; in_ospf=false; cur_rm=None;
            if low.starts_with("interface "){ cur_iface=Some(canonical_iface(t[10..].trim())); }
            else if low.starts_with("ip access-list "){ cur_acl=p.last().map(|s|s.to_string()); o.acls.entry(cur_acl.clone().unwrap()).or_default(); }
            else if low.starts_with("access-list ") && p.len()>=4 {
                if let Some(e)=acl_entry(&p[2..]){ o.acls.entry(p[1].into()).or_default().push(e); } }
            else if low.starts_with("router bgp "){ in_bgp=true; o.bgp.asn=p.get(2).and_then(|x|x.parse().ok()); }
            else if low.starts_with("router ospf "){ in_ospf=true; }
            else if low.starts_with("route-map "){ cur_rm=p.get(1).map(|s|s.to_string()); }
            else if low.starts_with("ip nat inside source"){ o.nat_source=true; }
            else if low.starts_with("spanning-tree mode"){ o.stp_mode=p.get(2).map(|s|s.to_string()); }
            else if low.starts_with("spanning-tree vlan") && low.contains("priority"){
                if let (Some(v),Some(pr))=(p.get(2).and_then(|x|x.parse::<u32>().ok()),p.last().and_then(|x|x.parse::<u32>().ok())){
                    o.stp_priority.insert(v,pr); } }
            continue;
        }
        if let Some(acl)=&cur_acl {
            let toks:Vec<&str>=p.iter().cloned().filter(|x|x.parse::<u32>().is_err()||matches!(*x,"0")).collect();
            let start=if matches!(p.first(),Some(&"permit")|Some(&"deny")){0}else{1};
            if let Some(e)=acl_entry(&p[start.min(p.len())..]){ o.acls.entry(acl.clone()).or_default().push(e); }
            let _=toks; continue;
        }
        if in_bgp {
            if low.starts_with("neighbor ") && p.len()>=4 {
                let ip=p[1].to_string();
                let nb=o.bgp.neighbors.iter_mut().find(|n|n.ip==ip);
                let nb=match nb{ Some(n)=>n, None=>{o.bgp.neighbors.push(BgpNeighbor{ip:ip.clone(),..Default::default()}); o.bgp.neighbors.last_mut().unwrap()} };
                if p[2]=="remote-as"{ nb.remote_as=p[3].parse().ok(); }
                else if p[2]=="weight"{
                    if d.vendor=="ios-xe"{ nb.weight=p[3].parse().ok(); }
                    else { o.unsupported.push("unsupported-config".into()); } // EOS knob U
                }
                else if p[2]=="route-map" && p.get(4)==Some(&"in"){
                    if let Some(lp)=o.route_maps.get(p[3]){ nb.local_pref=Some(*lp); }
                    else { o.pending_rm_push(ip,p[3].into()); }
                }
                else if low.contains("route-reflector-client"){ nb.route_reflector_client=true; }
                else if p[2]=="local-preference"||p[2]=="local-pref"{ nb.local_pref=p[3].parse().ok(); }
            } else if low.starts_with("network ") && p.len()>=2 {
                let pfx=if p.len()>=4 && p[2]=="mask"{
                    match (parse_ipv4(p[1]),parse_ipv4(p[3])){ (Some(n),Some(m))=>fmt_prefix((prefix_of(n,mask_len(m)),mask_len(m))), _=>p[1].into() }
                } else { format!("{}/{}",p[1], if p[1].ends_with(".0"){"24"}else{"32"}) };
                o.bgp.networks.push(pfx);
            } else if low.starts_with("bgp router-id"){ o.bgp.router_id=p.last().map(|s|s.to_string()); }
            continue;
        }
        if in_ospf {
            if low.starts_with("network ") && p.len()>=5 {
                // network ip wildcard area N -> mark matching ifaces later via subnet list in ospf_ifaces key prefix
                let area=p.last().and_then(|x|x.parse::<u32>().ok()).unwrap_or(0);
                o.ospf_ifaces.insert(format!("net:{}:{}",p[1],p[2]),(area,1));
            } else if low.starts_with("router-id"){ o.ospf_router_id=p.last().map(|s|s.to_string()); }
            continue;
        }
        if let Some(rm)=&cur_rm {
            if low.starts_with("set local-preference"){ if let Some(v)=p.last().and_then(|x|x.parse().ok()){ o.route_maps.insert(rm.clone(),v); } }
            continue;
        }
        if let Some(iface)=&cur_iface {
            if low.starts_with("ip access-group ") && p.len()>=4 {
                o.acl_bindings.push((iface.clone(),p[2].into(),p[3].into())); }
            else if low.starts_with("ip ospf ") && low.contains("area"){
                let area=p.last().and_then(|x|x.parse().ok()).unwrap_or(0);
                o.ospf_ifaces.insert(iface.clone(),(area,1)); }
            else if low.starts_with("ip ospf cost"){
                let c=p.last().and_then(|x|x.parse().ok()).unwrap_or(1);
                o.ospf_ifaces.entry(iface.clone()).or_insert((0,1)).1=c; }
            else if low.starts_with("channel-group ") && p.len()>=4 {
                o.lag.insert(iface.clone(),(p[1].parse().unwrap_or(0),p[3].into())); }
            else if low=="ip nat inside"{ o.nat_inside.push(iface.clone()); }
            else if low=="ip nat outside"{ o.nat_outside.push(iface.clone()); }
            else if low.starts_with("standby ")||low.starts_with("vrrp "){ o.unsupported.push("unsupported-redundancy".into()); }
            else if low.starts_with("ip policy route-map"){ o.unsupported.push("unsupported-config".into()); }
        }
    }
    // resolve pending route-maps + ospf network statements to interfaces
    let pending=std::mem::take(&mut o.pending_rm);
    for (ip,rm) in pending{ if let Some(lp)=o.route_maps.get(&rm).cloned(){
        if let Some(nb)=o.bgp.neighbors.iter_mut().find(|n|n.ip==ip){ nb.local_pref=Some(lp); } } }
    let nets:Vec<(String,(u32,u32))>=o.ospf_ifaces.iter().filter(|(k,_)|k.starts_with("net:")).map(|(k,v)|(k.clone(),*v)).collect();
    for (k,(area,cost)) in nets{ o.ospf_ifaces.remove(&k);
        let parts:Vec<&str>=k.split(':').collect();
        if let (Some(net),Some(wc))=(parse_ipv4(parts[1]),parse_ipv4(parts[2])){
            let pfx=(prefix_of(net,32-wc.count_ones()),32-wc.count_ones());
            for i in d.interfaces.values(){ for (ip,_,_) in &i.addresses{
                if in_prefix(parse_ipv4(ip).unwrap_or(0),pfx){ o.ospf_ifaces.entry(i.name.clone()).or_insert((area,cost)); } } }
        } }
}
fn parse_overlay_junos(cfg:&str,o:&mut Overlay){
    for raw in cfg.lines(){
        let t=raw.trim(); let p:Vec<&str>=t.split_whitespace().collect();
        if t.starts_with("set protocols ospf area") && p.len()>=7 {
            let area:u32=p[4].trim_start_matches("0.0.0.").parse().unwrap_or(0);
            if p[5]=="interface"{ o.ospf_ifaces.insert(p[6].into(),(area,1)); }
        } else if t.starts_with("set protocols ospf") && t.contains("router-id"){ o.ospf_router_id=p.last().map(|s|s.to_string()); }
        else if t.starts_with("set protocols bgp group") {
            if t.contains(" neighbor "){
                if let Some(j)=p.iter().position(|x|*x=="neighbor"){
                    let ip=p[j+1].to_string();
                    if !o.bgp.neighbors.iter().any(|n|n.ip==ip){ o.bgp.neighbors.push(BgpNeighbor{ip,..Default::default()}); }
                } }
            if t.contains(" peer-as "){ if let Some(v)=p.last().and_then(|x|x.parse().ok()){
                for n in &mut o.bgp.neighbors{ if n.remote_as.is_none(){n.remote_as=Some(v);} } } }
            if t.contains(" local-preference "){ if let Some(v)=p.last().and_then(|x|x.parse().ok()){
                for n in &mut o.bgp.neighbors{ n.local_pref=Some(v); } } }
        } else if t.starts_with("set routing-options autonomous-system"){ o.bgp.asn=p.last().and_then(|x|x.parse().ok()); }
        else if t.starts_with("set policy-options policy-statement") && t.contains("local-preference"){
            if let Some(v)=p.last().and_then(|x|x.parse().ok()){ o.route_maps.insert(p[3].into(),v);
                for n in &mut o.bgp.neighbors{ if n.local_pref.is_none(){n.local_pref=Some(v);} } } }
        else if t.starts_with("set firewall family inet filter") && p.len()>=8 {
            // set firewall family inet filter F term T from source-address X destination-address Y protocol tcp destination-port N / then accept|discard
            let fname=p[5].to_string();
            let entries=o.acls.entry(fname).or_default();
            if entries.is_empty(){ entries.push(AclEntry{action:"permit".into(),proto:"ip".into(),src:"0.0.0.0/0".into(),dst:"0.0.0.0/0".into(),dport:None}); }
            let e=entries.last_mut().unwrap();
            for (kw,idx) in [("source-address",0),("destination-address",1)]{
                if let Some(j)=p.iter().position(|x|*x==kw){ let v=p[j+1].to_string();
                    if idx==0{e.src=v;}else{e.dst=v;} } }
            if let Some(j)=p.iter().position(|x|*x=="protocol"){ e.proto=p[j+1].into(); }
            if let Some(j)=p.iter().position(|x|*x=="destination-port"){ e.dport=p[j+1].parse().ok(); }
            if t.contains("then accept"){ e.action="permit".into(); }
            if t.contains("then discard")||t.contains("then reject"){ e.action="deny".into(); }
        } else if t.contains("family inet filter input"){
            if let Some(j)=p.iter().position(|x|*x=="input"){ o.acl_bindings.push((p[2].into(),p[j+1].into(),"in".into())); }
        } else if t.starts_with("set protocols rstp"){ o.stp_mode=Some("rstp".into()); }
        else if t.contains("802.3ad"){ if let Some(v)=p.last(){ o.lag.insert(p[2].into(),(v.trim_start_matches("ae").parse().unwrap_or(0),"active".into())); } }
        else if t.starts_with("set protocols vrrp"){ o.unsupported.push("unsupported-redundancy".into()); }
    }
}
fn parse_overlay_forti(cfg:&str,o:&mut Overlay){
    let mut block:Vec<String>=vec![]; let mut edit_name=String::new();
    let mut fields:BTreeMap<String,Vec<String>>=BTreeMap::new();
    let flush=|o:&mut Overlay,block:&Vec<String>,edit:&str,fields:&BTreeMap<String,Vec<String>>|{
        if fields.is_empty(){return;}
        let path=block.join(" ");
        let get=|k:&str| fields.get(k).and_then(|v|v.first()).cloned();
        match path.as_str(){
            "config router bgp"=>{ if let Some(v)=get("as"){ o.bgp.asn=v.parse().ok(); }
                if let Some(v)=get("router-id"){ o.bgp.router_id=Some(v); } }
            "config router bgp neighbor"=>{
                let mut nb=BgpNeighbor{ip:edit.into(),remote_as:get("remote-as").and_then(|x|x.parse().ok()),..Default::default()};
                if get("weight").is_some(){ o.unsupported.push("unsupported-config".into()); } // forti knob U
                if let Some(lp)=get("route-map-in").and_then(|rm|o.route_maps.get(&rm).cloned()){ nb.local_pref=Some(lp); }
                o.bgp.neighbors.push(nb); }
            "config router bgp network"=>{ if let Some(pfx)=fields.get("prefix"){
                if pfx.len()>=2{ if let (Some(n),Some(m))=(parse_ipv4(&pfx[0]),parse_ipv4(&pfx[1])){
                    o.bgp.networks.push(fmt_prefix((prefix_of(n,mask_len(m)),mask_len(m)))); } } } }
            "config router ospf"=>{ if let Some(v)=get("router-id"){ o.ospf_router_id=Some(v); } }
            "config router ospf interface"=>{ o.ospf_ifaces.insert(edit.into(),(0,1)); }
            "config firewall policy"=>{
                let utm=get("utm-status").as_deref()==Some("enable")||fields.contains_key("av-profile")
                    ||fields.contains_key("ips-sensor")||fields.contains_key("webfilter-profile");
                if utm{ o.unsupported.push("unsupported-config".into()); }
                o.policies.push(json!({"id":edit,"srcintf":get("srcintf"),"dstintf":get("dstintf"),
                    "srcaddr":get("srcaddr"),"dstaddr":get("dstaddr"),"service":get("service"),
                    "action":get("action").unwrap_or("deny".into()),"utm":utm,"nat":get("nat").as_deref()==Some("enable")})); }
            "config system interface"=>{ if let Some(r)=get("role"){ o.zones.insert(edit.into(),r); }
                if get("type").as_deref()==Some("aggregate"){ o.lag.insert(edit.into(),(0,"active".into())); } }
            "config system stp"=>{ o.unsupported.push("unsupported-config".into()); } // single-CIST U
            _=>{}
        }
    };
    for raw in cfg.lines(){
        let t=raw.trim(); if t.is_empty(){continue;}
        let p:Vec<&str>=t.split_whitespace().collect();
        match p[0]{
            "config"=>block.push(t.into()),
            "edit"=>{ edit_name=t[4..].trim().trim_matches('"').into(); fields.clear(); }
            "next"=>{ flush(o,&block,&edit_name,&fields); fields.clear(); }
            "end"=>{ flush(o,&block,&edit_name,&fields); fields.clear(); block.pop(); }
            "set" if p.len()>=3=>{ fields.insert(p[1].into(),p[2..].iter().map(|s|s.trim_matches('"').to_string()).collect()); }
            _=>{}
        }
    }
    o.policies.sort_by_key(|v|v["id"].as_str().unwrap_or("").parse::<u32>().unwrap_or(0));
}

// ---------- computation ----------
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct SimDevice{ pub model:DeviceModel, pub overlay:Overlay, pub observed:Value }
pub fn load_devices(snapshot:&Value)->BTreeMap<String,SimDevice>{
    let mut out=BTreeMap::new();
    for dev in snapshot.get("devices").and_then(|x|x.as_array()).cloned().unwrap_or_default(){
        let id=dev.get("id").and_then(|x|x.as_str()).unwrap_or("unknown").to_string();
        let model=parse_device(&id,dev.get("vendor").and_then(|x|x.as_str()).unwrap_or("unknown"),
            dev.get("version").and_then(|x|x.as_str()).map(|s|s.to_string()),
            dev.get("config").and_then(|x|x.as_str()).unwrap_or(""));
        let overlay=parse_overlay(&model);
        out.insert(id,SimDevice{model,overlay,observed:dev});
    }
    out
}
/// Oper state: admin + link peer admin (topology) + SVI member rule.
pub fn oper_state(devs:&BTreeMap<String,SimDevice>,snapshot:&Value)->BTreeMap<String,BTreeMap<String,String>>{
    let links=topology(snapshot);
    let mut peer_down:BTreeSet<(String,String)>=BTreeSet::new();
    for l in links{
        let (a,ai,b,bi)=(l["a"].as_str().unwrap_or(""),l["a_interface"].as_str().unwrap_or(""),
                         l["b"].as_str().unwrap_or(""),l["b_interface"].as_str().unwrap_or(""));
        let admin=|dev:&str,iface:&str| devs.get(dev).and_then(|d|d.model.interfaces.get(iface)).map(|i|i.admin_up);
        if admin(b,bi)==Some(false){ peer_down.insert((a.into(),ai.into())); }
        if admin(a,ai)==Some(false){ peer_down.insert((b.into(),bi.into())); }
    }
    let mut out=BTreeMap::new();
    for (id,sd) in devs{
        let obs: BTreeMap<String,String> = sd.observed.get("interfaces").and_then(|x|x.as_array()).map(|a|
            a.iter().filter_map(|i|Some((canonical_iface(i.get("name")?.as_str()?),i.get("oper")?.as_str()?.to_string()))).collect()
        ).unwrap_or_default();
        let mut m=BTreeMap::new();
        for (name,i) in &sd.model.interfaces{
            if i.mode=="svi"{continue;}
            let s=if !i.admin_up||peer_down.contains(&(id.clone(),name.clone())){"down"}
                else {match obs.get(name).map(|x|x.as_str()){Some("up")=>"up",Some("down")=>"down",_=>"unknown"}};
            m.insert(name.clone(),s.to_string());
        }
        for (name,i) in &sd.model.interfaces{
            if i.mode!="svi"{continue;}
            let vlan=i.access_vlan.unwrap_or(0);
            let any_up=sd.model.interfaces.values().any(|p| m.get(&p.name).map(|x|x=="up").unwrap_or(false)
                && ((p.mode=="access"&&p.access_vlan==Some(vlan))
                 || (p.mode=="trunk"&&p.trunk_allowed.as_ref().map(|a|a.contains(&vlan)).unwrap_or(true))
                 || p.mode=="routed"));
            // routed member only counts for forti/junos svi without L2 members in fixture
            let s=if !i.admin_up{"down"}else if any_up{"up"}
                else if obs.get(name).map(|x|x.as_str())==Some("down"){"down"}else{"unknown"};
            m.insert(name.clone(),s.to_string());
        }
        out.insert(id.clone(),m);
    }
    out
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq)]
pub struct RibEntry{ pub device:String, pub prefix:String, pub source:String, pub preference:u32,
    pub next_hop:Option<String>, pub egress:Option<String>, pub metric:u32, pub explanation:String }
fn connected_entries(id:&str,sd:&SimDevice,oper:&BTreeMap<String,String>)->Vec<RibEntry>{
    let mut v=vec![];
    for i in sd.model.interfaces.values(){
        if oper.get(&i.name).map(|s|s!="up").unwrap_or(true){continue;}
        for (ip,len,_) in &i.addresses{ let n=parse_ipv4(ip).unwrap_or(0);
            v.push(RibEntry{device:id.into(),prefix:fmt_prefix((prefix_of(n,*len),*len)),source:"connected".into(),
                preference:0,next_hop:None,egress:Some(i.name.clone()),metric:0,
                explanation:format!("connected via {} oper up",i.name)});
            v.push(RibEntry{device:id.into(),prefix:fmt_prefix((n,32)),source:"local".into(),preference:0,
                next_hop:None,egress:Some(i.name.clone()),metric:0,explanation:"local /32".into()});
        } }
    v
}
/// OSPF adjacencies + SPF (Dijkstra). Returns (adjacencies, routes per device).
pub fn ospf_compute(devs:&BTreeMap<String,SimDevice>,snapshot:&Value,
    oper:&BTreeMap<String,BTreeMap<String,String>>,
    base_rib:&BTreeMap<String,Vec<RibEntry>>)->(Vec<Value>,BTreeMap<String,Vec<RibEntry>>){
    let links=topology(snapshot); let mut adj:Vec<(String,String,u32,String)>=vec![]; // a,b,cost,iface_a
    for l in links{
        let (a,ai,b,bi)=(l["a"].as_str().unwrap_or(""),l["a_interface"].as_str().unwrap_or(""),
                         l["b"].as_str().unwrap_or(""),l["b_interface"].as_str().unwrap_or(""));
        let (Some(da),Some(db))=(devs.get(a),devs.get(b)) else{continue};
        let (Some(oa),Some(ob))=(da.overlay.ospf_ifaces.get(ai),db.overlay.ospf_ifaces.get(bi)) else{continue};
        if oa.0!=ob.0{continue;}
        // M4: stub/NSSA area type must match on both sides or adjacency fails
        let ta=da.overlay.ospf_area_types.get(&oa.0).cloned().unwrap_or("normal".into());
        let tb=db.overlay.ospf_area_types.get(&ob.0).cloned().unwrap_or("normal".into());
        if ta!=tb{ continue; }
        if oper.get(a).and_then(|m|m.get(ai)).map(|s|s!="up").unwrap_or(true){continue;}
        if oper.get(b).and_then(|m|m.get(bi)).map(|s|s!="up").unwrap_or(true){continue;}
        adj.push((a.into(),b.into(),oa.1,ai.into())); adj.push((b.into(),a.into(),ob.1,bi.into()));
    }
    // M4 virtual-link: both ends configured with each other's router-id and
    // sharing a transit area with an existing adjacency path => backbone adjacency
    let mut vlinks:Vec<Value>=vec![];
    for (id,sd) in devs{ for (transit,rid) in &sd.overlay.ospf_virtual_links{
        let peer=devs.iter().find(|(pid,psd)| pid!=&id &&
            (psd.overlay.ospf_router_id.as_deref()==Some(rid.as_str())
             || peer_ip(devs,pid).as_deref()==Some(rid.as_str())));
        if let Some((pid,psd))=peer{
            let reciprocal=psd.overlay.ospf_virtual_links.iter().any(|(t,r)| t==transit &&
                (sd.overlay.ospf_router_id.as_deref()==Some(r.as_str())
                 || peer_ip(devs,id).as_deref()==Some(r.as_str())));
            let transit_ok=adj.iter().any(|(a,b,_,_)| a==id&&b==pid)
                || (sd.overlay.ospf_ifaces.values().any(|(a,_)|a==transit)
                    && psd.overlay.ospf_ifaces.values().any(|(a,_)|a==transit));
            if reciprocal&&transit_ok{
                if !adj.iter().any(|(a,b,_,i)|a==id&&b==pid&&i=="virtual-link"){
                    adj.push((id.clone(),pid.clone(),1,"virtual-link".into()));
                    adj.push((pid.clone(),id.clone(),1,"virtual-link".into()));
                    vlinks.push(json!({"protocol":"ospf","a":id,"b":pid,"cost":1,
                        "interface":"virtual-link","state":"up","transit_area":transit}));
                }
            }
        }
    } }
    let mut adj_json:Vec<Value>=adj.iter().map(|(a,b,c,i)|json!({"protocol":"ospf","a":a,"b":b,"cost":c,"interface":i,"state":"up"})).collect();
    adj_json.extend(vlinks);
    let mut routes:BTreeMap<String,Vec<RibEntry>>=BTreeMap::new();
    for src in devs.keys(){
        // Dijkstra
        let mut dist:BTreeMap<String,(u32,Option<String>,Option<String>)>=BTreeMap::new();
        dist.insert(src.clone(),(0,None,None));
        loop{ let mut changed=false;
            for (a,b,c,i) in &adj{ if let Some((da,_,_))=dist.get(a).cloned(){
                let nd=da+c;
                if dist.get(b).map(|(d,_,_)|nd<*d).unwrap_or(true){
                    let nh=if a==src{ peer_ip(devs,b) } else { dist[a].1.clone() };
                    let eg=if a==src{ Some(i.clone()) } else { dist[a].2.clone() };
                    dist.insert(b.clone(),(nd,nh,eg)); changed=true; } } }
            if !changed{break;} }
        let mut v=vec![];
        for (dst,(cost,nh,eg)) in &dist{ if dst==src{continue;}
            let sd=&devs[dst];
            for i in sd.model.interfaces.values(){
                if oper.get(dst).and_then(|m|m.get(&i.name)).map(|s|s!="up").unwrap_or(true){continue;}
                for (ip,len,_) in &i.addresses{ let n=parse_ipv4(ip).unwrap_or(0);
                    v.push(RibEntry{device:src.clone(),prefix:fmt_prefix((prefix_of(n,*len),*len)),source:"ospf".into(),
                        preference:preference(&devs[src].model.vendor,"ospf"),next_hop:nh.clone(),egress:eg.clone(),
                        metric:*cost,explanation:format!("OSPF SPF via {} cost {} (Dijkstra)",dst,cost)}); } }
        }
        routes.insert(src.clone(),v);
    }
    // M4 redistribution into OSPF: external routes from ASBRs, suppressed
    // into stub areas, allowed into NSSA (type-7 simplified, labelled).
    let ospf_reachable:BTreeSet<String>=adj.iter().flat_map(|(a,b,_,_)|[a.clone(),b.clone()]).collect();
    for (asbr,sd) in devs{
        for (into,from,metric) in &sd.overlay.redistribute{
            if into!="ospf"{continue;}
            let srcs:Vec<&RibEntry>=base_rib.get(asbr).map(|r|r.iter()
                .filter(|e|&e.source==from).collect()).unwrap_or_default();
            for e in srcs{
                for dst in devs.keys(){
                    if dst==asbr||!ospf_reachable.contains(dst){continue;}
                    let dst_areas:BTreeSet<u32>=devs[dst].overlay.ospf_ifaces.values().map(|(a,_)|*a).collect();
                    // pure stub router only: ABR with a normal area still receives externals there
                    let has_normal=dst_areas.iter().any(|a|devs[dst].overlay.ospf_area_types.get(a).map(|t|t=="normal").unwrap_or(true));
                    let in_stub=!has_normal&&dst_areas.iter().any(|a|devs[dst].overlay.ospf_area_types.get(a).map(|t|t=="stub").unwrap_or(false));
                    let in_nssa=!has_normal&&dst_areas.iter().any(|a|devs[dst].overlay.ospf_area_types.get(a).map(|t|t=="nssa").unwrap_or(false));
                    if in_stub&&!in_nssa{ continue; } // stub: no externals
                    routes.get_mut(dst).unwrap().push(RibEntry{device:dst.clone(),prefix:e.prefix.clone(),
                        source:"ospf".into(),preference:preference(&devs[dst].model.vendor,"ospf"),
                        next_hop:peer_ip(devs,asbr),egress:None,metric:*metric,
                        explanation:format!("OSPF external redistributed {} from {} metric {}{}",
                            from,asbr,metric,if in_nssa{" (NSSA type-7 simplified)"}else{""})});
                }
            }
        }
    }
    // M4 stub default: ABR (area 0 + stub area) injects default into stub devices
    for (abr,sd) in devs{
        let areas:BTreeSet<u32>=sd.overlay.ospf_ifaces.values().map(|(a,_)|*a).collect();
        if !areas.contains(&0){continue;}
        for (area,ty) in &sd.overlay.ospf_area_types{
            if ty!="stub"&&ty!="nssa"{continue;}
            for dst in devs.keys(){
                if dst==abr{continue;}
                let dst_areas:BTreeSet<u32>=devs[dst].overlay.ospf_ifaces.values().map(|(a,_)|*a).collect();
                if dst_areas.contains(area)&&ospf_reachable.contains(dst){
                    routes.get_mut(dst).unwrap().push(RibEntry{device:dst.clone(),prefix:"0.0.0.0/0".into(),
                        source:"ospf".into(),preference:preference(&devs[dst].model.vendor,"ospf"),
                        next_hop:peer_ip(devs,abr),egress:None,metric:1,
                        explanation:format!("OSPF {} area {} default injected by ABR {}",ty,area,abr)});
                }
            }
        }
    }
    // M4 area-range: ABR summary replaces covered component prefixes for
    // devices outside the area (components inside area unchanged).
    for (abr,sd) in devs{
        for (area,summary) in &sd.overlay.ospf_area_ranges{
            let Some(sp)=parse_prefix(summary) else{continue};
            for dst in devs.keys(){
                if dst==abr{continue;}
                let dst_areas:BTreeSet<u32>=devs[dst].overlay.ospf_ifaces.values().map(|(a,_)|*a).collect();
                if dst_areas.contains(area){continue;}
                let v=routes.get_mut(dst).unwrap();
                let covered=v.iter().any(|r|r.source=="ospf"&&parse_prefix(&r.prefix)
                    .map(|p|p.1>sp.1&&in_prefix(p.0,sp)).unwrap_or(false));
                if covered{
                    v.retain(|r|!(r.source=="ospf"&&parse_prefix(&r.prefix)
                        .map(|p|p.1>sp.1&&in_prefix(p.0,sp)).unwrap_or(false)));
                    v.push(RibEntry{device:dst.clone(),prefix:summary.clone(),source:"ospf".into(),
                        preference:preference(&devs[dst].model.vendor,"ospf"),
                        next_hop:peer_ip(devs,abr),egress:None,metric:1,
                        explanation:format!("OSPF area {} range summary via ABR {} (components suppressed)",area,abr)});
                }
            }
        }
    }
    (adj_json,routes)
}
fn peer_ip(devs:&BTreeMap<String,SimDevice>,dev:&str)->Option<String>{
    devs.get(dev).and_then(|d|d.model.interfaces.values().find_map(|i|i.addresses.first().map(|a|a.0.clone())))
}
fn owner_of_ip(devs:&BTreeMap<String,SimDevice>,ip:&str)->Option<String>{
    devs.iter().find(|(_,sd)|sd.model.interfaces.values().any(|i|i.addresses.iter().any(|a|a.0==ip)))
        .map(|(id,_)|id.clone())
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct BgpPath{ pub prefix:String, pub peer:String, pub peer_as:u32, pub weight:u32,
    pub weight_origin:String, pub local_pref:u32, pub locally_originated:bool,
    pub as_path:Vec<u32>, pub med:u32, pub peer_type:String, pub igp_metric:u32,
    pub router_id:String, pub currently_active:bool }
/// Best-path with explanation (P1-34). Returns (winner, decisive, unknown_reason).
pub fn bgp_best_path(vendor:&str,paths:&[BgpPath],lab_scope:bool)->(Option<BgpPath>,String,Option<String>){
    if paths.is_empty(){ return (None,"no paths".into(),None); }
    let mut cands:Vec<BgpPath>=paths.to_vec();
    let mut decisive="only path".to_string();
    let mut unknown:Option<String>=None;
    macro_rules! step{($name:expr,$key:expr,$max:expr)=>{
        if cands.len()>1{
            let vals:Vec<_>=cands.iter().map(|p|$key(p)).collect();
            if vals.iter().any(|v|*v!=vals[0]){
                decisive=$name.into();
                if $max{ let best=vals.iter().max().unwrap().clone(); cands.retain(|p|$key(p)==best); }
                else { let best=vals.iter().min().unwrap().clone(); cands.retain(|p|$key(p)==best); }
            }
        }}}
    // weight first (absent Junos)
    if vendor!="junos" && cands.len()>1 && cands.iter().any(|p|p.weight!=cands[0].weight){
        decisive="weight".into();
        if !lab_scope{
            unknown=Some(if vendor=="eos"{"evidence-contradictory".into()}else{"evidence-status-unverified".into()});
        }
        let best=cands.iter().map(|p|p.weight).max().unwrap();
        cands.retain(|p|p.weight==best);
    }
    step!("local-pref",|p:&BgpPath|p.local_pref,true);
    step!("locally-originated",|p:&BgpPath|p.locally_originated as u32,true);
    step!("as-path-length",|p:&BgpPath|p.as_path.len() as u32,false);
    step!("med",|p:&BgpPath|p.med,false);
    step!("ebgp-over-ibgp",|p:&BgpPath|if p.peer_type=="ebgp"{1u32}else{0},true);
    step!("igp-metric",|p:&BgpPath|p.igp_metric,false);
    if cands.len()>1 && vendor=="junos"{
        if cands.iter().any(|p|p.currently_active){
            decisive="currently-active".into(); cands.retain(|p|p.currently_active);
        } else { unknown=Some("missing-observation".into()); decisive="currently-active seed absent".into(); }
    }
    if cands.len()>1{
        decisive="router-id".into();
        cands.sort_by(|a,b|a.router_id.cmp(&b.router_id)); cands.truncate(1);
    }
    (cands.into_iter().next(),decisive,unknown)
}
/// BGP sessions + propagation fixpoint. Returns (sessions, routes, decisions, reasons)
pub fn bgp_compute(devs:&BTreeMap<String,SimDevice>,base_rib:&BTreeMap<String,Vec<RibEntry>>,
    oper:&BTreeMap<String,BTreeMap<String,String>>,lab_scope:bool)
    ->(Vec<Value>,BTreeMap<String,Vec<RibEntry>>,Vec<Value>,BTreeSet<String>){
    let mut reasons=BTreeSet::new(); let mut sessions=vec![];
    // session up if reciprocal neighbor + peer ip reachable in base RIB + egress oper up
    let mut up:BTreeSet<(String,String)>=BTreeSet::new();
    for (id,sd) in devs{ for nb in &sd.overlay.bgp.neighbors{
        let Some(peer)=owner_of_ip(devs,&nb.ip) else{
            sessions.push(json!({"protocol":"bgp","a":id,"neighbour":nb.ip,"state":"down","reason":"peer not in snapshot (boundary)"})); continue; };
        let recip=devs[&peer].overlay.bgp.neighbors.iter().any(|n|owner_of_ip(devs,&n.ip).as_deref()==Some(id.as_str()));
        let reachable=base_rib.get(id).map(|r|select_rib(r,&nb.ip).is_some()).unwrap_or(false);
        let state=if recip&&reachable{"up"}else{"down"};
        if state=="up"{ up.insert((id.clone(),peer.clone())); }
        sessions.push(json!({"protocol":"bgp","a":id,"b":peer,"neighbour":nb.ip,"state":state,
            "reason":if recip&&reachable{"reciprocal + reachable"}else{"not reciprocal or unreachable"}}));
    } }
    // paths per device/prefix, propagate best
    let mut paths:BTreeMap<String,BTreeMap<String,Vec<BgpPath>>>=BTreeMap::new();
    for (id,sd) in devs{ for pfx in &sd.overlay.bgp.networks{
        let w=match sd.model.vendor.as_str(){ "junos"=>0, _=>32768 };
        paths.entry(id.clone()).or_default().entry(pfx.clone()).or_default().push(BgpPath{
            prefix:pfx.clone(),peer:id.clone(),peer_as:sd.overlay.bgp.asn.unwrap_or(0),weight:w,
            weight_origin:"locally-originated default".into(),local_pref:100,locally_originated:true,
            as_path:vec![],med:0,peer_type:"local".into(),igp_metric:0,
            router_id:sd.overlay.bgp.router_id.clone().unwrap_or_else(||peer_ip(devs,id).unwrap_or_default()),
            currently_active:false});
    } }
    // M4 aggregate origination: aggregate exists only if a component route
    // is in the local RIB (connected/static/ospf/bgp); as-set recorded.
    for (id,sd) in devs{ for (agg,summary_only,as_set) in &sd.overlay.bgp_aggregates{
        let Some(ap)=parse_prefix(agg) else{continue};
        let component=base_rib.get(id).map(|r|r.iter().any(|e|parse_prefix(&e.prefix)
            .map(|p|p.1>ap.1&&in_prefix(p.0,ap)).unwrap_or(false))).unwrap_or(false)
            || sd.overlay.bgp.networks.iter().any(|n|parse_prefix(n)
                .map(|p|p.1>ap.1&&in_prefix(p.0,ap)).unwrap_or(false));
        if !component{ continue; }
        let w=match sd.model.vendor.as_str(){ "junos"=>0, _=>32768 };
        paths.entry(id.clone()).or_default().entry(agg.clone()).or_default().push(BgpPath{
            prefix:agg.clone(),peer:id.clone(),peer_as:sd.overlay.bgp.asn.unwrap_or(0),weight:w,
            weight_origin:format!("aggregate locally-originated{}{}",
                if *summary_only{" summary-only"}else{""},if *as_set{" as-set"}else{""}),
            local_pref:100,locally_originated:true,as_path:vec![],med:0,peer_type:"local".into(),
            igp_metric:0,router_id:sd.overlay.bgp.router_id.clone().unwrap_or_default(),
            currently_active:false});
    } }
    // M4 redistribution into BGP: originate redistributed prefixes
    for (id,sd) in devs{ for (into,from,_m) in &sd.overlay.redistribute{
        if into!="bgp"{continue;}
        if let Some(rib)=base_rib.get(id){ for e in rib.iter().filter(|e|&e.source==from){
            if e.prefix=="0.0.0.0/0"{continue;}
            let w=match sd.model.vendor.as_str(){ "junos"=>0, _=>32768 };
            let slot=paths.entry(id.clone()).or_default().entry(e.prefix.clone()).or_default();
            if !slot.iter().any(|p|p.locally_originated){
                slot.push(BgpPath{prefix:e.prefix.clone(),peer:id.clone(),
                    peer_as:sd.overlay.bgp.asn.unwrap_or(0),weight:w,
                    weight_origin:format!("redistributed {} locally-originated",from),
                    local_pref:100,locally_originated:true,as_path:vec![],med:0,peer_type:"local".into(),
                    igp_metric:0,router_id:sd.overlay.bgp.router_id.clone().unwrap_or_default(),
                    currently_active:false});
            }
        } }
    } }
    let mut decisions=vec![];
    for _iter in 0..64{
        let mut changed=false;
        // compute best per device, advertise to up peers
        let mut best:BTreeMap<String,BTreeMap<String,BgpPath>>=BTreeMap::new();
        for (id,sd) in devs{ if let Some(m)=paths.get(id){ for (pfx,ps) in m{
            let (w,dec,unk)=bgp_best_path(&sd.model.vendor,ps,lab_scope);
            if let Some(u)=unk{ reasons.insert(u); }
            if let Some(w)=w{ best.entry(id.clone()).or_default().insert(pfx.clone(),w);
                decisions.push(json!({"device":id,"prefix":pfx,"selected_peer":best[id][pfx].peer,
                    "decisive_attribute":dec,"rejected":ps.iter().filter(|p|p.peer!=best[id][pfx].peer).map(|p|p.peer.clone()).collect::<Vec<_>>(),
                    "weight_origin":best[id][pfx].weight_origin,"provenance":"documentation-derived"})); }
        } } }
        for (a,b) in &up{
            let (Some(sa),Some(sb))=(devs.get(a),devs.get(b)) else{continue};
            let nb=sa.overlay.bgp.neighbors.iter().find(|n|owner_of_ip(devs,&n.ip).as_deref()==Some(b.as_str()));
            let Some(nb)=nb else{continue};
            // M4 confederation: peer in confed peers = confed-ebgp (local-pref
            // preserved, sub-AS prepended, preference like iBGP)
            let is_confed=nb.remote_as.map(|ra|sa.overlay.bgp_confed_peers.contains(&ra)).unwrap_or(false)
                || sb.overlay.bgp_confed_peers.contains(&sa.overlay.bgp.asn.unwrap_or(0));
            let peer_type=if sa.overlay.bgp.asn==sb.overlay.bgp.asn{"ibgp"}
                else if is_confed{"confed"}else{"ebgp"};
            if let Some(m)=best.get(b){ for (pfx,w) in m{
                if w.peer==*a{continue;} // loop prevention simplified
                if peer_type=="ibgp" && w.peer_type=="ibgp" && !nb.route_reflector_client{continue;}
                // M4 summary-only: suppress component advertisement from aggregator
                if sb.overlay.bgp_aggregates.iter().any(|(agg,so,_)|*so&&agg!=pfx
                    &&parse_prefix(agg).map(|ap|parse_prefix(pfx).map(|p|p.1>ap.1&&in_prefix(p.0,ap)).unwrap_or(false)).unwrap_or(false)){
                    continue; }
                let mut as_path=w.as_path.clone();
                if peer_type=="ebgp"||peer_type=="confed"{ as_path.insert(0,sb.overlay.bgp.asn.unwrap_or(0)); }
                let weight=if sa.model.vendor=="ios-xe"{ nb.weight.unwrap_or(0) } else { 0 };
                let cand=BgpPath{prefix:pfx.clone(),peer:b.clone(),peer_as:sb.overlay.bgp.asn.unwrap_or(0),
                    weight,weight_origin:if nb.weight.is_some(){"configured knob".into()}else{"received default 0".into()},
                    local_pref:if peer_type=="confed"{nb.local_pref.unwrap_or(w.local_pref)}else{nb.local_pref.unwrap_or(100)},
                    locally_originated:false,as_path,med:w.med,
                    peer_type:peer_type.into(),igp_metric:0,
                    router_id:sb.overlay.bgp.router_id.clone().unwrap_or_default(),currently_active:false};
                let slot=paths.entry(a.clone()).or_default().entry(pfx.clone()).or_default();
                if !slot.iter().any(|p|p.peer==cand.peer&&p.local_pref==cand.local_pref&&p.weight==cand.weight){
                    slot.retain(|p|p.peer!=cand.peer); slot.push(cand); changed=true; }
            } }
        }
        if !changed{break;}
    }
    decisions.sort_by(|x,y|x.to_string().cmp(&y.to_string())); decisions.dedup();
    let mut routes:BTreeMap<String,Vec<RibEntry>>=BTreeMap::new();
    for (id,sd) in devs{ let mut v=vec![];
        if let Some(m)=paths.get(id){ for (pfx,ps) in m{
            let (w,dec,_)=bgp_best_path(&sd.model.vendor,ps,lab_scope);
            if let Some(w)=w{ if !w.locally_originated{
                let src=if w.peer_type=="ebgp"{"ebgp"}else{"ibgp"}; // confed preference = ibgp
                let nh=sd.overlay.bgp.neighbors.iter().find(|n|owner_of_ip(devs,&n.ip).as_deref()==Some(w.peer.as_str())).map(|n|n.ip.clone());
                v.push(RibEntry{device:id.clone(),prefix:pfx.clone(),source:src.into(),
                    preference:preference(&sd.model.vendor,src),next_hop:nh,egress:None,metric:w.igp_metric,
                    explanation:format!("BGP best via {} decisive {} local-pref {} weight {} ({})",w.peer,dec,w.local_pref,w.weight,w.weight_origin)});
            } }
        } }
        routes.insert(id.clone(),v);
    }
    let _=oper;
    (sessions,routes,decisions,reasons)
}
pub fn select_rib<'a>(rib:&'a [RibEntry],dst:&str)->Option<&'a RibEntry>{
    let n=parse_ipv4(dst)?;
    rib.iter().filter(|r|parse_prefix(&r.prefix).map(|p|in_prefix(n,p)).unwrap_or(false))
        .max_by(|a,b|{
            let (la,lb)=(parse_prefix(&a.prefix).unwrap().1,parse_prefix(&b.prefix).unwrap().1);
            la.cmp(&lb).then(b.preference.cmp(&a.preference)).then(b.metric.cmp(&a.metric))
                .then(a.source.cmp(&b.source)) })
}
pub struct Computed{ pub oper:BTreeMap<String,BTreeMap<String,String>>,
    pub rib:BTreeMap<String,Vec<RibEntry>>, pub adjacencies:Vec<Value>,
    pub bgp_decisions:Vec<Value>, pub reasons:BTreeSet<String> }
pub fn compute(devs:&BTreeMap<String,SimDevice>,snapshot:&Value,lab_scope:bool)->Computed{
    let oper=oper_state(devs,snapshot);
    let mut rib:BTreeMap<String,Vec<RibEntry>>=BTreeMap::new();
    for (id,sd) in devs{
        let mut v=connected_entries(id,sd,&oper[id]);
        // statics resolved over connected+static recursion
        let base=baseline_routes(&sd.model,&sd.observed);
        for r in base.iter().filter(|r|r.source=="static"&&r.active){
            // re-resolve against current oper: egress/next-hop connected now?
            let ok=match (&r.egress,&r.next_hop){
                (Some(eg),_)=>oper[id].get(&canonical_iface(eg)).map(|s|s=="up").unwrap_or(false),
                (_,Some(nh))=>v.iter().any(|c|c.source=="connected"&&parse_prefix(&c.prefix).map(|p|in_prefix(parse_ipv4(nh).unwrap_or(0),p)).unwrap_or(false))
                    || sd.model.statics.iter().any(|s|s.prefix!=r.prefix&&parse_prefix(&s.prefix).map(|p|p.1>0&&in_prefix(parse_ipv4(nh).unwrap_or(0),p)).unwrap_or(false)),
                _=>false };
            if ok{ v.push(RibEntry{device:id.clone(),prefix:r.prefix.clone(),source:"static".into(),
                preference:r.preference,next_hop:r.next_hop.clone(),egress:r.egress.clone(),metric:0,
                explanation:r.explanation.clone()}); }
        }
        rib.insert(id.clone(),v);
    }
    let (ospf_adj,ospf_routes)=ospf_compute(devs,snapshot,&oper,&rib);
    for (id,rs) in ospf_routes{ rib.get_mut(&id).unwrap().extend(rs); }
    let (bgp_sessions,bgp_routes,decisions,reasons)=bgp_compute(devs,&rib,&oper,lab_scope);
    for (id,rs) in bgp_routes{ rib.get_mut(&id).unwrap().extend(rs); }
    for v in rib.values_mut(){ v.sort_by(|a,b|(&a.prefix,&a.source,&a.next_hop).cmp(&(&b.prefix,&b.source,&b.next_hop))); v.dedup(); }
    let mut adj=ospf_adj; adj.extend(bgp_sessions);
    Computed{oper,rib,adjacencies:adj,bgp_decisions:decisions,reasons}
}

// ---------- packet walk (§6.5 ingress ACL first) ----------
pub fn acl_eval(entries:&[AclEntry],proto:&str,src:&str,dst:&str,dport:Option<u32>)->(String,String){
    for (idx,e) in entries.iter().enumerate(){
        if e.proto!="ip"&&e.proto!=proto{continue;}
        if !parse_prefix(&e.src).map(|p|in_prefix(parse_ipv4(src).unwrap_or(0),p)).unwrap_or(false){continue;}
        if !parse_prefix(&e.dst).map(|p|in_prefix(parse_ipv4(dst).unwrap_or(0),p)).unwrap_or(false){continue;}
        if let Some(dp)=e.dport{ if dport!=Some(dp){continue;} }
        return (if e.action=="permit"{"permit".into()}else{"deny".into()},
                format!("entry {} {} {} {}->{} dport {:?}",idx,e.action,e.proto,e.src,e.dst,e.dport));
    }
    ("deny".into(),"implicit deny (no entry matched)".into())
}
pub fn ip_owner_index(devs:&BTreeMap<String,SimDevice>)->BTreeMap<String,String>{
    let mut out=BTreeMap::new();
    for (id,sd) in devs{ for i in sd.model.interfaces.values(){ for (ip,_,_) in &i.addresses{
        out.entry(ip.clone()).or_insert_with(||id.clone()); } } }
    out
}
pub fn walk_flow(devs:&BTreeMap<String,SimDevice>,comp:&Computed,snapshot:&Value,flow:&Value)->Value{
    walk_flow_indexed(devs,comp,snapshot,flow,&topology(snapshot),&ip_owner_index(devs))
}
pub fn walk_flow_indexed(devs:&BTreeMap<String,SimDevice>,comp:&Computed,snapshot:&Value,flow:&Value,
    links:&[Value],owners:&BTreeMap<String,String>)->Value{
    let src=flow.get("src_ip").and_then(|x|x.as_str()).unwrap_or("");
    let dst=flow.get("dst_ip").and_then(|x|x.as_str()).unwrap_or("");
    let proto=flow.get("proto").and_then(|x|x.as_str()).unwrap_or("tcp");
    let dport=flow.get("dport").and_then(|x|x.as_u64()).map(|v|v as u32);
    let mut chain:Vec<Value>=vec![]; let mut reasons:BTreeSet<String>=BTreeSet::new();
    // ingress device: explicit, else owner of src subnet gateway, else host attachment
    let mut cur:Option<String>=flow.get("src_device").and_then(|x|x.as_str()).map(|s|s.to_string())
        .or_else(||owners.get(src).cloned());
    if cur.is_none(){
        for (id,sd) in devs{ for i in sd.model.interfaces.values(){ for (ip,len,_) in &i.addresses{
            if in_prefix(parse_ipv4(src).unwrap_or(0),(prefix_of(parse_ipv4(ip).unwrap_or(0),*len),*len)){
                cur=Some(id.clone()); } } } }
    }
    if cur.is_none(){ return json!({"flow":flow,"result":"unknown","reasons":["missing-observation"],
        "chain":[{"step":"ingress","detail":"no device owns source subnet"}]}); }
    // host attachment port VLAN (vlan-move preset)
    if let Some(host)=snapshot.get("hosts").and_then(|x|x.as_array())
        .and_then(|a|a.iter().find(|h|h.get("ip").and_then(|x|x.as_str())==Some(src)).cloned()){
        if let (Some(hd),Some(hi))=(host.get("device").and_then(|x|x.as_str()),host.get("iface").and_then(|x|x.as_str())){
            if let Some(sd)=devs.get(hd){ if let Some(f)=sd.model.interfaces.get(&canonical_iface(hi)){
                let hv=flow.get("src_vlan").and_then(|x|x.as_u64()).map(|v|v as u32)
                    .or_else(||host.get("vlan").and_then(|x|x.as_u64()).map(|v|v as u32));
                chain.push(json!({"step":"host-attachment","device":hd,"interface":hi,"port_vlan":f.access_vlan,"host_vlan":hv}));
                if f.mode=="access" && hv.is_some() && f.access_vlan!=hv{
                    return json!({"flow":flow,"result":"blocked","reasons":[],"chain":chain}); }
            } }
        }
    }
    // host VLAN check: if flow src_vlan given, gateway SVI must exist/up on ingress
    if let Some(vlan)=flow.get("src_vlan").and_then(|x|x.as_u64()){
        let sd=&devs[cur.as_ref().unwrap()];
        let svi=sd.model.interfaces.values().find(|i|i.mode=="svi"&&i.access_vlan==Some(vlan as u32));
        match svi{ None=>{ return json!({"flow":flow,"result":"blocked","reasons":[],
            "chain":[{"step":"l2-attachment","detail":format!("no SVI/IRB for VLAN {} on {}",vlan,cur.unwrap())}]}); }
            Some(s)=>{ chain.push(json!({"step":"l2-attachment","detail":format!("VLAN {} via {} oper {}",vlan,s.name,
                comp.oper[cur.as_ref().unwrap()].get(&s.name).cloned().unwrap_or_default())}));
                if comp.oper[cur.as_ref().unwrap()].get(&s.name).map(|x|x!="up").unwrap_or(true){
                    return json!({"flow":flow,"result":"blocked","reasons":[],"chain":chain}); } } }
    }
    for hop in 0..16{
        let id=cur.clone().unwrap(); let sd=&devs[&id];
        if sd.model.dual_stack{ reasons.insert("ipv6-not-modelled".into()); }
        for r in &sd.overlay.unsupported{ reasons.insert(r.clone()); }
        // ingress ACL on first L3 hop (and each hop ingress iface if known)
        for (iface,acl,dir) in &sd.overlay.acl_bindings{
            if dir=="in" && (hop==0 || flow.get("ingress_iface").and_then(|x|x.as_str())==Some(iface.as_str())){
                if let Some(entries)=sd.overlay.acls.get(acl){
                    let (act,why)=acl_eval(entries,proto,src,dst,dport);
                    chain.push(json!({"step":"ingress-acl","device":id,"interface":iface,"acl":acl,"action":act,"detail":why}));
                    if act=="deny"{ return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); }
                } else { reasons.insert("unsupported-config".into()); }
            }
        }
        // forti policy
        if sd.model.vendor=="fortios" && !sd.overlay.policies.is_empty(){
            let mut matched:Option<Value>=None;
            for pol in &sd.overlay.policies{
                // address objects by name in fixture: all / subnet string; service ALL/HTTPS/SSH
                let addr_ok=|name:Option<&str>,ip:&str| match name{ Some("all")|None=>true,
                    Some(s)=>parse_prefix(s).map(|p|in_prefix(parse_ipv4(ip).unwrap_or(0),p)).unwrap_or(s==ip) };
                let svc_ok=match pol["service"].as_str(){ Some("ALL")|None=>true,
                    Some("HTTPS")=>dport==Some(443), Some("SSH")=>dport==Some(22), Some("PING")=>proto=="icmp", _=>false };
                if addr_ok(pol["srcaddr"].as_str(),src)&&addr_ok(pol["dstaddr"].as_str(),dst)&&svc_ok{ matched=Some(pol.clone()); break; }
            }
            match matched{ None=>{ chain.push(json!({"step":"forti-policy","device":id,"action":"deny","detail":"no policy matched (implicit deny)"}));
                    return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); }
                Some(pol)=>{ chain.push(json!({"step":"forti-policy","device":id,"policy":pol["id"],"action":pol["action"],
                    "detail":if pol["utm"]==json!(true){"UTM present: U, cone Unknown"}else{"policy match"}}));
                    if pol["utm"]==json!(true){ reasons.insert("unsupported-config".into()); }
                    if pol["action"].as_str()!=Some("accept"){
                        return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); }
                    if pol["nat"]==json!(true){
                        if let Some(blocked)=nat_return(sd,comp,&id,src,pol["dstintf"].as_str(),&mut chain,&mut reasons,flow){
                            return blocked; } }
                } }
        }
        let rib=&comp.rib[&id];
        let Some(route)=select_rib(rib,dst) else{
            chain.push(json!({"step":"route-lookup","device":id,"detail":format!("no route to {}",dst)}));
            return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); };
        chain.push(json!({"step":"route-lookup","device":id,"prefix":route.prefix,"source":route.source,
            "preference":route.preference,"next_hop":route.next_hop,"egress":route.egress,"detail":route.explanation}));
        if route.source=="local"||owners.get(dst).map(|x|x.as_str())==Some(id.as_str()){
            chain.push(json!({"step":"delivered","device":id,"detail":"destination local/connected"}));
            let result=if reasons.is_empty(){"reachable"}else{"unknown"};
            return json!({"flow":flow,"result":result,"reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain});
        }
        // effective egress: explicit, else connected iface toward next-hop
        let eff_egress:Option<String>=route.egress.clone().or_else(||route.next_hop.as_ref().and_then(|nh|
            sd.model.interfaces.values().find(|i|i.addresses.iter().any(|(ip,len,_)|in_prefix(
                parse_ipv4(nh).unwrap_or(0),(prefix_of(parse_ipv4(ip).unwrap_or(0),*len),*len))))
                .map(|i|i.name.clone())));
        // egress ACL
        if let Some(eg)=&eff_egress{
            for (iface,acl,dir) in &sd.overlay.acl_bindings{
                if dir=="out"&&iface==eg{ if let Some(entries)=sd.overlay.acls.get(acl){
                    let (act,why)=acl_eval(entries,proto,src,dst,dport);
                    chain.push(json!({"step":"egress-acl","device":id,"interface":iface,"acl":acl,"action":act,"detail":why}));
                    if act=="deny"{ return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); }
                } }
            }
            if sd.overlay.nat_outside.contains(eg)&&sd.overlay.nat_source{
                if let Some(blocked)=nat_return(sd,comp,&id,src,Some(eg),&mut chain,&mut reasons,flow){
                    return blocked; }
            }
            if comp.oper[&id].get(eg).map(|s|s!="up").unwrap_or(true){
                chain.push(json!({"step":"egress-down","device":id,"interface":eg}));
                return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain});
            }
        }
        // next device: next-hop owner, else link peer of egress, else dst subnet owner if connected
        let next=route.next_hop.as_ref().and_then(|nh|owners.get(nh).cloned())
            .or_else(||route.egress.as_ref().and_then(|eg|links.iter().find_map(|l|{
                if l["a"].as_str()==Some(&id)&&l["a_interface"].as_str()==Some(eg.as_str()){ l["b"].as_str().map(|s|s.to_string()) }
                else if l["b"].as_str()==Some(&id)&&l["b_interface"].as_str()==Some(eg.as_str()){ l["a"].as_str().map(|s|s.to_string()) }
                else{None} })))
            .or_else(||if route.source=="connected"{owners.get(dst).cloned()}else{None});
        match next{ Some(n) if n!=id=>{
            // link oper check: down link blocks forwarding (shutdown preset)
            let mut link_down=false;
            for l in links{
                let (a,ai,b,bi)=(l["a"].as_str().unwrap_or(""),l["a_interface"].as_str().unwrap_or(""),
                                 l["b"].as_str().unwrap_or(""),l["b_interface"].as_str().unwrap_or(""));
                if (a==id&&b==n)||(a==n&&b==id){
                    if comp.oper.get(a).and_then(|m|m.get(ai)).map(|x|x!="up").unwrap_or(false)
                        || comp.oper.get(b).and_then(|m|m.get(bi)).map(|x|x!="up").unwrap_or(false){ link_down=true; }
                }
            }
            if link_down{ chain.push(json!({"step":"link-down","from":id,"to":n}));
                return json!({"flow":flow,"result":"blocked","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain}); }
            chain.push(json!({"step":"forward","from":id,"to":n})); cur=Some(n); }
            _=>{
                if route.source=="connected"{
                    chain.push(json!({"step":"delivered","device":id,"detail":"destination on connected subnet (host)"}));
                    let result=if reasons.is_empty(){"reachable"}else{"unknown"};
                    return json!({"flow":flow,"result":result,"reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain});
                }
                reasons.insert("missing-observation".into());
                chain.push(json!({"step":"forward","device":id,"detail":"next-hop owner not in snapshot (boundary)"}));
                return json!({"flow":flow,"result":"unknown","reasons":reasons.into_iter().collect::<Vec<_>>(),"chain":chain});
            } }
    }
    json!({"flow":flow,"result":"unknown","reasons":["propagation-non-convergence"],"chain":chain})
}

/// M4 NAT return walk: translation created on forward path; reply must route
/// back to inside source (stateful policy return for FortiOS). Returns
/// Some(blocked-result) if return path absent; None if return modelled ok.
/// Incomplete NAT config (no rule/pool/outside) stays Unknown, never Safe.
fn nat_return(sd:&SimDevice,comp:&Computed,id:&str,src:&str,outside_iface:Option<&str>,
    chain:&mut Vec<Value>,reasons:&mut BTreeSet<String>,flow:&Value)->Option<Value>{
    if sd.overlay.nat_rules.is_empty() && !sd.overlay.nat_source{
        reasons.insert("nat-return-not-modelled".into());
        chain.push(json!({"step":"nat","device":id,"detail":"NAT present but rule incomplete: return Unknown"}));
        return None;
    }
    let outside_ip=outside_iface.and_then(|eg|sd.model.interfaces.get(&canonical_iface(eg)))
        .and_then(|f|f.addresses.first().map(|a|a.0.clone()))
        .or_else(||sd.overlay.nat_rules.iter().find_map(|r|r["start"].as_str().map(|s|s.to_string())))
        .or_else(||sd.overlay.nat_rules.iter().find_map(|r|r["global"].as_str().map(|s|s.to_string())));
    chain.push(json!({"step":"nat-translation","device":id,
        "detail":format!("inside {} -> outside {} (overload/stateful)",src,
            outside_ip.clone().unwrap_or_else(||"pool".into())),
        "rules":sd.overlay.nat_rules.len()}));
    // return: route back to inside source must exist on NAT device
    match select_rib(&comp.rib[id],src){
        Some(r)=>{
            chain.push(json!({"step":"nat-return","device":id,
                "detail":format!("reply to {} via {} {} next-hop {:?}; stateful return permitted",src,r.prefix,r.source,r.next_hop)}));
            None
        }
        None=>{
            chain.push(json!({"step":"nat-return","device":id,
                "detail":format!("no return route to inside {}; reply cannot return",src)}));
            Some(json!({"flow":flow,"result":"blocked",
                "reasons":reasons.iter().cloned().collect::<Vec<_>>(),"chain":chain.clone()}))
        }
    }
}

// ---------- edits / presets (§5) ----------
pub fn preset_edits(name:&str)->Result<Vec<Value>,String>{
    Ok(match name{
        "shutdown-uplink"=>vec![json!({"type":"interface_admin","device":"leaf-1","iface":"Ethernet1","state":"down"})],
        "vlan-move"=>vec![json!({"type":"access_vlan","device":"leaf-1","iface":"Ethernet2","vlan":20})],
        "acl-deny"=>vec![json!({"type":"acl_insert","device":"leaf-1","acl":"SIM-DENY","position":0,
            "entry":{"action":"deny","proto":"tcp","src":"10.20.10.15/32","dst":"10.30.0.25/32","dport":443},
            "bind_iface":"Vlan10","direction":"in"})],
        "bgp-local-pref"=>vec![json!({"type":"bgp_local_pref","device":"core-1","neighbour":"10.20.10.1","value":50})],
        "static-route-remove"=>vec![json!({"type":"static_route_remove","device":"leaf-1","vrf":"default","prefix":"10.30.0.0/24"})],
        _=>return Err(format!("unknown preset {}",name)),
    })
}
pub fn apply_edits(devs:&mut BTreeMap<String,SimDevice>,edits:&[Value])->Result<Vec<String>,String>{
    let mut notes=vec![];
    for e in edits{
        let ty=e.get("type").and_then(|x|x.as_str()).unwrap_or("");
        let dev_id=e.get("device").and_then(|x|x.as_str()).unwrap_or("");
        if ty=="config_text"{
            let text=e.get("config").and_then(|x|x.as_str()).unwrap_or("");
            if text.contains(REDACTED){ notes.push("edit touches redaction marker: cone Unknown".into()); }
            let sd=devs.get_mut(dev_id).ok_or(format!("edit device {} not found (run rejected)",dev_id))?;
            let vendor=sd.model.vendor.clone(); let version=sd.model.version.clone();
            let model=parse_device(dev_id,&vendor,version,text);
            if model.classified.iter().any(|c|c.class=="unparsed"){ return Err("config-text edit does not parse: rejected, model untouched".into()); }
            let overlay=parse_overlay(&model);
            sd.model=model; sd.overlay=overlay;
            notes.push(format!("config_text applied to {}; unsupported lines cone Unknown",dev_id));
            continue;
        }
        let sd=devs.get_mut(dev_id).ok_or(format!("edit device {} not found (run rejected)",dev_id))?;
        match ty{
            "interface_admin"=>{
                let iface=canonical_iface(e.get("iface").and_then(|x|x.as_str()).unwrap_or(""));
                let f=sd.model.interfaces.get_mut(&iface).ok_or(format!("iface {} not on {} (run rejected)",iface,dev_id))?;
                f.admin_up=e.get("state").and_then(|x|x.as_str())==Some("up");
                f.admin_provenance="edit".into(); notes.push(format!("{} {} admin {}",dev_id,iface,if f.admin_up{"up"}else{"down"}));
            }
            "access_vlan"=>{
                if sd.model.vendor=="fortios"{ return Err("access_vlan refused on FortiOS routed port (run rejected)".into()); }
                let iface=canonical_iface(e.get("iface").and_then(|x|x.as_str()).unwrap_or(""));
                let vlan=e.get("vlan").and_then(|x|x.as_u64()).ok_or("access_vlan missing vlan")? as u32;
                let f=sd.model.interfaces.get_mut(&iface).ok_or(format!("iface {} not on {} (run rejected)",iface,dev_id))?;
                f.mode="access".into(); f.access_vlan=Some(vlan); sd.model.vlans.insert(vlan);
                notes.push(format!("{} {} access vlan {}",dev_id,iface,vlan));
            }
            "acl_insert"=>{
                let acl=e.get("acl").and_then(|x|x.as_str()).unwrap_or("SIM").to_string();
                let entry:AclEntry=serde_json::from_value(e.get("entry").cloned().unwrap_or(json!({})))
                    .map_err(|_|"acl_insert entry malformed (run rejected)".to_string())?;
                let pos=e.get("position").and_then(|x|x.as_u64()).unwrap_or(0) as usize;
                let entries=sd.overlay.acls.entry(acl.clone()).or_default();
                entries.insert(pos.min(entries.len()),entry);
                if let Some(bind)=e.get("bind_iface").and_then(|x|x.as_str()){
                    let dir=e.get("direction").and_then(|x|x.as_str()).unwrap_or("in");
                    sd.overlay.acl_bindings.push((canonical_iface(bind),acl.clone(),dir.into()));
                }
                notes.push(format!("{} acl {} insert at {}",dev_id,acl,pos));
            }
            "acl_remove"=>{
                let acl=e.get("acl").and_then(|x|x.as_str()).unwrap_or("");
                let pos=e.get("position").and_then(|x|x.as_u64()).unwrap_or(0) as usize;
                let entries=sd.overlay.acls.get_mut(acl).ok_or("acl not found (run rejected)")?;
                if pos>=entries.len(){ return Err("acl_remove position out of range (run rejected)".into()); }
                entries.remove(pos); notes.push(format!("{} acl {} remove {}",dev_id,acl,pos));
            }
            "bgp_local_pref"=>{
                let nb_ip=e.get("neighbour").and_then(|x|x.as_str()).unwrap_or("");
                let value=e.get("value").and_then(|x|x.as_u64()).ok_or("bgp_local_pref missing value")? as u32;
                if sd.model.vendor=="junos"{
                    notes.push("Junos: synthesised policy-statement shown in diff; silent synthesis forbidden".into());
                }
                let nb=sd.overlay.bgp.neighbors.iter_mut().find(|n|n.ip==nb_ip)
                    .ok_or(format!("bgp neighbour {} not on {} (run rejected)",nb_ip,dev_id))?;
                nb.local_pref=Some(value);
                notes.push(format!("{} bgp neighbour {} local-pref {}",dev_id,nb_ip,value));
            }
            "static_route_remove"=>{
                let pfx=e.get("prefix").and_then(|x|x.as_str()).unwrap_or("");
                let before=sd.model.statics.len();
                sd.model.statics.retain(|s|s.prefix!=pfx);
                if sd.model.statics.len()==before{ return Err(format!("static {} not on {} (run rejected)",pfx,dev_id)); }
                notes.push(format!("{} static {} removed",dev_id,pfx));
            }
            "static_route_add"=>{
                let pfx=e.get("prefix").and_then(|x|x.as_str()).ok_or("static_route_add missing prefix")?;
                if parse_prefix(pfx).is_none(){ return Err("static_route_add prefix malformed (run rejected)".into()); }
                sd.model.statics.push(StaticRoute{vrf:"default".into(),prefix:pfx.into(),
                    next_hop:e.get("next_hop").and_then(|x|x.as_str()).map(|s|s.to_string()),egress:None,
                    preference:preference(&sd.model.vendor,"static"),provenance:"edit".into(),line_ref:0});
                notes.push(format!("{} static {} added",dev_id,pfx));
            }
            _=>return Err(format!("unrecognised edit type '{}' (run rejected, never approximated)",ty)),
        }
    }
    Ok(notes)
}
pub fn change_cone(devs:&BTreeMap<String,SimDevice>,snapshot:&Value,edits:&[Value])->BTreeSet<String>{
    let mut cone:BTreeSet<String>=edits.iter().filter_map(|e|e.get("device").and_then(|x|x.as_str()).map(|s|s.to_string())).collect();
    let links=topology(snapshot);
    loop{ let mut changed=false;
        for l in &links{
            let (a,b)=(l["a"].as_str().unwrap_or(""),l["b"].as_str().unwrap_or(""));
            if cone.contains(a)&&!cone.contains(b){ cone.insert(b.into()); changed=true; }
            if cone.contains(b)&&!cone.contains(a){ cone.insert(a.into()); changed=true; }
        }
        for (id,sd) in devs{ if cone.contains(id){
            for nb in &sd.overlay.bgp.neighbors{ if let Some(p)=owner_of_ip(devs,&nb.ip){
                if cone.insert(p){ changed=true; } } }
        } }
        if !changed{break;}
    }
    cone
}

// ---------- STP / LAG / management ----------
pub fn stp_roots(devs:&BTreeMap<String,SimDevice>)->Value{
    let mut per_vlan:BTreeMap<u32,Vec<(u32,String)>>=BTreeMap::new();
    let reasons:BTreeSet<String>=BTreeSet::new();
    for (id,sd) in devs{
        if sd.model.vendor=="fortios" && sd.overlay.unsupported.iter().any(|r|r=="unsupported-config"){
            // single-CIST presence flagged in overlay only when config system stp present
        }
        for v in &sd.model.vlans{
            let pr=sd.overlay.stp_priority.get(v).cloned().unwrap_or(32768);
            per_vlan.entry(*v).or_default().push((pr,id.clone()));
        }
    }
    let roots:BTreeMap<String,String>=per_vlan.iter().map(|(v,c)|{
        let mut c=c.clone(); c.sort(); (v.to_string(),c[0].1.clone()) }).collect();
    json!({"roots":roots,"order":"priority then device id (pinned)","reasons":reasons.into_iter().collect::<Vec<_>>()})
}
pub fn lag_state(devs:&BTreeMap<String,SimDevice>,comp:&Computed)->Value{
    let mut bundles:BTreeMap<String,Vec<Value>>=BTreeMap::new();
    for (id,sd) in devs{ for (iface,(group,mode)) in &sd.overlay.lag{
        bundles.entry(format!("{}:{}",id,group)).or_default().push(json!({"interface":iface,"mode":mode,
            "oper":comp.oper[id].get(iface).cloned().unwrap_or("unknown".into())}));
    } }
    let out:BTreeMap<String,Value>=bundles.into_iter().map(|(k,members)|{
        let up=members.iter().any(|m|m["oper"]=="up");
        let modes:BTreeSet<String>=members.iter().filter_map(|m|m["mode"].as_str().map(|s|s.to_string())).collect();
        let state=if modes.contains("passive")&&modes.len()==1{"unknown"}else if up{"up"}else{"down"};
        (k,json!({"state":state,"members":members,"rule":"bundle up if >=1 member up; passive-only LACP Unknown"}))
    }).collect();
    json!(out)
}
pub fn verdict_cache_key(snapshot:&Value,edits:&Value,profile_version:&str,evidence_revision:&str)->String{
    fnv_hash(&format!("{}|{}|{}|{}",canonical_json(snapshot),canonical_json(edits),profile_version,evidence_revision))
}
pub fn cache_reusable(cached_key:&str,current_key:&str)->bool{ cached_key==current_key }
// ---------- simulate ----------
pub fn simulate(snapshot:&Value,request:&Value)->Value{
    let device_count=snapshot.get("devices").and_then(|x|x.as_array()).map(|a|a.len()).unwrap_or(0);
    if device_count>MAX_DEVICES{
        return json!({"status":"rejected",
            "error":format!("device count {} > max_devices {} (work bound; truncated topology is never simulated)",device_count,MAX_DEVICES),
            "work_bounds":{"limits":{"max_devices":MAX_DEVICES,"max_flows":crate::m5::MAX_FLOWS,
                "max_graph_nodes":crate::m5::MAX_GRAPH_NODES,"max_operations":crate::m5::MAX_OPERATIONS},
                "input":{"devices":device_count},"truncated":false,"safe_from_truncated_work":false}});
    }
    let lab_scope=request.get("lab_verified_scope").and_then(|x|x.as_bool()).unwrap_or(false);
    let edits:Vec<Value>=if let Some(p)=request.get("preset").and_then(|x|x.as_str()){
        match preset_edits(p){ Ok(e)=>e, Err(e)=>return json!({"status":"rejected","error":e}) }
    } else { request.get("edits").and_then(|x|x.as_array()).cloned().unwrap_or_default() };
    let (flows,flow_generation):(Vec<Value>,Value)=
      if request.get("generate_flows").and_then(|x|x.as_bool()).unwrap_or(false){
        crate::m4::generate_flows(snapshot,
            request.get("max_flows").and_then(|x|x.as_u64()).unwrap_or(5000) as usize)
      } else { (request.get("flows").and_then(|x|x.as_array()).cloned().unwrap_or_else(||{
        let hosts=snapshot.get("hosts").and_then(|x|x.as_array()).cloned().unwrap_or_default();
        let mut v=vec![];
        for a in &hosts{ for b in &hosts{ if a["id"]!=b["id"]{
            v.push(json!({"src_ip":a["ip"],"dst_ip":b["ip"],"proto":"tcp","dport":443,
                "src_vlan":a.get("vlan"),"label":format!("{}->{}",a["id"].as_str().unwrap_or(""),b["id"].as_str().unwrap_or(""))}));
        } } }
        v }), json!({"generated":null,"origin":"declared/default host pairs"})) };
    // M5 work bounds (§9.1): canonical selection, complete-with-Not-evaluated
    // on flow/node/operation overflow; no Safe from truncated relevant work.
    let mut flows=flows;
    let input_flows=flows.len();
    let interface_count=snapshot.get("devices").and_then(|x|x.as_array())
        .map(|ds|ds.iter().map(|d|d.get("interfaces").and_then(|x|x.as_array()).map(|a|a.len()).unwrap_or(0)).sum::<usize>())
        .unwrap_or(0);
    let link_count=snapshot.get("topology_evidence").and_then(|x|x.as_array()).map(|a|a.len()).unwrap_or(0);
    let host_count=snapshot.get("hosts").and_then(|x|x.as_array()).map(|a|a.len()).unwrap_or(0);
    let bound=crate::m5::evaluate_work_bounds(device_count,interface_count,link_count,host_count,input_flows);
    let work_bounds=crate::m5::work_bounds_report(device_count,interface_count,link_count,host_count,input_flows,&bound);
    if bound.truncated{
        flows.sort_by_key(|f|format!("{}|{}",f.get("label").and_then(|x|x.as_str()).unwrap_or(""),canonical_json(f)));
    }
    flows.truncate(bound.evaluated_flows);
    let base_devs=load_devices(snapshot);
    let cone=change_cone(&base_devs,snapshot,&edits);
    let base=compute(&base_devs,snapshot,lab_scope);
    let links=topology(snapshot);
    let base_owners=ip_owner_index(&base_devs);
    let base_flows:Vec<Value>=flows.iter().map(|f|walk_flow_indexed(&base_devs,&base,snapshot,f,&links,&base_owners)).collect();
    let mut after_devs=load_devices(snapshot);
    let notes=match apply_edits(&mut after_devs,&edits){
        Ok(n)=>n, Err(e)=>return json!({"status":"rejected","error":e,"note":"invalid structured edit refuses whole run (§5)"}) };
    let after=compute(&after_devs,snapshot,lab_scope);
    let after_owners=ip_owner_index(&after_devs);
    let after_flows:Vec<Value>=flows.iter().map(|f|walk_flow_indexed(&after_devs,&after,snapshot,f,&links,&after_owners)).collect();
    // reasons preserved end-to-end (P1-32): collect, never collapse
    let mut reasons:BTreeSet<String>=BTreeSet::new();
    for r in base.reasons.iter().chain(after.reasons.iter()){ reasons.insert(r.clone()); }
    for f in base_flows.iter().chain(after_flows.iter()){
        if let Some(rs)=f["reasons"].as_array(){ for r in rs{ if let Some(s)=r.as_str(){ reasons.insert(s.into()); } } } }
    for id in &cone{ if let Some(sd)=after_devs.get(id){
        for c in &sd.model.classified{ if c.class!="modelled"{ reasons.insert("unsupported-config".into()); } }
        if sd.model.dual_stack{ reasons.insert("ipv6-not-modelled".into()); }
        if sd.model.version.is_none(){ reasons.insert("vendor-profile-unresolved".into()); }
    } }
    // management (§6.9)
    let mgmt=snapshot.get("management").cloned().unwrap_or(json!(null));
    let mgmt_unknown=mgmt.get("sources").and_then(|x|x.as_array()).map(|a|a.is_empty()).unwrap_or(true);
    if mgmt_unknown{ reasons.insert("missing-observation".into()); }
    for r in &bound.reasons{ reasons.insert(r.clone()); }
    // blast radius lists (D5, no score)
    let mut devices_changed:Vec<String>=vec![];
    for id in devs_keys(&base_devs){
        if serde_json::to_string(&base.rib[&id]).unwrap_or_default()!=serde_json::to_string(&after.rib[&id]).unwrap_or_default()
            || base.oper[&id]!=after.oper[&id]{ devices_changed.push(id); }
    }
    let mut flows_changed=vec![]; let mut reachability_gained=vec![]; let mut broken=vec![];
    for (i,(b,a)) in base_flows.iter().zip(after_flows.iter()).enumerate(){
        if b["result"]!=a["result"]{
            flows_changed.push(json!({"index":i,"flow":flows[i],"before":b["result"],"after":a["result"]}));
            if b["result"]!="reachable"&&a["result"]=="reachable"{ reachability_gained.push(flows[i].clone()); }
            if b["result"]=="reachable"&&a["result"]=="blocked"{ broken.push(flows[i].clone()); }
        }
    }
    let adj_key=|v:&Vec<Value>|->BTreeSet<String>{ v.iter().map(|a|format!("{}:{}:{}:{}",a["protocol"],a["a"],a["b"],a["state"])).collect() };
    let (ba,aa)=(adj_key(&base.adjacencies),adj_key(&after.adjacencies));
    let rib_key=|c:&Computed|->BTreeSet<String>{ c.rib.values().flatten().map(|r|format!("{} {} {}",r.device,r.source,r.prefix)).collect() };
    let (br,ar)=(rib_key(&base),rib_key(&after));
    // predicted outcome (calculation), then evidence gate (P0-24)
    let any_unknown_flow=after_flows.iter().any(|f|f["result"]=="unknown");
    let predicted=if !broken.is_empty(){"Will-break"}
        else if any_unknown_flow||!reasons.is_empty(){"Unknown"}
        else if !flows_changed.is_empty()||!reachability_gained.is_empty()||!devices_changed.is_empty(){"Warning"}
        else if request.get("scope_complete").and_then(|x|x.as_bool()).unwrap_or(false){"Safe"}
        else{"Safe-within-evaluated-scope"};
    let mut gate_reasons=reasons.clone();
    if !lab_scope{ gate_reasons.insert("evidence-status-unverified".into()); }
    let verdict=if predicted=="Unknown"{"Unknown"}
        else if !lab_scope{"Unknown"} // doc-derived decisive cells cannot earn Safe/Will-break
        else if !gate_reasons.is_empty(){"Unknown"}
        else{predicted};
    // M4 MST region mismatch in cone => Unknown
    let mst=crate::m4::mst_report(&after_devs,snapshot);
    if let Some(rs)=mst["reasons"].as_array(){ for r in rs{ if let Some(x)=r.as_str(){
        reasons.insert(x.into()); gate_reasons.insert(x.into()); } } }
    // M4 multi-edit attribution: each edit alone vs base, plus joint
    let mut attribution:Vec<Value>=vec![];
    if edits.len()>1{
        for (idx,e) in edits.iter().enumerate(){
            let mut solo=load_devices(snapshot);
            let solo_ok=apply_edits(&mut solo,std::slice::from_ref(e)).is_ok();
            let changed:Vec<Value>=if solo_ok{
                let sc=compute(&solo,snapshot,lab_scope);
                flows.iter().enumerate().filter_map(|(i,f)|{
                    let r=walk_flow_indexed(&solo,&sc,snapshot,f,&links,&ip_owner_index(&solo));
                    if r["result"]!=base_flows[i]["result"]{
                        Some(json!({"flow_index":i,"before":base_flows[i]["result"],"solo_after":r["result"]}))
                    } else { None } }).collect()
            } else { vec![] };
            attribution.push(json!({"edit_index":idx,"edit":e,"solo_applies":solo_ok,
                "flows_changed_alone":changed}));
        }
    }
    let protocol_depth=json!({
        "redistribution":after_devs.iter().map(|(id,sd)|json!({"device":id,"rules":sd.overlay.redistribute})).collect::<Vec<_>>(),
        "ospf_areas":after_devs.iter().map(|(id,sd)|json!({"device":id,"area_types":sd.overlay.ospf_area_types,
            "area_ranges":sd.overlay.ospf_area_ranges,"virtual_links":sd.overlay.ospf_virtual_links})).collect::<Vec<_>>(),
        "bgp_aggregates":after_devs.iter().map(|(id,sd)|json!({"device":id,"aggregates":sd.overlay.bgp_aggregates,
            "confed_as":sd.overlay.bgp_confed_as,"confed_peers":sd.overlay.bgp_confed_peers})).collect::<Vec<_>>(),
        "nat":after_devs.iter().map(|(id,sd)|json!({"device":id,"rules":sd.overlay.nat_rules})).collect::<Vec<_>>(),
        "mst":mst,
        "redundancy":"FHRP/MLAG/vPC/stack U in V1 (P0-13): presence => unsupported-redundancy Unknown, never modelled",
        "inheritance":"interface-range + Junos apply-groups (named) modelled M4; interface defaults/wildcard groups U"});
    let verdict=if !mst["reasons"].as_array().map(|a|a.is_empty()).unwrap_or(true){"Unknown"}else{verdict};
    let cone_set:BTreeSet<String>=cone.iter().cloned().collect();
    let evidence_chain=crate::m4::evidence_chain(lab_scope,&gate_reasons,&cone_set);
    let rrt=request.get("run_reference_time").and_then(|x|x.as_i64())
        .unwrap_or_else(||snapshot.get("export_timestamp").and_then(|x|x.as_i64()).unwrap_or(0));
    json!({
        "status":"complete","engine":ENGINE_VERSION,"profile_version":PROFILE_VERSION,
        "snapshot_id":snapshot.get("snapshot_id"),"run_reference_time":rrt,
        "edits":edits,"edit_notes":notes,"change_cone":cone.into_iter().collect::<Vec<_>>(),
        "predicted_outcome":predicted,"verdict":verdict,
        "verdict_note":"verdict evidence-gated: documentation-derived decisive cells => Unknown (P0-24); predicted_outcome is calculation only",
        "unknown_reasons":gate_reasons.into_iter().collect::<Vec<_>>(),
        "flows_before":base_flows,"flows_after":after_flows,
        "blast_radius":{
            "devices_changed":devices_changed,
            "flows_changed":flows_changed,
            "subnets_losing_gateway":[],
            "adjacencies_lost":ba.difference(&aa).cloned().collect::<Vec<_>>(),
            "adjacencies_gained":aa.difference(&ba).cloned().collect::<Vec<_>>(),
            "routes_withdrawn":br.difference(&ar).cloned().collect::<Vec<_>>(),
            "routes_added":ar.difference(&br).cloned().collect::<Vec<_>>(),
            "reachability_gained":reachability_gained},
        "broken_flows":broken,
        "rib_before":base.rib,"rib_after":after.rib,
        "adjacencies_before":base.adjacencies,"adjacencies_after":after.adjacencies,
        "bgp_decisions":after.bgp_decisions,
        "stp":stp_roots(&after_devs),"mst":protocol_depth["mst"].clone(),"lag":lag_state(&after_devs,&after),
        "protocol_depth":protocol_depth,"evidence_chain":evidence_chain,
        "edit_attribution":attribution,"flow_generation":flow_generation,"work_bounds":work_bounds,
        "management":{"declared":!mgmt_unknown,"result":if mgmt_unknown{"unknown"}else{"evaluated"},
            "note":"absent management source => Unknown, never no-lockout (§6.9)"},
        "not_evaluated":"in-scope header space outside declared/cone-derived flows (D4); Safe requires scope_complete + lab scope",
        "coverage_certificate":{"evaluated_flows":flows.len(),"not_evaluated_flows":input_flows-flows.len(),"truncated":bound.truncated,"scope_complete":request.get("scope_complete").unwrap_or(&json!(false))},
        "evidence":{"lab_verified_scope":lab_scope,"weakest_provenance":if lab_scope{"lab-verified"}else{"documentation-derived"},
            "pairing":"E11: fixture-tested alone may not decide"},
        "cache_key":verdict_cache_key(snapshot,&json!(edits),PROFILE_VERSION,if lab_scope{"lab1"}else{"doc1"}),
        "no_push_surface":true,"no_device_session":true})
}
fn devs_keys(m:&BTreeMap<String,SimDevice>)->Vec<String>{ m.keys().cloned().collect() }
