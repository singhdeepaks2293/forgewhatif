//! ForgeWhatIf M1: parser + model + baseline self-check.
//! Plan v2.5 §10.2 M1 floor. Fixture EOS/IOS-XE only. No device session,
//! no push surface, no Molecule contact. Unknown is never Safe.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const ENGINE_VERSION: &str = "forgewhatif-m5/0.5.0";
pub mod m2;
pub mod m3;
pub mod m4;
pub mod m5;
pub mod sample;
pub const IR_VERSION: &str = "ir/1";
pub const PROFILE_VERSION: &str = "vendor-profile/2-m5";
pub const SCHEMA: &str = "forgewhatif-snapshot/1";
/// Pre-rename working-name schema, accepted on import and normalised to SCHEMA.
pub const LEGACY_SCHEMA: &str = "forgesimulator-snapshot/1";
pub const REDACTED: &str = "<redacted>";
pub const MANY_MAC_THRESHOLD: usize = 8;
pub const RECURSION_MAX_DEPTH: usize = 16;
pub const MAX_DEVICES: usize = 500;

// ---------- evidence / provenance (plan §6.0, P0-22/24/25/26/27/28) ----------
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceStatus { Documented, FixtureTested, LabVerified, Unverified, Contradictory, NotApplicable }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance { DocumentationDerived, FixtureDerivedUnvalidated, InferredOrAssumed, LabVerified, NormativeStandard }
impl Provenance {
    pub fn rank(&self) -> u8 { match self { Provenance::LabVerified|Provenance::NormativeStandard=>3, Provenance::DocumentationDerived=>1, Provenance::FixtureDerivedUnvalidated=>1, Provenance::InferredOrAssumed=>0 } }
    pub fn weakest<'a>(items: impl IntoIterator<Item=&'a Provenance>) -> Option<Provenance> {
        items.into_iter().min_by_key(|p| p.rank()).cloned()
    }
}
/// E11 decisiveness pairing. Returns Some(reason) if decisive use is Unknown.
pub fn decisive_unknown(status:&EvidenceStatus, prov:&Provenance, applicability_decides:bool) -> Option<&'static str> {
    match status {
        EvidenceStatus::Contradictory => return Some("evidence-contradictory"),
        EvidenceStatus::Unverified => return Some("evidence-status-unverified"),
        EvidenceStatus::NotApplicable => return None,
        _ => {}
    }
    match (status, prov) {
        (EvidenceStatus::LabVerified, Provenance::LabVerified) => None,
        (EvidenceStatus::FixtureTested, Provenance::LabVerified) => None,
        (_, Provenance::NormativeStandard) => if applicability_decides { None } else { Some("evidence-status-unverified") },
        _ => Some("evidence-status-unverified"),
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Citation { pub title:String, pub publisher:String, pub date_or_version:String, pub anchor:String,
    pub claim:String, pub scope:String, pub state:String } // complete | unresolved-citation
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileCell {
    pub vendor:String, pub flavour:String, pub release:String, pub route_origin:String,
    pub processing_context:String, pub attribute:String,
    pub documented_value:String, pub verified_value:Option<String>,
    pub evidence_status:EvidenceStatus, pub provenance:Provenance, pub validated_scope:String,
    pub platform:String, pub mode:String, pub citation:Option<Citation>,
    pub applicable_conditions:String, pub unresolved_conditions:String,
    pub validity:String, // current|superseded|revoked
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolutionRecord {
    pub claims:Vec<String>, pub disposition:String, pub rationale:String, pub authority:String,
    pub reviewer:String, pub resolved_scope:String, pub complete:bool,
}
impl ResolutionRecord {
    pub fn decisive_in_scope(&self, scope:&str) -> bool {
        self.complete && !self.claims.is_empty() && self.resolved_scope==scope
            && matches!(self.disposition.as_str(),"errata"|"citation-scope-narrowing"|"verified-scope-split"|"adjudicated")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KnownInertEntry {
    pub vendor:String, pub version:String, pub feature:String, pub context:String,
    pub evidence_status:EvidenceStatus, pub provenance:Provenance, pub validated_scope:String,
    pub computation_scope:String, pub justification:String,
}
impl KnownInertEntry {
    /// P0-27 bar: lab-verified exact scope or airtight normative (provenance
    /// normative + lab applicability encoded as validated_scope non-empty).
    pub fn meets_bar(&self, vendor:&str, version:&str, computation:&str) -> bool {
        self.vendor==vendor && self.version==version && self.computation_scope==computation
            && decisive_unknown(&self.evidence_status,&self.provenance,true).is_none()
            && matches!(self.provenance, Provenance::LabVerified|Provenance::NormativeStandard)
    }
}
fn cell(v:&str,rel:&str,origin:&str,attr:&str,doc:&str,ver:Option<&str>,st:EvidenceStatus,prov:Provenance,cit:Option<Citation>,unres:&str)->ProfileCell{
    ProfileCell{vendor:v.into(),flavour:v.into(),release:rel.into(),route_origin:origin.into(),
    processing_context:"best-path".into(),attribute:attr.into(),documented_value:doc.into(),
    verified_value:ver.map(|s|s.into()),evidence_status:st,provenance:prov,validated_scope:String::new(),
    platform:"unspecified".into(),mode:"default".into(),citation:cit,
    applicable_conditions:"as cited".into(),unresolved_conditions:unres.into(),validity:"current".into()}
}
fn cit(title:&str,pub_:&str,date:&str,anchor:&str,claim:&str,scope:&str,state:&str)->Option<Citation>{
    Some(Citation{title:title.into(),publisher:pub_.into(),date_or_version:date.into(),anchor:anchor.into(),claim:claim.into(),scope:scope.into(),state:state.into()})
}
pub fn profile_cells() -> Vec<ProfileCell> {
    use EvidenceStatus::*; use Provenance::*;
    let mut v=vec![];
    // Route preference table §6.0 (documented-derived; never decisive alone)
    for (vendor,rows) in [("ios-xe",[("connected","0"),("static","1"),("ebgp","20"),("ospf","110"),("ibgp","200")]),
        ("eos",[("connected","0"),("static","1"),("ebgp","200"),("ospf","110"),("ibgp","200")]),
        ("junos",[("connected","0"),("static","5"),("ebgp","170"),("ospf","10"),("ibgp","170")]),
        ("fortios",[("connected","0"),("static","10"),("ebgp","20"),("ospf","110"),("ibgp","200")])] {
        for (src,val) in rows { let mut c=cell(vendor,"unspecified",src,"route-preference",val,None,Documented,DocumentationDerived,None,"release not pinned; M1 audit owed");
            c.processing_context="route-selection".into(); v.push(c); }
    }
    // EOS weight divergence P0-21: contradictory
    for origin in ["network","redistribute"] {
        v.push(cell("eos","4.36/4.37.x",origin,"bgp-weight","32768 locally-originated (Arista manual 4.37.x)",Some("0 effective (Batfish lab-validation #152, EOS 4.36)"),Contradictory,DocumentationDerived,
            cit("Arista EOS manual, BGP weight","Arista","4.37.x","vendor manual","neighbour weight first parameter; 32768 local / 0 received","EOS","complete"),
            "doc-vs-verified divergence unresolved; decisive => Unknown evidence-contradictory"));
    }
    v.push(cell("eos","4.36","aggregate","bgp-weight","32768",Some("32768 observed, open follow-up"),Documented,DocumentationDerived,None,"own origin cell; not evidence for other origins"));
    v.push(cell("eos","unspecified","received","bgp-weight","0",None,Documented,DocumentationDerived,None,"release pin owed"));
    // FortiOS weight P1-35
    let f97236=cit("Technical Tip: Use BGP Weight attribute to prefer default route received from neighbor over 'capability-default-originate' route","Fortinet Community","2015-04-22",
        "community.fortinet.com/fortigate-3/technical-tip-use-bgp-weight-attribute-to-prefer-default-route-received-from-neighbor-over-capability-default-originate-route-97236",
        "default weight 32768 locally originated, 0 received, weight first","FortiGate, no release range stated","complete");
    v.push(cell("fortios","unverified-per-release","local","bgp-weight","32768",None,Documented,DocumentationDerived,f97236.clone(),"release applicability unverified until M1 audit"));
    v.push(cell("fortios","unverified-per-release","received","bgp-weight","0",None,Documented,DocumentationDerived,f97236,"release applicability unverified"));
    v.push(cell("fortios","7.4.8/7.6.3+","redistribute","bgp-weight-comparison","parent-protocol AD compared instead of weight (fix 1085314, FTNT 216194; issue 1171689 fixed 7.4.9/7.6.4)",None,Documented,DocumentationDerived,
        cit("FTNT 216194","Fortinet","7.4.8/7.6.3","FTNT 216194","release-conditional weight-first","FortiOS redistributed routes","complete"),"known-issue releases"));
    let mut unres=cell("fortios","unspecified","local","bgp-weight-second-source","102401 (unretrieved)",None,Unverified,DocumentationDerived,
        cit("","","","","supports no claim","","unresolved-citation"),"complete-or-drop at M1 audit");
    unres.citation.as_mut().unwrap().state="unresolved-citation".into(); v.push(unres);
    // Junos weight absent: documented-absence claim without complete citation => unverified/U
    v.push(cell("junos","unspecified","any","bgp-weight","absent (no weight knob)",None,Unverified,DocumentationDerived,None,"documented-absence citation owed; matrix cell reclassified U until cited"));
    v.push(cell("ios-xe","unspecified","local","bgp-weight","32768 locally originated / 0 received (profile claim)",None,Documented,DocumentationDerived,None,"iosxe-no-knob-weight golden M2; lab verification owed"));
    v
}
pub fn capability_matrix() -> Vec<Value> {
    let rows:[(&str,[&str;4]);24]=[
    ("Interfaces/VLAN/trunk/SVI-IRB",["M1","M1","M2","M2 (zones)"]),
    ("Defaults/negation/round-trip",["M1","M1","M2","M2"]),
    ("apply-groups / iface-range / defaults-construct",["M4* (iface-range; defaults U)","M4* (iface-range; defaults U)","M4* (apply-groups subset)","—"]),
    ("Static/connected/local, recursion",["M1","M1","M2","M2"]),
    ("Redistribution (modelled subset)",["M4","M4","M4","U"]),
    ("OSPF adjacency/SPF/propagation",["M2","M2","M2","M2"]),
    ("OSPF stub/NSSA/virtual-link/area-range",["M4","M4","M4","U"]),
    ("BGP session/best-path/propagation/RR",["M2","M2","M2","M2"]),
    ("BGP default/effective-weight step, no knob",["M2*","M2","— (absent)","M2*"]),
    ("BGP configured weight knobs",["U (present)","M2","— (absent)","U (present)"]),
    ("BGP confederation/aggregate/as-set",["M4","M4","M4","U"]),
    ("ACL walk incl. ingress",["M2","M2","M2 (filters)","M2 (policy)"]),
    ("NAT order + return walk",["M4","M4","M4","M4"]),
    ("STP rapid-pvst/rstp pinned order",["M2","M2","M2","— (modes absent, documented)"]),
    ("MST regions/instances",["M4","M4","M4","— (absent, documented)"]),
    ("FortiOS single-CIST STP / stpforward",["n/a","n/a","n/a","U (present)"]),
    ("LAG/LACP transition rules",["M2","M2","M2","M2"]),
    ("FHRP HSRP/VRRP/GLBP",["U","U","U","U"]),
    ("MLAG/vPC/stack",["U","U","U","U"]),
    ("UTM/identity/schedule policy",["—","—","—","U"]),
    ("PBR / QoS-drop / uRPF / port-security",["U","U","U","U"]),
    ("Route-map beyond modelled subset",["U","U","U (policy)","U"]),
    ("Management model/self-lockout",["M2","M2","M2","M2"]),
    ("IPv6",["U (non-goal)","U","U","U"])];
    rows.iter().map(|(f,c)|{
        // — cells without complete documented-absence citation reclassify U/unverified (P1-33)
        let adj:Vec<String>=c.iter().map(|x| if x.starts_with('—') { format!("{} [reclassified U/unverified: documented-absence citation owed]",x)} else {x.to_string()}).collect();
        json!({"feature":f,"eos":adj[0],"ios-xe":adj[1],"junos":adj[2],"fortios":adj[3]})
    }).collect()
}
pub fn known_inert_allowlist() -> Vec<KnownInertEntry> { vec![] } // justification-only entries reclassified U (P0-27)
pub fn divergence_gaps() -> Vec<Value> { vec![
    json!({"name":"junos-divergence","status":"modelled-m2","detail":"Junos parser M2; preference 5/170, IRB, currently-active seed, no weight knob"}),
    json!({"name":"fortios-divergence","status":"modelled-m2","detail":"FortiOS parser M2; zones/policy, distance static 10, weight per-origin, single-CIST STP U"}),
    json!({"name":"eos-weight-divergence","status":"named-failing-gap-when-modelled","detail":"configured knob flips best path: M2+; M1 cell contradictory"}),
    json!({"name":"fortios-weight-divergence","status":"named-failing-gap-when-modelled","detail":"configured knob flips best path: M2+; release-conditional comparison"}),
]}

// ---------- redaction (field-scoped, §2.1) ----------
pub fn redact_config(text:&str)->(String,usize){
    let mut n=0; let mut out=Vec::new();
    for line in text.lines() {
        let t=line.trim();
        let low=t.to_lowercase();
        let mut redacted:Option<String>=None;
        // OSPF message-digest-key <id> md5 <material>: keep id
        if low.contains("message-digest-key") {
            let parts:Vec<&str>=t.split_whitespace().collect();
            if let Some(pos)=parts.iter().position(|p|p.eq_ignore_ascii_case("md5")) {
                if pos+1<parts.len() && parts[pos+1]!=REDACTED {
                    redacted=Some(format!("{}{} {}", &line[..line.len()-t.len()], parts[..=pos].join(" "), REDACTED));
                }
            }
        }
        if redacted.is_none() {
            for kw in ["password","secret","community","pre-shared-key","psk","key-string","authentication-key","md5"] {
                if let Some(idx)=low.find(kw) {
                    // keep type tag 0/5/7/8/9 after password/secret
                    let rest=&t[idx+kw.len()..];
                    let toks:Vec<&str>=rest.split_whitespace().collect();
                    if toks.is_empty() { break; }
                    let keep = if matches!(toks[0],"0"|"5"|"7"|"8"|"9") {1} else {0};
                    if toks.len()>keep && toks[keep]!=REDACTED {
                        let prefix=&line[..line.len()-t.len()+idx+kw.len()];
                        let kept=if keep==1 {format!(" {}",toks[0])} else {String::new()};
                        redacted=Some(format!("{}{} {}",prefix,kept,REDACTED));
                    }
                    break;
                }
            }
        }
        match redacted { Some(r)=>{n+=1;out.push(r);} None=>out.push(line.to_string()) }
    }
    (out.join("\n"),n)
}
pub fn contains_unredacted_secret(text:&str)->bool{ redact_config(text).1>0 }
/// Markers satisfy no comparison.
pub fn marker_eq(a:&str,b:&str)->bool{ a!=REDACTED && b!=REDACTED && a==b }

// ---------- IP helpers ----------
pub fn parse_ipv4(s:&str)->Option<u32>{ let p:Vec<&str>=s.split('.').collect(); if p.len()!=4{return None;}
    let mut v=0u32; for x in p{ v=(v<<8)|x.parse::<u32>().ok().filter(|n|*n<=255)?; } Some(v) }
pub fn fmt_ipv4(v:u32)->String{ format!("{}.{}.{}.{}",v>>24,(v>>16)&255,(v>>8)&255,v&255) }
pub fn mask_len(m:u32)->u32{ m.count_ones() }
pub fn prefix_of(ip:u32,len:u32)->u32{ if len==0{0}else{ip & (u32::MAX << (32-len))} }
pub fn parse_prefix(s:&str)->Option<(u32,u32)>{
    if let Some((a,l))=s.split_once('/') { Some((prefix_of(parse_ipv4(a)?,l.parse().ok()?),l.parse().ok()?)) }
    else { Some((parse_ipv4(s)?,32)) }
}
pub fn fmt_prefix(p:(u32,u32))->String{ format!("{}/{}",fmt_ipv4(p.0),p.1) }
pub fn in_prefix(ip:u32,p:(u32,u32))->bool{ prefix_of(ip,p.1)==p.0 }

// ---------- IR ----------
#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct Iface { pub name:String, pub aliases:Vec<String>, pub admin_up:bool, pub admin_provenance:String,
    pub mode:String, // routed|access|trunk|svi|unknown
    pub access_vlan:Option<u32>, pub trunk_allowed:Option<Vec<u32>>, // None=all
    pub native_vlan:u32, pub addresses:Vec<(String,u32,bool)>, // ip,len,secondary
    pub mtu:Option<u32>, pub vrf:String, pub ipv6:bool, pub line_ref:usize }
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct StaticRoute { pub vrf:String, pub prefix:String, pub next_hop:Option<String>,
    pub egress:Option<String>, pub preference:u32, pub provenance:String, pub line_ref:usize }
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct ClassifiedLine { pub line:usize, pub text:String, pub class:String, pub reason:String }
#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct DeviceModel { pub id:String, pub hostname:String, pub vendor:String, pub version:Option<String>,
    pub interfaces:BTreeMap<String,Iface>, pub vlans:BTreeSet<u32>, pub statics:Vec<StaticRoute>,
    pub classified:Vec<ClassifiedLine>, pub local_users:Vec<String>, pub dual_stack:bool,
    pub parse_failed:bool, pub redacted_config:String, pub redactions:usize }
pub fn canonical_iface(name:&str)->String{
    let n=name.trim();
    for (short,long) in [("GigabitEthernet","GigabitEthernet"),("Gi","GigabitEthernet"),("TenGigabitEthernet","TenGigabitEthernet"),("Te","TenGigabitEthernet"),
        ("Ethernet","Ethernet"),("Et","Ethernet"),("Vlan","Vlan"),("Vl","Vlan"),("Loopback","Loopback"),("Lo","Loopback"),
        ("Port-Channel","Port-Channel"),("Po","Port-Channel"),("Management","Management"),("Ma","Management"),("FastEthernet","FastEthernet"),("Fa","FastEthernet")] {
        if let Some(rest)=n.strip_prefix(short) {
            if rest.chars().next().map(|c|c.is_ascii_digit()).unwrap_or(false) { return format!("{}{}",long,rest); }
        }
    }
    n.to_string()
}
fn parse_vlan_list(s:&str)->Vec<u32>{ let mut v=vec![];
    for part in s.split(','){ let part=part.trim();
        if let Some((a,b))=part.split_once('-'){ if let (Ok(a),Ok(b))=(a.parse::<u32>(),b.parse::<u32>()){ v.extend(a..=b); } }
        else if let Ok(x)=part.parse::<u32>(){ v.push(x); } }
    v.sort(); v.dedup(); v }
const UNSUPPORTED_TOP:&[&str]=&["router eigrp","router isis",
 "policy-map","class-map","aaa","snmp-server","logging","ntp","line ",
 "ip dhcp","mpls","evpn","vrf definition","ip vrf","key chain","crypto","tunnel","ip sla","track "];
pub fn parse_device(id:&str,vendor:&str,version:Option<String>,config:&str)->DeviceModel{
    let (redacted,redactions)=redact_config(config);
    let mut d=DeviceModel{id:id.into(),vendor:vendor.into(),version:version.clone(),redacted_config:redacted.clone(),redactions,..Default::default()};
    if matches!(vendor,"junos"|"fortios") { return crate::m2::parse_vendor_device(id,vendor,version.clone(),config); }
    if !matches!(vendor,"eos"|"ios-xe") {
        d.parse_failed=false;
        d.classified.push(ClassifiedLine{line:0,text:format!("vendor {} parser not modelled",vendor),class:"unsupported".into(),reason:"vendor not in V1 matrix".into()});
        return d;
    }
    let mut cur:Vec<String>=vec![]; let mut in_unsupported_block=false; let mut in_vlan_block:Option<u32>=None;
    for (i,raw) in redacted.lines().enumerate(){
        let line_no=i+1; let t=raw.trim(); let low=t.to_lowercase();
        if t.is_empty()||t=="!" { continue; }
        let indented=raw.starts_with(' ')||raw.starts_with('\t');
        if !indented {
            in_unsupported_block=false; in_vlan_block=None;
            if let Some(rest)=t.strip_prefix("hostname ") { d.hostname=rest.trim().into(); cur.clear();
                d.classified.push(cl(line_no,t,"modelled","hostname")); continue; }
            if low.contains("interface defaults") {
                in_unsupported_block=true; cur.clear();
                d.classified.push(cl(line_no,t,"unsupported","interface defaults construct U (M4* subset excludes defaults)")); continue;
            }
            if low.starts_with("interface range ") {
                // M4 inheritance subset: Ethernet1-3 / Gi0/1-3 / comma list; subcommands apply to all members
                let spec=t[16..].trim(); let mut members:Vec<String>=vec![];
                for part in spec.split(','){ let part=part.trim();
                    if let Some(dash)=part.rfind('-'){
                        let (base,end)=(&part[..dash],&part[dash+1..]);
                        let split=base.rfind(|c:char|c.is_ascii_digit()).map(|i|{
                            let mut j=i; while j>0 && base.as_bytes()[j-1].is_ascii_digit(){j-=1;} j}).unwrap_or(base.len());
                        if let (Ok(a),Ok(b))=(base[split..].parse::<u32>(),end.parse::<u32>()){
                            if b>=a && b-a<=64{ for n in a..=b{ members.push(canonical_iface(&format!("{}{}",&base[..split],n))); } }
                        }
                    } else if !part.is_empty(){ members.push(canonical_iface(part)); }
                }
                if members.is_empty(){ in_unsupported_block=true; cur.clear();
                    d.classified.push(cl(line_no,t,"unsupported","interface range unparseable: fail-closed")); continue; }
                for name in &members{
                    d.interfaces.entry(name.clone()).or_insert(Iface{name:name.clone(),aliases:vec![name.clone()],
                        admin_up:true,admin_provenance:"defaulted".into(),mode:"routed".into(),access_vlan:None,
                        trunk_allowed:None,native_vlan:1,addresses:vec![],mtu:None,vrf:"default".into(),ipv6:false,line_ref:line_no});
                }
                cur=members; d.classified.push(cl(line_no,t,"modelled","interface range expanded (M4 inheritance)")); continue;
            }
            if let Some(rest)=low.strip_prefix("interface ") {
                let name=canonical_iface(t[10..].trim());
                let _=rest;
                let mode=if name.starts_with("Vlan"){"svi"}else{"routed"};
                let vlan=if mode=="svi"{name[4..].parse::<u32>().ok()}else{None};
                if let Some(v)=vlan{d.vlans.insert(v);}
                d.interfaces.entry(name.clone()).or_insert(Iface{name:name.clone(),aliases:vec![t[10..].trim().into()],
                    admin_up:true,admin_provenance:"defaulted".into(),mode:mode.into(),access_vlan:vlan,
                    trunk_allowed:None,native_vlan:1,addresses:vec![],mtu:None,vrf:"default".into(),ipv6:false,line_ref:line_no});
                cur=vec![name]; d.classified.push(cl(line_no,t,"modelled","interface")); continue;
            }
            if let Some(rest)=low.strip_prefix("vlan ") {
                if let Ok(v)=rest.trim().parse::<u32>(){ d.vlans.insert(v); in_vlan_block=Some(v); cur.clear();
                    d.classified.push(cl(line_no,t,"modelled","vlan")); continue; }
            }
            if low.starts_with("ip route ")||low.starts_with("no ip route ") {
                let neg=low.starts_with("no ");
                let body=if neg{&t[3..]}else{t};
                let p:Vec<&str>=body.split_whitespace().collect();
                // ip route [vrf X] prefix mask next-hop|egress [pref]
                let mut idx=2; let mut vrf="default".to_string();
                if p.get(idx)==Some(&"vrf"){ vrf=p.get(idx+1).unwrap_or(&"default").to_string(); idx+=2; }
                if p.len()>=idx+3 {
                    if let (Some(net),Some(mask))=(parse_ipv4(p[idx]),parse_ipv4(p[idx+1])){
                        let pref=fmt_prefix((prefix_of(net,mask_len(mask)),mask_len(mask)));
                        let nh=p[idx+2];
                        let (next_hop,egress)=if parse_ipv4(nh).is_some(){(Some(nh.into()),None)}else{(None,Some(canonical_iface(nh)))};
                        let preference=p.get(idx+3).and_then(|x|x.parse::<u32>().ok()).unwrap_or(1);
                        if neg { d.statics.retain(|s|!(s.prefix==pref&&s.vrf==vrf)); }
                        else { d.statics.push(StaticRoute{vrf,prefix:pref,next_hop,egress,preference,provenance:"explicit".into(),line_ref:line_no}); }
                        d.classified.push(cl(line_no,t,"modelled","static route")); cur.clear(); continue;
                    }
                }
                d.classified.push(cl(line_no,t,"unparsed","static route malformed")); cur.clear(); continue;
            }
            if low.starts_with("username ") {
                let p:Vec<&str>=t.split_whitespace().collect();
                if p.len()>1{d.local_users.push(p[1].into());}
                d.classified.push(cl(line_no,t,"modelled","local user existence (secret redacted)")); cur.clear(); continue;
            }
            if low=="ip routing"||low=="no ip routing" { d.classified.push(cl(line_no,t,"modelled","ip routing flag")); cur.clear(); continue; }
            if low.starts_with("mlag")||low.starts_with("vpc ")||low.contains("peer-link")||low.starts_with("stack")||low.starts_with("switch virtual") {
                in_unsupported_block=true; cur.clear();
                d.classified.push(cl(line_no,t,"unsupported","MLAG/vPC/stack U in V1 (P0-13): cone Unknown")); continue;
            }
            if ["router ospf","router bgp","ip access-list","access-list","route-map","spanning-tree","ip nat"].iter().any(|k|low.starts_with(k)) {
                in_unsupported_block=false; cur.clear();
                d.classified.push(cl(line_no,t,"modelled","M2 protocol/policy block (overlay parser)")); continue;
            }
            if UNSUPPORTED_TOP.iter().any(|k|low.starts_with(k)) || low.contains("apply-groups") {
                in_unsupported_block=true; cur.clear();
                d.classified.push(cl(line_no,t,"unsupported","feature not modelled in M1 matrix / subtree fail-closed")); continue;
            }
            cur.clear(); in_unsupported_block=true;
            d.classified.push(cl(line_no,t,"unsupported","unrecognised top-level construct: fail-closed subtree"));
            continue;
        }
        // indented
        if in_unsupported_block { d.classified.push(cl(line_no,t,"unsupported","unsupported subtree")); continue; }
        if in_vlan_block.is_some() { d.classified.push(cl(line_no,t,"unsupported","vlan subcommand not modelled M1")); continue; }
        if cur.is_empty() { d.classified.push(cl(line_no,t,"modelled","M2 overlay subcommand")); continue; }
        // apply subcommand to every range member: loop by re-processing per member via closure-free repetition
        let members=cur.clone();
        for cname in &members {
        let iface=d.interfaces.get_mut(cname).unwrap();
        let mut modelled:Option<&str>=None;
        if low=="shutdown"{iface.admin_up=false;iface.admin_provenance="explicit".into();modelled=Some("admin down");}
        else if low=="no shutdown"{iface.admin_up=true;iface.admin_provenance="explicit".into();modelled=Some("admin up (negation)");}
        else if low=="switchport mode access"{iface.mode="access".into();modelled=Some("access mode");}
        else if low=="switchport mode trunk"{iface.mode="trunk".into();modelled=Some("trunk mode");}
        else if low=="no switchport"{iface.mode="routed".into();modelled=Some("routed (negation)");}
        else if let Some(r)=low.strip_prefix("switchport access vlan "){iface.access_vlan=r.trim().parse().ok();iface.mode="access".into();modelled=Some("access vlan");}
        else if low=="no switchport access vlan"{iface.access_vlan=Some(1);modelled=Some("access vlan default restored");}
        else if let Some(r)=low.strip_prefix("switchport trunk allowed vlan "){
            let r=r.trim();
            if r=="all"{iface.trunk_allowed=None;}
            else if let Some(add)=r.strip_prefix("add "){let mut cur2=iface.trunk_allowed.clone().unwrap_or_else(||(1..=4094).collect());cur2.extend(parse_vlan_list(add));cur2.sort();cur2.dedup();iface.trunk_allowed=Some(cur2);}
            else if let Some(rem)=r.strip_prefix("remove "){let rem=parse_vlan_list(rem);let cur2=iface.trunk_allowed.clone().unwrap_or_else(||(1..=4094).collect());iface.trunk_allowed=Some(cur2.into_iter().filter(|v|!rem.contains(v)).collect());}
            else {iface.trunk_allowed=Some(parse_vlan_list(r));}
            iface.mode="trunk".into();modelled=Some("trunk allowed");}
        else if low=="no switchport trunk allowed vlan"{iface.trunk_allowed=None;modelled=Some("trunk allowed default all restored");}
        else if let Some(r)=low.strip_prefix("switchport trunk native vlan "){iface.native_vlan=r.trim().parse().unwrap_or(1);modelled=Some("native vlan");}
        else if low=="no switchport trunk native vlan"{iface.native_vlan=1;modelled=Some("native default restored");}
        else if let Some(r)=t.strip_prefix("ip address "){
            let p:Vec<&str>=r.split_whitespace().collect();
            if p.len()>=2 { if let (Some(ip),Some(m))=(parse_ipv4(p[0]),parse_ipv4(p[1])){
                let sec=p.get(2).map(|x|*x=="secondary").unwrap_or(false);
                iface.addresses.push((fmt_ipv4(ip),mask_len(m),sec)); modelled=Some("ipv4 address"); } }
        }
        else if low=="no ip address"{iface.addresses.clear();modelled=Some("address removed");}
        else if let Some(r)=low.strip_prefix("mtu "){iface.mtu=r.trim().parse().ok();modelled=Some("mtu");}
        else if low.starts_with("vrf forwarding ")||low.starts_with("ip vrf forwarding "){
            iface.vrf=t.split_whitespace().last().unwrap_or("default").into();modelled=Some("vrf");}
        else if low.starts_with("ip access-group ")||low.starts_with("ip ospf ")||low.starts_with("channel-group ")
            ||low.starts_with("spanning-tree ")||low.starts_with("ip nat ")||low.starts_with("standby ")||low.starts_with("vrrp ")
            {modelled=Some("M2 interface overlay (acl/ospf/lag/stp/nat/fhrp-classified)");}
        else if low.starts_with("ipv6"){iface.ipv6=true;d.dual_stack=true;modelled=None;}
        if cname==&members[0] { match modelled { Some(r)=>d.classified.push(cl(line_no,t,"modelled",r)),
            None=>d.classified.push(cl(line_no,t,"unsupported","interface subcommand not modelled (fail-closed)")) } }
        } // range members
    }
    if d.hostname.is_empty(){d.hostname=id.into();}
    d
}
fn cl(line:usize,text:&str,class:&str,reason:&str)->ClassifiedLine{ClassifiedLine{line,text:text.into(),class:class.into(),reason:reason.into()}}

// ---------- snapshot import (§4) ----------
pub fn import_snapshot(v:&Value, strict:bool)->Result<Value,String>{
    let schema=v.get("schema").and_then(|x|x.as_str()).unwrap_or("");
    if schema!=SCHEMA && schema!=LEGACY_SCHEMA { return Err(format!("schema mismatch: expected {}, got '{}' (import refused)",SCHEMA,schema)); }
    let devices=v.get("devices").and_then(|x|x.as_array()).ok_or("missing devices[]")?;
    if devices.len()>MAX_DEVICES { return Err(format!("rejected: device count {} > max_devices {}",devices.len(),MAX_DEVICES)); }
    let mut out=v.clone(); out.as_object_mut().unwrap().insert("schema".into(),Value::String(SCHEMA.into())); let mut reports=vec![];
    for dev in out.get_mut("devices").unwrap().as_array_mut().unwrap(){
        let id=dev.get("id").and_then(|x|x.as_str()).unwrap_or("unknown").to_string();
        let vendor=dev.get("vendor").and_then(|x|x.as_str()).unwrap_or("unknown").to_string();
        let version=dev.get("version").and_then(|x|x.as_str()).map(|s|s.to_string());
        let config=dev.get("config").and_then(|x|x.as_str()).unwrap_or("").to_string();
        if strict && contains_unredacted_secret(&config){
            return Err(format!("import rejected: unredacted secret material in device {} (material not echoed)",id));
        }
        let model=parse_device(&id,&vendor,version,&config);
        // store ONLY redacted config
        dev.as_object_mut().unwrap().insert("config".into(),Value::String(model.redacted_config.clone()));
        let counts=class_counts(&model);
        reports.push(json!({"device":id,"vendor":vendor,"hostname":model.hostname,
            "classification":counts,"redactions":model.redactions,
            "incomplete": dev.get("config").is_none() || dev.get("interfaces").is_none(),
            "dual_stack":model.dual_stack,
            "unsupported_lines":model.classified.iter().filter(|c|c.class!="modelled").map(|c|json!({"line":c.line,"text":c.text,"class":c.class,"reason":c.reason})).collect::<Vec<_>>()}));
    }
    Ok(json!({"snapshot":out,"import_report":{"devices":reports,"schema":SCHEMA,
        "snapshot_id":v.get("snapshot_id"),"export_timestamp":v.get("export_timestamp")}}))
}
pub fn class_counts(d:&DeviceModel)->Value{
    let mut m=BTreeMap::new(); for c in &d.classified{*m.entry(c.class.clone()).or_insert(0)+=1;}
    let total=d.classified.len().max(1);
    json!({"counts":m,"coverage_pct_display_only": (100.0*(*m.get("modelled").unwrap_or(&0) as f64)/(total as f64))})
}
fn dev_model(dev:&Value)->DeviceModel{
    parse_device(dev.get("id").and_then(|x|x.as_str()).unwrap_or("unknown"),
        dev.get("vendor").and_then(|x|x.as_str()).unwrap_or("unknown"),
        dev.get("version").and_then(|x|x.as_str()).map(|s|s.to_string()),
        dev.get("config").and_then(|x|x.as_str()).unwrap_or(""))
}
fn obs_ifaces(dev:&Value)->BTreeMap<String,Value>{
    let mut m=BTreeMap::new();
    if let Some(a)=dev.get("interfaces").and_then(|x|x.as_array()){
        for i in a{ if let Some(n)=i.get("name").and_then(|x|x.as_str()){ m.insert(canonical_iface(n),i.clone()); } } }
    m
}
// ---------- baseline compute + self-check (§8.2) ----------
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq)]
pub struct ComputedRoute{pub device:String,pub vrf:String,pub prefix:String,pub source:String,
    pub preference:u32,pub next_hop:Option<String>,pub egress:Option<String>,pub active:bool,pub explanation:String}
pub fn predicted_oper(d:&DeviceModel,dev:&Value)->BTreeMap<String,String>{
    let obs=obs_ifaces(dev); let mut out=BTreeMap::new();
    // first pass non-SVI
    for (name,i) in &d.interfaces{
        if i.mode=="svi"{continue;}
        let s=if !i.admin_up{"down"}else{match obs.get(name).and_then(|o|o.get("oper")).and_then(|x|x.as_str()){
            Some("up")=>"up",Some("down")=>"down",_=>"unknown"}};
        out.insert(name.clone(),s.into());
    }
    for (name,i) in &d.interfaces{
        if i.mode!="svi"{continue;}
        let vlan=i.access_vlan.unwrap_or(0);
        let s=if !i.admin_up{"down"}else{
            let any_up=d.interfaces.values().any(|p|{
                out.get(&p.name).map(|x|x=="up").unwrap_or(false) && (
                    (p.mode=="access"&&p.access_vlan==Some(vlan)) ||
                    (p.mode=="trunk"&&p.trunk_allowed.as_ref().map(|a|a.contains(&vlan)).unwrap_or(true)))});
            if any_up{"up"}else if obs.get(name).and_then(|o|o.get("oper")).and_then(|x|x.as_str())==Some("down"){"down"}else{"unknown"}};
        out.insert(name.clone(),s.into());
    }
    out
}
pub fn baseline_routes(d:&DeviceModel,dev:&Value)->Vec<ComputedRoute>{
    let oper=predicted_oper(d,dev); let mut routes=vec![];
    for i in d.interfaces.values(){
        if oper.get(&i.name).map(|s|s!="up").unwrap_or(true){continue;}
        for (ip,len,_sec) in &i.addresses{
            let ipn=parse_ipv4(ip).unwrap();
            routes.push(ComputedRoute{device:d.id.clone(),vrf:i.vrf.clone(),prefix:fmt_prefix((prefix_of(ipn,*len),*len)),
                source:"connected".into(),preference:0,next_hop:None,egress:Some(i.name.clone()),active:true,
                explanation:format!("connected via {} predicted-oper up",i.name)});
            routes.push(ComputedRoute{device:d.id.clone(),vrf:i.vrf.clone(),prefix:fmt_prefix((ipn,32)),
                source:"local".into(),preference:0,next_hop:None,egress:Some(i.name.clone()),active:true,
                explanation:"local /32".into()});
        }
    }
    // statics with recursion over connected+statics
    for s in &d.statics{
        let (active,expl)=resolve_static(d,&oper,s,0,&mut BTreeSet::new());
        routes.push(ComputedRoute{device:d.id.clone(),vrf:s.vrf.clone(),prefix:s.prefix.clone(),source:"static".into(),
            preference:s.preference,next_hop:s.next_hop.clone(),egress:s.egress.clone(),active,explanation:expl});
    }
    routes.sort_by(|a,b|(&a.device,&a.vrf,&a.prefix,&a.source,&a.next_hop).cmp(&(&b.device,&b.vrf,&b.prefix,&b.source,&b.next_hop)));
    routes
}
fn resolve_static(d:&DeviceModel,oper:&BTreeMap<String,String>,s:&StaticRoute,depth:usize,seen:&mut BTreeSet<String>)->(bool,String){
    if depth>RECURSION_MAX_DEPTH{return (false,"recursion depth >16: inactive".into());}
    if !seen.insert(s.prefix.clone()){return (false,"recursion loop: inactive".into());}
    if let Some(eg)=&s.egress{
        return match oper.get(&canonical_iface(eg)).map(|x|x.as_str()){
            Some("up")=>(true,format!("egress {} up",eg)),Some("down")=>(false,format!("egress {} down",eg)),
            _=>(false,"egress oper unknown: inactive, missing-observation".into())};
    }
    let Some(nh)=&s.next_hop else {return (false,"no next-hop/egress".into())};
    let Some(nhn)=parse_ipv4(nh) else {return (false,"bad next-hop".into())};
    // connected?
    for i in d.interfaces.values(){
        if oper.get(&i.name).map(|x|x!="up").unwrap_or(true){continue;}
        for (ip,len,_) in &i.addresses{ if in_prefix(nhn,(prefix_of(parse_ipv4(ip).unwrap(),*len),*len)){
            return (true,format!("next-hop {} resolved via connected {}",nh,i.name)); } }
    }
    // recursive via another static (longest prefix, not default unless explicit: default static counts only if it is the resolver? plan: default no)
    let mut cands:Vec<&StaticRoute>=d.statics.iter().filter(|o|o.vrf==s.vrf&&o.prefix!=s.prefix)
        .filter(|o|parse_prefix(&o.prefix).map(|p|p.1>0&&in_prefix(nhn,p)).unwrap_or(false)).collect();
    cands.sort_by_key(|o|std::cmp::Reverse(parse_prefix(&o.prefix).unwrap().1));
    if let Some(o)=cands.first(){ let (a,e)=resolve_static(d,oper,o,depth+1,seen);
        return (a,format!("recursive via {}: {}",o.prefix,e)); }
    (false,format!("next-hop {} unresolvable: inactive",nh))
}
pub fn select_route<'a>(routes:&'a [ComputedRoute],vrf:&str,dst:&str)->Vec<&'a ComputedRoute>{
    let Some(dstn)=parse_ipv4(dst) else {return vec![]};
    let mut c:Vec<&ComputedRoute>=routes.iter().filter(|r|r.active&&r.vrf==vrf)
        .filter(|r|parse_prefix(&r.prefix).map(|p|in_prefix(dstn,p)).unwrap_or(false)).collect();
    c.sort_by(|a,b|{
        let la=parse_prefix(&a.prefix).unwrap().1; let lb=parse_prefix(&b.prefix).unwrap().1;
        lb.cmp(&la).then(a.preference.cmp(&b.preference))});
    if c.is_empty(){return c;}
    let best_len=parse_prefix(&c[0].prefix).unwrap().1; let best_pref=c[0].preference;
    c.into_iter().filter(|r|parse_prefix(&r.prefix).unwrap().1==best_len&&r.preference==best_pref).collect()
}
// topology confidence §2.3
pub fn topology(snapshot:&Value)->Vec<Value>{
    let mut links=vec![]; let ev=snapshot.get("topology_evidence").and_then(|x|x.as_array()).cloned().unwrap_or_default();
    // neighbour count per port
    let mut per_port:BTreeMap<String,usize>=BTreeMap::new();
    for e in &ev{ let k=format!("{}:{}",e.get("device").and_then(|x|x.as_str()).unwrap_or(""),canonical_iface(e.get("interface").and_then(|x|x.as_str()).unwrap_or("")));
        *per_port.entry(k).or_insert(0)+=1; }
    let mut seen=BTreeSet::new();
    let evidence_keys:BTreeSet<(String,String,String)>=ev.iter().map(|e|(
        e.get("device").and_then(|x|x.as_str()).unwrap_or("").to_string(),
        canonical_iface(e.get("interface").and_then(|x|x.as_str()).unwrap_or("")),
        e.get("neighbour_device").and_then(|x|x.as_str()).unwrap_or("").to_string())).collect();
    for e in &ev{
        let a=e.get("device").and_then(|x|x.as_str()).unwrap_or(""); let ai=canonical_iface(e.get("interface").and_then(|x|x.as_str()).unwrap_or(""));
        let b=e.get("neighbour_device").and_then(|x|x.as_str()).unwrap_or(""); let bi=canonical_iface(e.get("neighbour_interface").and_then(|x|x.as_str()).unwrap_or(""));
        let key=if format!("{}:{}",a,ai)<format!("{}:{}",b,bi){format!("{}:{}-{}:{}",a,ai,b,bi)}else{format!("{}:{}-{}:{}",b,bi,a,ai)};
        if !seen.insert(key.clone()){continue;}
        let mutual=evidence_keys.contains(&(b.to_string(),bi.clone(),a.to_string()));
        let many=e.get("mac_count").and_then(|x|x.as_u64()).unwrap_or(0) as usize>MANY_MAC_THRESHOLD;
        let multi=per_port.get(&format!("{}:{}",a,ai)).cloned().unwrap_or(0)>1;
        let conflict=e.get("conflict").and_then(|x|x.as_bool()).unwrap_or(false);
        let (conf,reason)=if conflict{("Conflict","evidence contradicts: both candidates kept")}
            else if multi||many{("Indirect",">1 neighbour or many MACs: uncollected L2 hop implied")}
            else if mutual{("Confirmed","mutual evidence, single neighbour per port")}
            else{("Inferred","single-sided evidence, never promoted")};
        links.push(json!({"a":a,"a_interface":ai,"b":b,"b_interface":bi,"confidence":conf,"reason":reason,
            "kind":e.get("kind").and_then(|x|x.as_str()).unwrap_or("physical")}));
    }
    links.sort_by(|x,y|x.to_string().cmp(&y.to_string())); links
}
pub fn check_snapshot(snapshot:&Value,run_reference_time:Option<i64>)->Value{
    let export_ts=snapshot.get("export_timestamp").and_then(|x|x.as_i64()).unwrap_or(0);
    let rrt=run_reference_time.unwrap_or(export_ts);
    let devices=snapshot.get("devices").and_then(|x|x.as_array()).cloned().unwrap_or_default();
    let mut gaps:Vec<Value>=vec![]; let mut reasons:BTreeSet<String>=BTreeSet::new();
    let mut dev_reports=vec![]; let mut all_routes=vec![];
    for dev in &devices{
        let d=dev_model(dev); let oper=predicted_oper(&d,dev); let routes=baseline_routes(&d,dev);
        all_routes.extend(routes.clone());
        // completeness / staleness
        let collected=dev.get("collected_at").and_then(|x|x.as_i64()).unwrap_or(export_ts);
        let age_h=(rrt-collected) as f64/3600.0;
        if age_h>24.0*7.0{reasons.insert("stale-dependency".into());
            gaps.push(json!({"device":d.id,"taxonomy":"observation-gap","fact":"staleness >7d","reason":"stale-dependency"}));}
        else if age_h>24.0{gaps.push(json!({"device":d.id,"taxonomy":"observation-gap","fact":"staleness Warning band >24h","reason":"stale-dependency-warning"}));}
        if d.dual_stack{reasons.insert("ipv6-not-modelled".into());
            gaps.push(json!({"device":d.id,"taxonomy":"model-gap","fact":"dual-stack IPv6 present","reason":"ipv6-not-modelled"}));}
        for c in &d.classified{ if c.class!="modelled"{
            reasons.insert(if c.class=="unparsed"{"unparsed-config".into()}else{"unsupported-config".into()});
            gaps.push(json!({"device":d.id,"taxonomy":"model-gap","fact":format!("line {} {}",c.line,c.text),"reason":"unsupported-config","detail":c.reason}));
        }}
        if d.version.is_none(){
            reasons.insert("vendor-profile-unresolved".into());
            gaps.push(json!({"device":d.id,"taxonomy":"observation-gap","fact":"unknown vendor version","reason":"vendor-profile-unresolved"}));
        }
        // self-check vs observed RIB
        let observed=dev.get("routes").and_then(|x|x.as_array());
        match observed{
            None=>{reasons.insert("self-check-gap".into());
                gaps.push(json!({"device":d.id,"taxonomy":"self-check-unavailable","fact":"observed route table missing","reason":"self-check-gap"}));}
            Some(obs)=>{
                let mut obs_set:BTreeSet<String>=BTreeSet::new();
                for o in obs{
                    let src=o.get("source").and_then(|x|x.as_str()).unwrap_or("");
                    let pref=o.get("prefix").and_then(|x|x.as_str()).unwrap_or("");
                    let table=o.get("table").and_then(|x|x.as_str()).unwrap_or("rib");
                    if table!="rib"{continue;}
                    if !matches!(src,"connected"|"local"|"static"){
                        gaps.push(json!({"device":d.id,"taxonomy":"out-of-scope-observed","fact":format!("{} {}",src,pref),"reason":"dynamic protocol not computed M1"}));
                        continue;
                    }
                    obs_set.insert(format!("{} {}",src,pref));
                }
                let mut comp_set:BTreeSet<String>=BTreeSet::new();
                for r in routes.iter().filter(|r|r.active){comp_set.insert(format!("{} {}",r.source,r.prefix));}
                for x in comp_set.difference(&obs_set){reasons.insert("self-check-gap".into());
                    gaps.push(json!({"device":d.id,"taxonomy":"model-gap","fact":format!("computed {} not observed",x),"reason":"self-check-gap"}));}
                for x in obs_set.difference(&comp_set){reasons.insert("self-check-gap".into());
                    gaps.push(json!({"device":d.id,"taxonomy":"model-gap","fact":format!("observed {} not computed (seed-echo would hide this)",x),"reason":"self-check-gap"}));}
            }
        }
        // missing observation for oper
        for (name,s) in &oper{ if s=="unknown"{reasons.insert("missing-observation".into());
            gaps.push(json!({"device":d.id,"taxonomy":"observation-gap","fact":format!("interface {} oper unknown",name),"reason":"missing-observation"}));}}
        dev_reports.push(json!({"device":d.id,"hostname":d.hostname,"vendor":d.vendor,"version":d.version,
            "classification":class_counts(&d),"predicted_oper":oper,
            "interfaces":d.interfaces.values().collect::<Vec<_>>(),
            "completeness":{"config":dev.get("config").is_some(),"interfaces":dev.get("interfaces").is_some(),
              "routes":dev.get("routes").is_some(),"neighbours":dev.get("neighbours").is_some(),
              "arp":dev.get("arp").is_some(),"mac":dev.get("mac").is_some()},
            "age_hours":age_h}));
    }
    let links=topology(snapshot);
    for l in &links{ match l.get("confidence").and_then(|x|x.as_str()){
        Some("Indirect")=>{reasons.insert("indirect-topology".into());
            gaps.push(json!({"taxonomy":"observation-gap","fact":l,"reason":"indirect-topology"}));}
        Some("Inferred")=>{reasons.insert("inferred-topology-unaccepted".into());}
        Some("Conflict")=>{reasons.insert("indirect-topology".into());
            gaps.push(json!({"taxonomy":"observation-gap","fact":l,"reason":"indirect-topology"}));}
        _=>{}}}
    // Evidence gating: M1 decisive cells documentation-derived => Unknown, never Safe
    reasons.insert("evidence-status-unverified".into());
    let verdict="Unknown";
    let mut report=json!({
        "engine":ENGINE_VERSION,"ir_version":IR_VERSION,"profile_version":PROFILE_VERSION,
        "snapshot_id":snapshot.get("snapshot_id"),"run_reference_time":rrt,
        "verdict":verdict,"verdict_note":"M1 baseline only; decisive profile cells documentation-derived, evidence gate blocks Safe/Will-break (P0-24)",
        "unknown_reasons":reasons.into_iter().collect::<Vec<_>>(),
        "gaps":gaps,"devices":dev_reports,"computed_routes":all_routes,"links":links,
        "capability_matrix":capability_matrix(),"divergence_gaps":divergence_gaps(),
        "known_inert_allowlist":known_inert_allowlist(),
        "evidence_cells_consumed":profile_cells().iter().filter(|c|matches!(c.vendor.as_str(),"eos"|"ios-xe")).collect::<Vec<_>>(),
        "registries":{"known-inert":"1","assumption":"1","unknown-reason":"1","normalization":"1","tolerance":"1","engine-limits":"1","topology-confidence":"1"},
        "limits":{"max_devices":MAX_DEVICES,"max_flows":5000,"max_graph_nodes":50000,"max_operations":2000000,"recursion_max_depth":RECURSION_MAX_DEPTH,"propagation_max_iterations":64,"many_mac_threshold":MANY_MAC_THRESHOLD},
        "no_push_surface":true,"no_device_session":true});
    let key=determinism_key(snapshot,rrt);
    report.as_object_mut().unwrap().insert("determinism_key".into(),Value::String(key));
    report
}
pub fn canonical_json(v:&Value)->String{
    match v{ Value::Object(m)=>{let mut keys:Vec<&String>=m.keys().collect();keys.sort();
        format!("{{{}}}",keys.iter().map(|k|format!("{:?}:{}",k,canonical_json(&m[*k]))).collect::<Vec<_>>().join(","))}
        Value::Array(a)=>format!("[{}]",a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        _=>v.to_string() }
}
pub fn fnv_hash(s:&str)->String{ // deterministic content hash (not cryptographic; labelled)
    let mut h1:u64=0xcbf29ce484222325; let mut h2:u64=0x84222325cbf29ce4;
    for b in s.bytes(){h1^=b as u64;h1=h1.wrapping_mul(0x100000001b3);h2^=(b as u64).rotate_left(17);h2=h2.wrapping_mul(0x100000001b3);}
    format!("fnv1a128:{:016x}{:016x}",h1,h2)
}
pub fn determinism_key(snapshot:&Value,rrt:i64)->String{
    fnv_hash(&format!("{}|{}|{}|{}|{}|registries:known-inert1,assumption1,unknown1,normalization1,tolerance1,limits1,topology1",
        canonical_json(snapshot),rrt,ENGINE_VERSION,IR_VERSION,PROFILE_VERSION))
}
pub fn openapi()->Value{
    let mut v=m3::openapi_m3();
    if let Some(paths)=v.get_mut("paths").and_then(|x|x.as_object_mut()){
        paths.insert("/api/v1/oracle".into(), json!({"get":{"summary":"M5 oracle corpus metadata; consistency-only, fixture-labelled"}}));
        paths.insert("/api/v1/oracle/run".into(), json!({"post":{"summary":"Run fixture oracle corpus; operator+; no device session"}}));
        paths.insert("/api/v1/scale".into(), json!({"post":{"summary":"Run deterministic fixture scale/soak within work bounds; operator+"}}));
    }
    v
}
