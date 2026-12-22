use forgesimulator::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;

fn read_json(path:&str)->Value{
    let s=std::fs::read_to_string(path).unwrap_or_else(|e|{eprintln!("read {}: {}",path,e);std::process::exit(2)});
    serde_json::from_str(&s).unwrap_or_else(|e|{eprintln!("json {}: {}",path,e);std::process::exit(2)})
}
fn main(){
    let args:Vec<String>=std::env::args().collect();
    match args.get(1).map(|s|s.as_str()){
        Some("import")=>{
            let strict=args.iter().any(|a|a=="--strict");
            let v=read_json(&args[2]);
            match import_snapshot(&v,strict){
                Ok(r)=>{
                    // store redacted only
                    let id=r["snapshot"]["snapshot_id"].as_str().unwrap_or("snapshot").to_string();
                    let dir=args.iter().position(|a|a=="--store").and_then(|i|args.get(i+1).cloned())
                        .unwrap_or_else(||"forgesimulator-store".into());
                    std::fs::create_dir_all(&dir).ok();
                    std::fs::write(format!("{}/{}.json",dir,id),serde_json::to_string_pretty(&r["snapshot"]).unwrap()).ok();
                    println!("{}",serde_json::to_string_pretty(&r["import_report"]).unwrap());
                }
                Err(e)=>{eprintln!("{}",e);std::process::exit(1);}
            }
        }
        Some("check")=>{
            let v=read_json(&args[2]);
            let imp=import_snapshot(&v,false).unwrap_or_else(|e|{eprintln!("{}",e);std::process::exit(1)});
            let rrt=args.iter().position(|a|a=="--run-reference-time").and_then(|i|args.get(i+1)).and_then(|s|s.parse::<i64>().ok());
            println!("{}",serde_json::to_string_pretty(&check_snapshot(&imp["snapshot"],rrt)).unwrap());
        }
        Some("simulate")=>{
            let v=read_json(&args[2]);
            let req=if args.get(3).map(|a|a=="--preset").unwrap_or(false){
                json!({"preset":args.get(4),"lab_verified_scope":args.iter().any(|a|a=="--lab-scope")})
            } else { read_json(&args[3]) };
            let imp=import_snapshot(&v,false).unwrap_or_else(|e|{eprintln!("{}",e);std::process::exit(1)});
            let out=m2::simulate(&imp["snapshot"],&req);
            println!("{}",serde_json::to_string_pretty(&out).unwrap());
            if out["status"]=="rejected"{ std::process::exit(1); }
        }
        Some("profile")=>{
            println!("{}",serde_json::to_string_pretty(&json!({"capability_matrix":capability_matrix(),
                "profile_cells":profile_cells(),"known_inert_allowlist":known_inert_allowlist(),
                "divergence_gaps":divergence_gaps(),"profile_version":PROFILE_VERSION})).unwrap());
        }
        Some("serve")=>{
            let no_ui=args.iter().any(|a|a=="--no-ui");
            let port:u16=args.iter().position(|a|a=="--port").and_then(|i|args.get(i+1)).and_then(|s|s.parse().ok()).unwrap_or(8645);
            serve(port,no_ui);
        }
        _=>{eprintln!("ForgeSimulator M2 (local only, no push, no device session)\nusage:\n  forgesimulator import <snapshot.json> [--strict] [--store dir]\n  forgesimulator check <snapshot.json> [--run-reference-time <unix>]\n  forgesimulator simulate <snapshot.json> <request.json>|--preset <name> [--lab-scope]\n  forgesimulator profile\n  forgesimulator serve [--no-ui] [--port 8645]");
            std::process::exit(2);}
    }
}
fn serve(port:u16,no_ui:bool){
    let listener=TcpListener::bind(("127.0.0.1",port)).unwrap_or_else(|e|{eprintln!("bind {}: {}",port,e);std::process::exit(1)});
    println!("forgesimulator serve{} http://127.0.0.1:{}",if no_ui{" --no-ui"}else{""},port);
    for stream in listener.incoming(){
        let Ok(mut s)=stream else{continue};
        let mut buf=Vec::new(); let mut chunk=[0u8;8192];
        loop { let n=s.read(&mut chunk).unwrap_or(0); if n==0{break;} buf.extend_from_slice(&chunk[..n]);
            let text=String::from_utf8_lossy(&buf).to_string();
            if let Some(pos)=text.find("\r\n\r\n") {
                let clen=text[..pos].lines().find_map(|l|l.to_lowercase().strip_prefix("content-length:").map(|v|v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                if buf.len()>=pos+4+clen {break;}
            } }
        let req=String::from_utf8_lossy(&buf).to_string();
        let first=req.lines().next().unwrap_or("").to_string();
        let body=req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        let (code,ctype,payload)=route(&first,&body,no_ui);
        let resp=format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",code,ctype,payload.len(),payload);
        let _=s.write_all(resp.as_bytes());
    }
}
fn route(first:&str,body:&str,no_ui:bool)->(&'static str,&'static str,String){
    let parts:Vec<&str>=first.split_whitespace().collect();
    let (method,path)=(parts.get(0).cloned().unwrap_or(""),parts.get(1).cloned().unwrap_or(""));
    match (method,path){
        ("GET","/health")=>("200 OK","application/json",json!({"status":"ok","engine":ENGINE_VERSION,"no_ui":no_ui}).to_string()),
        ("GET","/openapi.json")=>("200 OK","application/json",openapi().to_string()),
        ("GET","/api/v1/profile")=>("200 OK","application/json",json!({"capability_matrix":capability_matrix(),"profile_cells":profile_cells()}).to_string()),
        ("POST","/api/v1/simulate")=>{
            let v:Value=match serde_json::from_str(body){Ok(v)=>v,Err(e)=>return ("400 Bad Request","application/json",json!({"error":e.to_string()}).to_string())};
            let snap=v.get("snapshot").cloned().unwrap_or(v.clone());
            match import_snapshot(&snap,false){
                Ok(r)=>{let out=m2::simulate(&r["snapshot"],&v);
                    (if out["status"]=="rejected"{"400 Bad Request"}else{"200 OK"},"application/json",out.to_string())}
                Err(e)=>("400 Bad Request","application/json",json!({"error":e,"status":"rejected"}).to_string())}
        }
        ("POST","/api/v1/check")|("POST","/api/v1/import")=>{
            let v:Value=match serde_json::from_str(body){Ok(v)=>v,Err(e)=>return ("400 Bad Request","application/json",json!({"error":e.to_string()}).to_string())};
            match import_snapshot(&v,false){
                Ok(r)=>{let out=if path.ends_with("check"){check_snapshot(&r["snapshot"],None)}else{r["import_report"].clone()};
                    ("200 OK","application/json",out.to_string())}
                Err(e)=>("400 Bad Request","application/json",json!({"error":e,"status":"rejected"}).to_string())}
        }
        ("GET","/") if !no_ui=>("200 OK","text/html","<!doctype html><title>ForgeSimulator M2</title><h1>ForgeSimulator M2</h1><p>Calculation + five presets, four vendors. Fixture. Unknown is never Safe. No push. No device session.</p><p><a href=/api/v1/profile>Capability matrix + evidence cells</a> · <a href=/openapi.json>OpenAPI</a> · <a href=/health>Health</a></p><p>POST /api/v1/simulate; GUI Simulate tab is M3.</p>".into()),
        ("GET","/")=>("404 Not Found","application/json",json!({"error":"no-ui mode"}).to_string()),
        _=>("404 Not Found","application/json",json!({"error":"not found","note":"no push/device route exists"}).to_string()),
    }
}
