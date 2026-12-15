//! Optional local SOCKS5 UDP control channel. Payloads travel directly between
//! sing-box and the remote relay. No CONNECT or BIND requests are accepted.
use super::*;
use std::{collections::BTreeMap, sync::{Arc,LazyLock,Mutex}};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream},task::{JoinHandle,JoinSet},time::timeout};
use subtle::ConstantTimeEq;

static ACTIVE: LazyLock<Mutex<BTreeMap<u64,JoinHandle<()>>>> =
    LazyLock::new(||Mutex::new(BTreeMap::new()));
pub fn stop(n:u64) {
    if let Some(task)=ACTIVE.lock().unwrap().remove(&n){task.abort()}
}
pub fn enabled(e:&Value)->bool {e["kind"]=="socks5" && e["udp_peer"]==true}

pub fn setup(n:u64, cfg:&mut Value, restore:bool)->Result<()> {
    let upstream=cfg["outbounds"][0].clone();
    let (port,token)=if restore {
        let local=&cfg["outbounds"][1];
        ensure!(local["tag"]=="udp-control","缺少 UDP 控制配置");
        (local["server_port"].as_u64().context("缺少端口")? as u16,engine::field(local,"password")?.to_owned())
    }else{(0,hex::encode(rand::random::<[u8;32]>()))};
    let l=std::net::TcpListener::bind(("127.0.0.1",port))?;
    l.set_nonblocking(true)?;
    let port=l.local_addr()?.port();
    if !restore {
        cfg["route"]["auto_detect_interface"]=json!(false);
        cfg["route"]["rules"]=json!([{"network":"udp","action":"route","outbound":"udp-control"}]);
        cfg["outbounds"].as_array_mut().unwrap().push(json!({"type":"socks","version":"5","tag":"udp-control","server":"127.0.0.1","server_port":port,"username":"local","password":token}));
    }
    let l=TcpListener::from_std(l)?;
    let auth=Arc::new((upstream,token));
    let task=tokio::spawn(async move{
        let mut sessions=JoinSet::new();
        loop {
            tokio::select!{
                _=sessions.join_next(), if !sessions.is_empty()=>{},
                conn=l.accept(), if sessions.len()<512=>{
                    let Ok((mut local,_))=conn else {tokio::time::sleep(Duration::from_millis(200)).await; continue};
                    let auth=auth.clone();
                    sessions.spawn(async move{
                        if let Ok(Ok(mut remote))=timeout(Duration::from_secs(8),associate(&mut local,&auth.0,&auth.1)).await {
                            // Closing either TCP control stream retires the association.
                            let mut a=[0u8];let mut b=[0u8];
                            tokio::select!{_=local.read(&mut a)=>{},_=remote.read(&mut b)=>{}}
                        }
                    });
                }
            }
        }
    });
    if let Some(prev)=ACTIVE.lock().unwrap().insert(n,task){prev.abort()}
    Ok(())
}
async fn bytes(s:&mut TcpStream,len:usize)->Result<Vec<u8>>{
    let mut buf=vec![0;len];s.read_exact(&mut buf).await?;Ok(buf)
}
async fn string(s:&mut TcpStream)->Result<Vec<u8>>{
    let len=s.read_u8().await?;bytes(s,len as usize).await
}
async fn associate(s:&mut TcpStream,o:&Value,token:&str)->Result<TcpStream>{
    ensure!(s.read_u8().await?==5 && string(s).await?.contains(&2),"SOCKS5 auth required");
    s.write_all(&[5,2]).await?;
    ensure!(s.read_u8().await?==1 && string(s).await?==b"local" && bool::from(string(s).await?.ct_eq(token.as_bytes())),"invalid local session");
    s.write_all(&[1,0]).await?;
    ensure!(bytes(s,3).await?==[5,3,0],"UDP ASSOCIATE only");
    let _=address(s).await?;
    let mut r=TcpStream::connect((engine::field(o,"server")?,o["server_port"].as_u64().context("port")? as u16)).await?;
    let method=if o["username"].is_string(){2}else{0};
    r.write_all(&[5,1,method]).await?;
    ensure!(bytes(&mut r,2).await?==[5,method],"upstream auth");
    if method==2 {
        let mut req=vec![1];
        for k in ["username","password"] {
            let v=engine::field(o,k)?.as_bytes();
            req.push(v.len().try_into()?);req.extend_from_slice(v);
        }
        r.write_all(&req).await?;
        ensure!(bytes(&mut r,2).await?==[1,0],"upstream refused");
    }
    r.write_all(&[5,3,0,1,0,0,0,0,0,0]).await?;
    ensure!(bytes(&mut r,3).await?==[5,0,0],"UDP unavailable");
    let port=address(&mut r).await?;
    ensure!(port!=0,"invalid UDP port");
    let mut reply=vec![5,0,0];
    match r.peer_addr()?.ip(){
        std::net::IpAddr::V4(a)=>{reply.push(1);reply.extend_from_slice(&a.octets())}
        std::net::IpAddr::V6(a)=>{reply.push(4);reply.extend_from_slice(&a.octets())}
    }
    reply.extend_from_slice(&port.to_be_bytes());
    s.write_all(&reply).await?;
    Ok(r)
}
async fn address(s:&mut TcpStream)->Result<u16>{
    match s.read_u8().await?{
        1=>bytes(s,4).await?,
        4=>bytes(s,16).await?,
        3=>string(s).await?,
        _=>bail!("invalid address")
    };
    Ok(s.read_u16().await?)
}
