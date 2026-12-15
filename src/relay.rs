//! Opt-in SOCKS5 UDP interoperability for same-host relays.
//! TCP CONNECT and BIND are never accepted here.
use super::*;
use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, Mutex},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

static ACTIVE: LazyLock<Mutex<BTreeMap<u64, JoinHandle<()>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
pub fn stop(n: u64) {
    if let Some(task) = ACTIVE.lock().unwrap().remove(&n) {
        task.abort()
    }
}
pub fn enabled(e: &Value) -> bool {
    e["kind"] == "socks5" && e["udp_peer"] == true
}

pub fn restore(n: u64, e: &Value) {
    if !enabled(e)
        || ACTIVE
            .lock()
            .unwrap()
            .get(&n)
            .is_some_and(|task| !task.is_finished())
    {
        return;
    }
    let result = (|| -> Result<()> {
        let mut cfg = serde_json::from_slice(&fs::read(format!("{DATA}/{n}.json"))?)?;
        setup(n, &mut cfg, true)
    })();
    if let Err(err) = result {
        eprintln!("出口 {n} UDP 控制端口未恢复，将在同步时重试 {err}");
    }
}

pub fn setup(n: u64, cfg: &mut Value, restore: bool) -> Result<()> {
    let upstream = cfg["outbounds"][0].clone();
    let (port, token) = if restore {
        let local = &cfg["outbounds"][1];
        ensure!(local["tag"] == "udp-control", "缺少 UDP 控制配置");
        (
            local["server_port"].as_u64().context("缺少端口")? as u16,
            engine::field(local, "password")?.to_owned(),
        )
    } else {
        (0, hex::encode(rand::random::<[u8; 32]>()))
    };
    let l = std::net::TcpListener::bind(("127.0.0.1", port))?;
    l.set_nonblocking(true)?;
    let port = l.local_addr()?.port();
    if !restore {
        cfg["route"]["auto_detect_interface"] = json!(false);
        cfg["route"]["rules"] =
            json!([{"network":"udp","action":"route","outbound":"udp-control"}]);
        cfg["outbounds"].as_array_mut().unwrap().push(json!({"type":"socks","version":"5","tag":"udp-control","server":"127.0.0.1","server_port":port,"username":"local","password":token}));
    }
    let l = TcpListener::from_std(l)?;
    let auth = Arc::new((upstream, token));
    let task = tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                _=sessions.join_next(), if !sessions.is_empty()=>{},
                conn=l.accept(), if sessions.len()<512=>{
                    let Ok((mut local,_))=conn else {tokio::time::sleep(Duration::from_millis(200)).await; continue};
                    let auth=auth.clone();
                    sessions.spawn(async move{
                        if let Ok(Ok(session))=timeout(Duration::from_secs(8),associate(&mut local,&auth.0,&auth.1)).await {
                            let _ = forward(local,session).await;
                        }
                    });
                }
            }
        }
    });
    if let Some(prev) = ACTIVE.lock().unwrap().insert(n, task) {
        prev.abort()
    }
    Ok(())
}
async fn bytes(s: &mut TcpStream, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn string(s: &mut TcpStream) -> Result<Vec<u8>> {
    let len = s.read_u8().await?;
    bytes(s, len as usize).await
}
async fn associate(
    s: &mut TcpStream,
    o: &Value,
    token: &str,
) -> Result<(TcpStream, UdpSocket, UdpSocket)> {
    ensure!(
        s.read_u8().await? == 5 && string(s).await?.contains(&2),
        "SOCKS5 auth required"
    );
    s.write_all(&[5, 2]).await?;
    ensure!(
        s.read_u8().await? == 1
            && string(s).await? == b"local"
            && bool::from(string(s).await?.ct_eq(token.as_bytes())),
        "invalid local session"
    );
    s.write_all(&[1, 0]).await?;
    ensure!(bytes(s, 3).await? == [5, 3, 0], "UDP ASSOCIATE only");
    let _ = address(s).await?;
    let mut r = TcpStream::connect((
        engine::field(o, "server")?,
        o["server_port"].as_u64().context("port")? as u16,
    ))
    .await?;
    let method = if o["username"].is_string() { 2 } else { 0 };
    r.write_all(&[5, 1, method]).await?;
    ensure!(bytes(&mut r, 2).await? == [5, method], "upstream auth");
    if method == 2 {
        let mut req = vec![1];
        for k in ["username", "password"] {
            let v = engine::field(o, k)?.as_bytes();
            req.push(v.len().try_into()?);
            req.extend_from_slice(v);
        }
        r.write_all(&req).await?;
        ensure!(bytes(&mut r, 2).await? == [1, 0], "upstream refused");
    }
    r.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    ensure!(bytes(&mut r, 3).await? == [5, 0, 0], "UDP unavailable");
    let port = address(&mut r).await?;
    ensure!(port != 0, "invalid UDP port");
    let mut peer = r.peer_addr()?;
    peer.set_port(port);
    let upstream = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    upstream.connect(peer).await?;
    let local = UdpSocket::bind("127.0.0.1:0").await?;
    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
    reply.extend_from_slice(&local.local_addr()?.port().to_be_bytes());
    s.write_all(&reply).await?;
    Ok((r, local, upstream))
}
async fn address(s: &mut TcpStream) -> Result<u16> {
    match s.read_u8().await? {
        1 => bytes(s, 4).await?,
        4 => bytes(s, 16).await?,
        3 => string(s).await?,
        _ => bail!("invalid address"),
    };
    Ok(s.read_u16().await?)
}

// An authenticated control stream owns one loopback UDP endpoint.
// The connected upstream socket only accepts replies from the negotiated peer.
fn destination(packet: &[u8]) -> Option<[u8; 6]> {
    if !packet.starts_with(&[0, 0, 0, 1]) {
        return None;
    }
    packet.get(4..10)?.try_into().ok()
}
#[derive(Default)]
struct Target {
    first: Option<[u8; 6]>,
    ambiguous: bool,
}
impl Target {
    fn remember(&mut self, packet: &[u8]) {
        match destination(packet) {
            None => self.ambiguous = true,
            Some(dst) => self.ambiguous |= *self.first.get_or_insert(dst) != dst,
        }
    }
    fn normalize(&self, packet: &mut [u8], local: std::net::SocketAddr) -> bool {
        if self.first.is_none() && !self.ambiguous {
            return false;
        }
        if let (Some(addr), std::net::SocketAddr::V4(v4)) = (destination(packet), local) {
            if addr[..4] == v4.ip().octets() && addr[4..] == v4.port().to_be_bytes() {
                let Some(dst) = self.first.filter(|_| !self.ambiguous) else {
                    return false;
                };
                packet[4..10].copy_from_slice(&dst);
            }
        }
        true
    }
}
async fn forward(
    mut control: TcpStream,
    mut session: (TcpStream, UdpSocket, UdpSocket),
) -> Result<()> {
    let (remote, local, upstream) = &mut session;
    let source = upstream.local_addr()?;
    let mut client = None;
    let mut target = Target::default();
    let mut buf = vec![0; 65536];
    let (mut a, mut b) = ([0u8], [0u8]);
    loop {
        tokio::select! {
            _ = control.read(&mut a) => return Ok(()),
            _ = remote.read(&mut b) => return Ok(()),
            ready = local.readable() => {
                ready?;
                let Ok((len,from)) = local.try_recv_from(&mut buf) else { continue };
                if !from.ip().is_loopback() || len < 7 || buf[..3] != [0,0,0] {continue}
                if *client.get_or_insert(from)!=from {continue}
                target.remember(&buf[..len]);
                upstream.send(&buf[..len]).await?;
            },
            ready = upstream.readable() => {
                ready?;
                let Ok(len) = upstream.try_recv(&mut buf) else { continue };
                if let Some(dest) = client {
                    if target.normalize(&mut buf[..len],source) {
                        local.send_to(&buf[..len],dest).await?;
                    }
                }
            }
        }
    }
}

#[test]
fn relay_replies() {
    let addr = "192.0.2.12:4444".parse().unwrap();
    let mut t = Target::default();
    let q = [0, 0, 0, 1, 1, 1, 1, 1, 0, 53, 88];
    let bad = [0, 0, 0, 1, 192, 0, 2, 12, 17, 92, 88];
    let mut r = bad;
    assert!(!t.normalize(&mut r, addr));
    t.remember(&q);
    assert!(t.normalize(&mut r, addr));
    assert_eq!(r, q);
    let mut good = q;
    assert!(t.normalize(&mut good, addr));
    assert_eq!(good, q);
    t.remember(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53]);
    let mut uncertain = bad;
    assert!(!t.normalize(&mut uncertain, addr));
    assert_eq!(uncertain, bad);
}
