"""Disposable host only. Four existing guests, isolated network namespace as synthetic exit."""
import sys,subprocess as sp,json,os,time,tempfile,secrets,uuid,base64
from pathlib import Path
guests=sys.argv[1:]
if not __debug__ or len(guests)!=4:
    raise SystemExit('Use normal Python with four existing guests')
os.umask(0o077)
owned=set()
def run(*args,data='',check=True):
    p=sp.run(args,input=data,capture_output=True,text=True,timeout=60)
    if check and p.returncode:raise RuntimeError(args[0],p.stderr[:240])
    return p.stdout.strip()
def rpc(op,**kw):
    v=json.loads(run('shlii-exit','rpc',data=json.dumps(dict(op=op,**kw)),check=False))
    if 'error' in v and not (op=='probe' and 'checked' in v):raise RuntimeError(op,v['error'])
    if op=='create':owned.add(kw['name'])
    if op=='delete':owned.discard(kw['name'])
    return v
state=rpc('status')
project=run('incus','project','get-current',check=False).strip()
if not project:
    projects=run('incus','project','list','-f','csv').splitlines()
    project,=[row.split(',')[0].removesuffix(' (current)') for row in projects if row.split(',')[0].endswith(' (current)')]
byname={i['name']:i for i in state['instances'] if i['project']==project and i['status']=='Running'}
ids=[byname[n]['id'] for n in guests]
assert len(set(ids))==4 and all(ids) and not state['exits'] and not state['bindings']
assert not Path('/run/netns/sle-lab').exists()
assert not Path('/sys/class/net/sle-lab0').exists()
assert not run('ip','route','show','192.0.2.0/28')
ns=['ip','netns','exec','sle-lab']
procs=[]
def cmd(s):return run(*s.split())
def inside(s):return run(*ns,*s.split())
def proc(*args):
    p=sp.Popen(ns+list(args),stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    procs.append(p);time.sleep(.3);assert p.poll() is None
def ping(g,ip='1.1.1.1'):
    return sp.run(['incus','exec',g,'--','ping','-c1','-W2',ip],capture_output=True,timeout=10).returncode==0
def probe(g):
    return run('incus','exec',g,'--','sh','-c','if command -v curl >/dev/null; then curl --noproxy "*" -fsS --max-time 5 http://192.0.2.2:8070/; else wget -q -T 5 -O- http://192.0.2.2:8070/; fi',check=False)
def bind(target,subset=ids,rules=None):rpc('bind',target=target,ids=subset,rules=rules or [])
def delete():rpc('delete',name='lab')
tmp=tempfile.TemporaryDirectory()
folder=Path(tmp.name)
namespace_created=False
try:
    print('Direct checks',flush=True)
    assert all(ping(n) for n in guests)
    cmd('ip netns add sle-lab')
    namespace_created=True
    cmd('ip link add sle-lab0 type veth peer name sle-peer netns sle-lab')
    cmd('ip addr add 192.0.2.1/28 dev sle-lab0')
    cmd('ip link set sle-lab0 up')
    inside('ip link set lo up')
    inside('ip addr add 192.0.2.2/28 dev sle-peer')
    inside('ip link set sle-peer up')
    inside('ip addr add 192.0.2.9/32 dev sle-peer')
    cmd('ping -c1 -W2 192.0.2.9')
    proc('python3','-c',"""import http.server
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.end_headers()
  if self.path=='/bulk':self.wfile.write(bytes(4*1024*1024))
  else:self.wfile.write(self.client_address[0].encode())
 def do_POST(self):
  size=len(self.rfile.read(int(self.headers['Content-Length'])))
  self.send_response(200);self.end_headers();self.wfile.write(str(size).encode())
http.server.ThreadingHTTPServer(('192.0.2.2',8070),H).serve_forever()""")
    inside('ip route add default via 192.0.2.1')
    proc('python3','-c',"""import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('192.0.2.2',8071))
while True:
 data,peer=s.recvfrom(1024)
 s.sendto(peer[0].encode(),peer)""")
    def udp_probe():
        if os.environ.get('LAB_UDP'):
            value=run('incus','exec',guests[2],'--','python3','-c',"""import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(6)
s.sendto(b'lab',('192.0.2.2',8071))
print(s.recv(64).decode())""")
            assert value=='192.0.2.2',value
            print('PASS UDP source check',flush=True)
    def verify_dnat():
        if os.getenv('LAB_NAT_PORTS'):
            for port in os.environ['LAB_NAT_PORTS'].split(','):
                run(*ns,'python3','-c','import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=4);assert s.recv(64).startswith(b"SSH-")',os.environ['LAB_NAT_HOST'],port)
            print('PASS original SSH DNAT',flush=True)
    verify_dnat()
    print('Block / restore / CIDR',flush=True)
    bind('block',[ids[0]])
    assert not ping(guests[0]) and ping(guests[1])
    bind('block',rules=[dict(cidr='1.1.1.1/32',target='direct')])
    assert all(ping(n) for n in guests)
    bind('block')
    verify_dnat()
    assert not any(ping(n) for n in guests)
    bind('direct')
    assert all(ping(n) for n in guests)
    print('PASS block, sibling isolation, split, restore',flush=True)
    cmd('ip -6 addr add 2001:db8:4::1/64 dev sle-lab0 nodad')
    inside('ip -6 addr add 2001:db8:4::2/64 dev sle-peer nodad')
    inside('ip -6 addr add 2001:db8:4::9/128 dev sle-peer nodad')
    inside('ip -6 route add default via 2001:db8:4::1')
    inside('ip addr add 1.1.1.1/32 dev lo')
    # Keep the synthetic resolver on loopback, but use the same source
    # address as the egress web fixture when the proxy connects to it.
    inside('ip route replace local 1.1.1.1/32 dev lo table local src 192.0.2.2')
    inside('ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad')
    proc('python3','-c',"""import socketserver,struct
class Probe(socketserver.StreamRequestHandler):
 def handle(self):
  q=self.rfile.read(struct.unpack('!H',self.rfile.read(2))[0])
  if not q[12:].startswith(b'\\x06whoami\\x0acloudflare\\0'):return
  ip=self.client_address[0].encode()
  r=q[:2]+struct.pack('!5H',0x8180,1,1,0,0)+q[12:]+struct.pack('!HHHIHB',0xc00c,16,3,10,len(ip)+1,len(ip))+ip
  self.wfile.write(struct.pack('!H',len(r))+r)
socketserver.ThreadingTCPServer(('1.1.1.1',53),Probe).serve_forever()""")
    proc('python3','-c',"""import socket,select,struct
socks={}
for v,ip in [(2,'1.1.1.1'),(10,'2606:4700:4700::1111')]:
 s=socket.socket(v,2);s.bind((ip,53));socks[s]=v
while True:
 for s in select.select(list(socks),[],[])[0]:
  data,p=s.recvfrom(512)
  if not data[12:].startswith(b'\\x07example\\x03com\\x00'):continue
  v=socks[s];addr=socket.inet_pton(v,'192.0.2.2' if v==2 else '2001:db8:4::2')
  s.sendto(data[:2]+struct.pack('!5H',0x8180,1,1,0,0)+data[12:]+struct.pack('!HHHIH',0xc00c,1 if v==2 else 28,1,10,len(addr))+addr,p)""")
    proc('python3','-c',"""import socket,http.server
class S(http.server.ThreadingHTTPServer):address_family=socket.AF_INET6
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.end_headers();self.wfile.write(self.client_address[0].encode())
S(('2001:db8:4::2',8070),H).serve_forever()""")
    def six(g):
        return run('incus','exec',g,'--','curl','-g','--noproxy','*','-6','-fsS','--max-time','6','http://[2001:db8:4::2]:8070/',check=False)
    def dual(expected='2001:db8:4::2'):
        rpc('bind',target='lab',dual=True,ids=ids,rules=[])
        for g in guests:
            assert six(g)==expected,(g,six(g))
        result=rpc('probe',name='lab')
        assert all(isinstance(result['checks'].get(k),dict) for k in ['tcp4','tcp6','udp4','udp6']),result
        print('PASS IPv6 source four guests and healthy TCP/UDP DNS v4+v6')
    key=run('wg','genkey')
    client=run('wg','genkey')
    inside('ip link add wglab type wireguard')
    pub=run('wg','pubkey',data=client)
    run(*ns,'wg','set','wglab','listen-port','31869','private-key','/dev/stdin','peer',pub,'allowed-ips','10.234.12.2/32,fd23:4::2/128',data=key+'\n')
    inside('ip addr add 10.234.12.1/24 dev wglab')
    inside('ip -6 addr add fd23:4::1/64 dev wglab nodad')
    inside('ip link set wglab up')
    rpc('create',name='lab',exit=dict(kind='wg',server='192.0.2.2',port=31869,listen_port=31870,public=run('wg','pubkey',data=key),private=client,address='10.234.12.2/32',address6='fd23:4::2/128'))
    dev=rpc('status')['exits'][0]['device']
    assert run('wg','show',dev,'listen-port')=='31870'
    bind('lab')
    for g in guests:
        if not ping(g,'10.234.12.1'):
            print(cmd('ip route get 10.234.12.1 mark 12001'))
            print(cmd('ip -s link show sle1'))
            print(inside('ip -s link show wglab'))
            print(cmd('nft list table inet shlii_exit')[:1400])
            raise AssertionError('wg ping')
    if os.getenv('LAB_HEALTH'):dual('fd23:4::2')
    try:delete()
    except RuntimeError:pass
    else:raise AssertionError('deleted bound exit')
    bind('direct');delete()
    print('PASS WireGuard + delete protection',flush=True)
    password=secrets.token_urlsafe(20)
    user=str(uuid.uuid4())
    conf={'inbounds':[
      dict(type='shadowsocks',tag='ss',listen='0.0.0.0',listen_port=5931,method='aes-256-gcm',password=password),
      dict(type='socks',tag='socks',listen='192.0.2.2',listen_port=5932,users=[dict(username='lab',password=password)]),
      dict(type='vless',tag='tcp',listen='192.0.2.2',listen_port=5933,users=[dict(uuid=user)])],
      'outbounds':[{'type':'direct'}]}
    conf['inbounds'].append(dict(type='shadowsocks',tag='ss6',listen='::',listen_port=5935,method='aes-256-gcm',password=password))
    crt=folder/'tls.pem'
    sk=folder/'tls.key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=lab.invalid','-addext','subjectAltName=DNS:lab.invalid','-keyout',str(sk),'-out',str(crt))
    conf['inbounds'].append(dict(type='vless',tag='ws',listen='192.0.2.2',listen_port=5934,users=[dict(uuid=user)],transport=dict(type='ws',path='/test'),tls=dict(enabled=True,certificate_path=str(crt),key_path=str(sk))))
    path=folder/'config.json'
    binary='/usr/local/lib/shlii-exit/sing-box'
    path.write_text(json.dumps(conf))
    run(*ns,binary,'check','-c',str(path))
    proc(binary,'run','-c',str(path))
    if os.getenv('LAB_HEALTH'):
        dns=Path(os.environ['LAB_DNS_DIR'])/'answer'
        dns.write_text('2001:db8:4::2 STREAM\n')
        v6node=dict(kind='ss',server='lab.invalid',aaaa=True,port=5935,method='aes-256-gcm',password=password,ddns=True)
        rpc('create',name='lab',exit=v6node)
        bind('lab')
        assert rpc('status')['exits'][0]['resolved']=='2001:db8:4::2'
        dns.write_text('2001:db8:4::9 STREAM\n')
        check=rpc('probe',name='lab')
        assert rpc('status')['exits'][0]['resolved']=='2001:db8:4::9' and probe(guests[0])=='192.0.2.2',check
        print('PASS DDNS AAAA rotation while bound')
        bind('direct');delete()
        dns.write_text('192.0.2.2 STREAM\n')
        node=dict(kind='ss',server='lab.invalid',port=5931,method='aes-256-gcm',password=password,ddns=True)
        rpc('create',name='lab',exit=node)
        bind('lab')
        def current():
            return rpc('status')['exits'][0]['resolved']
        assert current()=='192.0.2.2'
        dns.write_text('127.0.0.1 STREAM\n')
        assert rpc('probe',name='lab')['warning']
        assert current()=='192.0.2.2' and probe(guests[0])=='192.0.2.2'
        if os.getenv('LAB_PERIODIC'):
            # Repeat the same failed candidate manually. The next scheduled
            # check should still probe the old tunnel but skip replacement.
            assert rpc('probe',name='lab')['warning']
            until=time.monotonic()+27
            while time.monotonic()<until:
                health=rpc('status')['exits'][0]['health']
                if '重试' in health.get('warning',''):
                    assert health['result']['ip']=='192.0.2.2'
                    break
                time.sleep(1)
            else:raise AssertionError('DDNS retry interval not observed')
            print('PASS scheduled DDNS retry delay, old tunnel healthy')
        dns.write_text('')
        assert '失败' in rpc('probe',name='lab')['dns']
        assert current()=='192.0.2.2'
        # This isolated DNS fixture provides plain DNS, not a public DoH server.
        rpc('create',name='other',exit=dict(kind='socks5',doh=False,server='192.0.2.2',port=5932,username='lab',password=password))
        rpc('bind',ids=[ids[0]],target='lab',backup='other')
        run('systemctl','stop','shlii-proxy@1')
        for _ in range(2):assert rpc('probe',name='lab')['error']
        assert rpc('status')['bindings'][ids[0]]['failed_over']
        assert probe(guests[0])=='192.0.2.2' and not probe(guests[1])
        dns.write_text('192.0.2.9 STREAM\n')
        diag=rpc('probe',name='lab')
        address=current()
        observed=probe(guests[2])
        print('DDNS result',diag,address,observed)
        assert diag['result']['ip']=='192.0.2.2'
        assert address=='192.0.2.9' and observed=='192.0.2.2'
        assert rpc('probe',name='lab')['result']['ip']=='192.0.2.2'
        assert not rpc('status')['bindings'][ids[0]]['failed_over']
        assert probe(guests[0])=='192.0.2.2'
        print('PASS primary failed, standby used, new DDNS candidate restored primary')
        bind('direct');delete()
        rpc('delete',name='other')
        print('PASS DDNS stale, failed resolution, rejected unreachable, verified rotation')
    for port,kind in enumerate(('ss','socks5','vless','vless-ws'),5931):
        print('Testing',kind,flush=True)
        node=dict(kind=kind,server='192.0.2.2',port=port,method='aes-256-gcm',password=password,username='lab',uuid=user,mbps=20,down_mbps=25,sni='lab.invalid',path='/test')
        if kind=='vless-ws':node['certificate']=crt.read_text()
        if kind=='socks5':
            node['doh']=False
            if os.getenv('LAB_UDP_PEER'):node['udp_peer']=True
        rpc('create',name='lab',exit=node)
        assert 'tbf' in cmd('tc qdisc show dev sle1')
        assert 'police' in cmd('tc filter show dev sle1 ingress')
        assert password not in json.dumps(rpc('status'))
        bind('lab')
        verify_dnat()
        for guest in guests:
            result=probe(guest)
            assert result=='192.0.2.2',(kind,guest,result[:45])
        udp_probe()
        if os.getenv('LAB_HEALTH'):
            assert rpc('probe',name='lab')['result']['ip']=='192.0.2.2'
            dual()
        if kind=='ss':
            if os.getenv('LAB_RATE'):
                for action,cap in [('download',25),('upload',20)]:
                    opts='-o /dev/null -w "%{size_download}"' if action=='download' else '--data-binary @-'
                    pipe='' if action=='download' else 'head -c 4194304 /dev/zero | '
                    start=time.monotonic()
                    total=run('incus','exec',guests[0],'--','sh','-c',pipe+'curl --noproxy "*" --max-time 25 -fsS '+opts+' http://192.0.2.2:8070/bulk')
                    elapsed=time.monotonic()-start
                    assert total=='4194304'
                    rate=int(total)*8/1e6/elapsed
                    print('4MiB',action,round(rate,2),'Mbps')
                    assert 0<rate<cap*1.15
            second=dict(kind='socks5',doh=False,server='192.0.2.2',port=5932,username='lab',password=password)
            rpc('create',name='other',exit=second)
            bind('other',[ids[3]])
            if os.getenv('LAB_HEALTH'):
                rpc('bind',ids=[ids[0]],target='lab',backup='other')
                def expect_failover(active):
                    start=time.monotonic()
                    if os.getenv('LAB_PERIODIC'):
                        while time.monotonic()-start<70:
                            if bool(rpc('status')['bindings'][ids[0]].get('failed_over'))==active:
                                print('Periodic failover',active,'after',round(time.monotonic()-start,1),'s')
                                return
                            time.sleep(2)
                        raise AssertionError('periodic failover timeout')
                    for _ in range(2):
                        assert rpc('probe',name='lab')['error' if active else 'result']
                    assert rpc('status')['bindings'][ids[0]]['failed_over']==active
                run('systemctl','stop','shlii-proxy@1')
                expect_failover(True)
                assert probe(guests[0])=='192.0.2.2' and not probe(guests[1])
                run('systemctl','start','shlii-proxy@1')
                time.sleep(.5)
                rpc('sync')
                expect_failover(False)
                print('PASS verified standby and automatic return')
            try:rpc('replace',name='lab',exit={'kind':'ss','port':0,'server':'invalid'})
            except RuntimeError:pass
            else:raise AssertionError('invalid replace')
            assert all(probe(g)=='192.0.2.2' for g in guests)
            rpc('replace',name='lab',exit=second)
            assert all(probe(g)=='192.0.2.2' for g in guests)
            rpc('policy',ids=ids,rules=[dict(cidr='192.0.2.2/32',target='block')])
            assert probe(guests[0])==''
            bind('lab')
            rpc('delete',name='other')
            rpc('replace',name='lab',exit=dict(kind='ss',server='192.0.2.2',port=port,method='aes-256-gcm',password=password,mbps=20))
            print('PASS simultaneous exits, rejected invalid replacement, live replacement, batch policy')

        run('systemctl','stop','shlii-proxy@1')
        assert not ping(guests[0]),'failed open'
        run('systemctl','start','shlii-proxy@1')
        start=time.monotonic()
        while True:
            observed=probe(guests[0])
            assert observed in ('','192.0.2.2'),('unexpected egress',observed)
            if observed:break
            assert time.monotonic()-start<20,'automatic route recovery'
            time.sleep(.5)
        print('Verified automatic recovery after restart',round(time.monotonic()-start,2),'s')
        bind('direct');delete()
        print('PASS',kind,'four guest source checks + outage',flush=True)
finally:
    try:
        bind('direct')
        for name in sorted(owned):rpc('delete',name=name)
    finally:
        for p in procs:p.terminate();p.wait(timeout=5)
        if namespace_created:run('ip','netns','delete','sle-lab',check=False)
        tmp.cleanup()
        print('cleaned lab',flush=True)
