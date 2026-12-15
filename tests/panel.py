"""Run on an idle disposable test host after install. Never print credentials."""
import hashlib, http.client, json, os, socket, ssl, subprocess, sys, time
os.environ['SHLII_IP']='127.0.0.1'
port=39635
def start(minutes=None):
    args=['shlii','web',str(port)]
    if minutes is not None:args+=['--minutes',str(minutes)]
    r=subprocess.run(args,input='\n',text=True,capture_output=True,check=True)
    lines=r.stdout.splitlines()
    assert (str(minutes or 30)+' 分钟') in lines[0]
    return lines[2].split()[1],lines[3].split()[1]
def post(data,cookie=''):
    con=http.client.HTTPSConnection('127.0.0.1',port,context=ssl._create_unverified_context(),timeout=10)
    con.connect()
    assert hashlib.sha256(con.sock.getpeercert(True)).hexdigest()==fp
    con.request('POST','/api',json.dumps(data),{'Content-Type':'application/json','Origin':f'https://127.0.0.1:{port}','X-Shlii':'1','Cookie':cookie})
    res=con.getresponse()
    body=res.read()
    return res.status,res.getheader('Set-Cookie','').split(';')[0],body
def login(t):return post({'op':'login','token':t})
def stop():subprocess.run(['shlii','web','stop'],check=True)
assert subprocess.call(['systemctl','is-active','--quiet','shlii-panel'])!=0
try:
    for n in (9,61):
        try:start(n)
        except subprocess.CalledProcessError:continue
        raise AssertionError('invalid time accepted')
    fp,t=start()
    assert post({'op':'status'})[0]==403
    assert login('wrong')[0]==403 and login(t)[0]==403
    stop()
    first=fp
    fp,t=start(60)
    assert fp!=first
    code,cookie,_=login(t)
    assert code==200 and login(t)[0]==403
    r=post({'op':'status'},cookie)
    assert r[0]==200
    print('inventory',len(json.loads(r[2])['instances']))
    stop()
    fp,t=start(10)
    assert post({'op':'status'},cookie)[0]==403
    assert login(t)[0]==200
    print('PASS time bounds, default, TLS rotation, token, ban, restart, replay, inventory',flush=True)
    if '--wait' in sys.argv:
        time.sleep(590)
        with socket.create_connection(('127.0.0.1',port),timeout=3):pass
        print('PASS listening just before expiry',flush=True)
        time.sleep(12)
        with socket.socket() as s:assert s.connect_ex(('127.0.0.1',port))!=0
        print('PASS timed shutdown')
finally:stop()
