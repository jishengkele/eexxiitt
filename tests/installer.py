"""Run on the disposable Linux CI runner. Redirect system paths and mock services."""
import hashlib, os, pathlib, shutil, socket, sqlite3, subprocess, tempfile
P = pathlib.Path
with tempfile.TemporaryDirectory() as tmp:
    r = P(tmp)
    pkg = r / 'release'
    shutil.copytree('package', pkg)
    for folder in ['usr/local/bin', 'usr/local/lib/shlii-exit', 'etc/systemd/system',
                   'var/lib/shlii-exit', 'run/shlii-exit', 'mock']:
        (r / folder).mkdir(parents=True)
    def script(path, content):
        path.write_text('#!/bin/bash\nset -eu\n'+content+'\n')
        path.chmod(0o755)
    for name in ['install.sh','deploy.sh','shliiexit']:
        path=pkg/name
        data=path.read_text()
        for prefix in ['/usr/local/', '/etc/systemd/', '/var/lib/shlii-exit', '/run/shlii-', '/etc/shlii-out.key']:
            data=data.replace(prefix,tmp+prefix)
        path.write_text(data.replace('/dev/tty',tmp+'/confirmation'))
    # The test socket models service readiness. Return the packaged version on status.
    script(pkg/'shlii-exit-linux-amd64', """read -r request
test "$1" = rpc
echo "{\\"version\\":\\"${QA_VERSION:-$(sed 's/^v//' "$QA/release/VERSION")}\\"}" """)
    manifest=pkg/'SHA256SUMS'
    manifest.write_text(''.join(hashlib.sha256((pkg/n).read_bytes()).hexdigest()+'  '+n+'\n'
                                for n in [row.split()[1] for row in manifest.read_text().splitlines()]))
    os.environ['PATH']=f'{r}/mock:{r}/usr/local/bin:'+os.environ['PATH']
    os.environ['QA']=tmp
    script(r/'mock/curl','url=${@: -3:1}; cp "$QA/release/${url##*/}" "${@: -1}"')
    script(r/'mock/systemctl','echo "$*" >> "$QA/units"; if [[ $1 == show ]]; then echo ActiveState=inactive; fi')
    script(r/'mock/id','exit 0')
    for tool in ['userdel','groupdel','useradd']:
        script(r/'mock'/tool,'exit 99')
    script(r/'mock/ip','exit 1')
    script(r/'mock/nft','if [[ $1 == list ]];then echo "table inet shlii_exit";echo "table inet incus";else cat > "$QA/rules";fi')
    script(r/'mock/incus',"""if [[ $1 == list ]];then echo '[{"name":"qa","status":"Running"}]';else bash -c "${@: -1}";fi""")
    lib=r/'usr/local/lib/shlii-exit'
    script(lib/'sing-box','echo "sing-box version 1.14.9"')
    listener=socket.socket(socket.AF_UNIX)
    listener.bind(str(r/'run/shlii-exit/control'))
    cli=r/'usr/local/bin/shliiexit'
    def run(*args,ok=True):
        p=subprocess.run(args,cwd=r)
        assert (p.returncode==0)==ok, args
    run('bash',pkg/'install.sh')
    run(cli,'version')
    (r/'run/shlii-exit/panel.env').write_text('IP=127.0.0.1\nPORT=39635\nMINUTES=10\n')
    menu=subprocess.run([cli],input='2\n0\n0\n',text=True,capture_output=True,check=True,timeout=20)
    assert '当前无可用管理地址' in menu.stdout and '39635' not in menu.stdout
    assert menu.stdout.count('宿主机管理')==2 and '\033' not in menu.stdout
    # Exercise the installed CLI with a temporary panel and deterministic NAT exclusions.
    (r/'run/shlii-panel').mkdir()
    with (r/'mock/systemctl').open('a') as f:
        f.write('if [[ "$*" == "start shlii-panel" ]];then echo ready > "$QA/run/shlii-panel/ready";fi\n')
    with (r/'mock/nft').open('a') as f:
        f.write('if [[ "$*" == "list ruleset" ]];then echo "${NAT_RULE:-}";fi\n')
    def web(*args,rule='',keys='',ok=True):
        result=subprocess.run([cli,'web',*args],input=keys,text=True,capture_output=True,
            env=dict(os.environ,SHLII_IP='127.0.0.1',NAT_RULE=rule),timeout=10)
        assert (result.returncode==0)==ok,result.stderr
        if not ok:return result.stderr
        return int(dict(line.split('=',1) for line in (r/'run/shlii-exit/panel.env').read_text().splitlines())['PORT'])
    assert 9000<=web(keys='\n\n')<=9999
    assert web('--minutes','10',rule='tcp dport 9001-9999 dnat to 10.0.0.2')==9000
    assert web('--minutes','10',rule='tcp dport 9000-9998 redirect to :80')==9999
    assert web('39635','--minutes','10')==39635
    assert '9000–9999' in web('--minutes','10',rule='tcp dport 9000-9999 dnat to 10.0.0.2',ok=False)
    assert 'PORT=39635' in (r/'run/shlii-exit/panel.env').read_text()
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1',0))
        web(str(occupied.getsockname()[1]),'--minutes','10',ok=False)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(('127.0.0.1',0))
        listener.listen()
        endpoint=listener.getsockname()
        web(str(endpoint[1]),'--minutes','10',ok=False)
        with socket.create_connection(endpoint,timeout=3) as client:
            conn,_=listener.accept()
            conn.close()
            assert client.recv(1)==b''
    assert web(str(endpoint[1]),'--minutes','10')==endpoint[1]
    print('PASS panel automatic range, boundaries, exhaustion, custom port and occupied port')
    db=r/'var/lib/shlii-exit/state.db'
    def seed():
        with sqlite3.connect(db) as c:
            c.execute('create table state(id primary key,data text)')
            c.execute('insert into state values(1,?)',('{"exits":{},"bindings":{}}',))
        (db.parent/'metrics.db').write_text('metrics')
        (db.parent/'leases.db').write_text('leases')
        (db.parent/'1.json').write_text('{}')
    seed()
    saved=db.read_bytes()
    run(cli,'backup')
    backups=db.parent/'backups'
    manual,=backups.glob('manual-*.db')
    legacy=backups/'20261216T105715.016211Z.db'
    manual_contents=manual.read_bytes()
    shutil.copyfile(manual,legacy)
    assert (lib/'panel-owner').read_text().strip()=='external'
    unrelated=backups/'archive-20261216T105715.016211Z.db'
    # The cleanup must not follow a matching symlink into another file.
    linked=backups/'20261216T105715.016212Z.db'
    linked.symlink_to(unrelated)
    unrelated.write_text('keep')
    tag=(pkg/'VERSION').read_text().strip()
    # Force a real update instead of the no-change shortcut.
    (lib/'SHA256SUMS').write_text('prior release')
    os.environ['QA_VERSION']='0.0.0'
    script(r/'mock/sleep','exit 0')
    run(cli,'update',tag,ok=False)
    del os.environ['QA_VERSION']
    assert list(backups.glob('upgrade-*.db')) and db.read_bytes()==saved and legacy.exists()
    assert (lib/'SHA256SUMS').read_text()=='prior release'
    run(cli,'update',tag)
    assert db.read_bytes()==saved and (db.parent/'metrics.db').read_text()=='metrics'
    assert not list(backups.glob('upgrade-*.db')) and manual.exists() and unrelated.exists()
    assert not legacy.exists() and linked.is_symlink()
    assert manual.read_bytes()==manual_contents
    linked.unlink()
    print('PASS failed upgrade keeps backups, success removes legacy and automatic copies only')
    external=r/'external'
    external.write_text('unrelated')
    (db.parent/'link').symlink_to(external)
    def snapshot():
        return {str(path.relative_to(r)):hashlib.sha256(path.read_bytes()).hexdigest()
                for path in r.rglob('*') if path.is_file() and path.name!='confirmation'}
    before=snapshot()
    run(cli,'uninstall','--dry-run')
    assert snapshot()==before
    (r/'confirmation').write_text('no\n')
    run(cli,'uninstall',ok=False)
    assert cli.exists() and not (r/'rules').exists() and snapshot()==before
    for managed in [False, True]:
        out=r/'usr/local/bin/out'
        out.write_text('client')
        key=r/'etc/shlii-out.key'
        key.write_text('{"owner":"shlii-exit","sha256":"'+(hashlib.sha256(out.read_bytes()).hexdigest() if managed else '0'*64)+'"}')
        (r/'confirmation').write_text('UNINSTALL\n')
        run(cli,'uninstall')
        assert out.exists()!=managed and key.exists()!=managed
        assert not db.parent.exists() and not cli.exists() and not (r/'usr/local/bin/shlii').is_symlink()
        assert (r/'rules').read_text().strip()=='delete table inet shlii_exit'
        assert external.read_text()=='unrelated'
        if not managed:
            lib.mkdir(exist_ok=True)
            script(lib/'sing-box','echo "sing-box version 1.14.9"')
            run('bash',pkg/'install.sh')
            assert not db.exists() and not backups.exists()
            seed()
    listener.close()
    print('PASS install, update, preview, cancellation, ownership, backup cleanup, purge and fresh reinstall')
