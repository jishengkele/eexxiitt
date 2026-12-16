"""Interactive acceptance on an idle test host. Uses only loopback for HTTPS.
Do not run concurrently with an administrator session. No token is printed.
"""
import argparse, os, pty, select, signal, subprocess as sp, time

args=argparse.ArgumentParser(description=__doc__)
args.add_argument('script')
args.add_argument('--maintenance',action='store_true',help='also sync, back up, check catalog and restart controller')
opt=args.parse_args()
script=os.path.abspath(opt.script)
def active():
    return sp.call(['systemctl','is-active','--quiet','shlii-panel'])==0
def once(*a):
    return sp.check_output([script,*a],timeout=95,text=True)
assert not active(), 'panel in use'
assert '未开启' in once('web','status') and 'PORT=' not in once('web','status')
pid,fd=pty.fork()
if not pid:
    os.environ.update(TERM='xterm-256color',SHLII_IP='127.0.0.1')
    os.execv(script,[script])
import termios
termios.tcsetwinsize(fd,(24,80))
def expect(label,send=None,*,contains='',absent='',timeout=35):
    if send is not None:os.write(fd,(send+('' if send=='\x03' else '\n')).encode())
    buf=b''
    until=time.monotonic()+timeout
    while label.encode() not in buf:
        if time.monotonic()>until:raise TimeoutError((send,label))
        if select.select([fd],[],[],.25)[0]:
            part=os.read(fd,16384)
            if not part:raise EOFError(label)
            buf+=part
    assert b'Traceback' not in buf and contains.encode() in buf,(send,contains)
    if absent:assert absent.encode() not in buf,absent
    return buf.decode(errors='replace')
main='请选择操作 ›'
prompt=' › '
try:
    expect(main,contains='CloudShlii')
    expect(main,'bad',contains='无效选项')
    expect(main,'R')
    expect(prompt,'2',contains='未开启',absent='https://')
    expect(prompt,'r',contains='立即开启')
    expect(main,'')
    expect(prompt,'1',contains='随机 9000–9999')
    expect(prompt,'70000',contains='65535')
    expect(prompt,'',contains='有效分钟')
    expect(prompt,'9',contains='60')
    expect(main,'0')
    assert not active()
    expect(prompt,'4')
    expect(main,'\x03')
    print('PASS navigation, validation, inactive status and interrupt',flush=True)
    expect(prompt,'5',contains='第 1/')
    expect(prompt,'n',contains='第 2/')
    expect(prompt,'p',contains='第 1/')
    expect(prompt,'s',contains='关键词')
    expect(prompt,'no-such-guest-7251',contains='暂无匹配')
    expect(prompt,'c',contains='第 1/')
    expect(prompt,'s')
    expect(prompt,'virtual-machine',contains='virtual-machine')
    expect(main,'m')
    expect(prompt,'6',contains='落地出口')
    expect(main,'0')
    print('PASS pagination, filtering, exit listing',flush=True)
    expect(prompt,'2')
    expect(prompt,'1')
    expect(prompt,'39635')
    body=expect(prompt,'10',contains='仅本机访问')
    assert 'Token ' in body and 'SHA256 ' in body and active()
    old=body.split('Token ')[1].split()[0]
    expect(prompt,'',contains='重新开启',absent=old)
    status=once('web','status')
    assert '剩余时间' in status and '39635' in status and old not in status
    expect(prompt,'1',contains='注销')
    expect(prompt,'y')
    expect(prompt,'39635')
    expect(prompt,'',contains='30 分钟',absent=old)
    expect(main,'m')
    expect(prompt,'4')
    expect(prompt,'invalid',contains='IP 格式无效')
    expect(prompt,'127.0.0.1',contains='已提交')
    expect(main,'0')
    expect(prompt,'3')
    expect(main,'n')
    assert active()
    expect(prompt,'2')
    expect(prompt,'2')
    expect(prompt,'y',contains='已关闭')
    expect(prompt,'',contains='未开启',absent='39635')
    expect(main,'0')
    assert not active()
    print('PASS HTTPS launch, expiry display, token rotation, unban and close',flush=True)
    expect(prompt,'9',contains='Incus:')
    expect(main,'')
    expect(prompt,'10',contains='规则库更新')
    expect(prompt,'1',contains='MainPID')
    expect(prompt,'')
    expect(prompt,'2',contains='重启')
    expect(prompt,'n',contains='服务管理')
    expect(prompt,'4',contains='定时检查')
    expect(prompt,'0')
    expect(prompt,'3')
    for count in ['1','2']:
        expect(prompt,count)
        expect(prompt,'')
    expect('按 Ctrl+C 返回日志菜单','3')
    time.sleep(.6)
    expect(prompt,'\x03',contains='最近 50 条')
    expect(main,'M')
    expect(prompt,'13',contains='最新正式版')
    expect(main,'0')
    expect(prompt,'14',contains='继续进入最终确认')
    expect('输入 UNINSTALL','y')
    expect(prompt,'no',contains='已取消')
    expect(main,'')
    assert once('version').strip().startswith('v')
    print('PASS service status, journal, update check and cancelled uninstall',flush=True)
    if opt.maintenance:
        expect(prompt,'7',contains='同步完成')
        expect(main,'0')
        expect(prompt,'8')
        expect(prompt,'y',contains='已提交客户端检查')
        expect(main,'m')
        expect(prompt,'11',contains='配置备份')
        expect(main,'')
        expect(prompt,'10')
        expect(prompt,'5')
        expect(prompt,'y',contains='检查完成',timeout=135)
        expect(prompt,'0')
        expect(prompt,'2')
        expect(prompt,'y',contains='控制器已恢复')
        expect(main,'m')
        print('PASS sync, repair submission, backup, catalog and controller restart',flush=True)
    os.write(fd,b'q\n')
    for _ in range(50):
        done,code=os.waitpid(pid,os.WNOHANG)
        if done:
            pid=0
            assert code==0
            break
        time.sleep(.1)
    assert not pid
    print('PASS quit',flush=True)
finally:
    if pid:
        try:os.kill(pid,signal.SIGHUP)
        except ProcessLookupError:pass
    os.close(fd)
    if active():sp.run([script,'web','stop'],check=True)
