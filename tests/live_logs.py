"""仅在一次性容器内验证日志隔离、迁移和自动轮转。"""
import os
from pathlib import Path
import subprocess
import sys
import time

if os.environ.get('HY_DISPOSABLE_TEST')!='1' or not Path('/.dockerenv').exists():
    raise SystemExit('仅允许在一次性测试容器运行。')
sys.path.insert(0,str(Path(__file__).parents[1]))
import hy


def run(args, **kw):
    return subprocess.run(args,check=True,capture_output=True,text=True,**kw).stdout.strip()


def pid(name):
    return run(['systemctl','show',name,'-p','MainPID','--value'])


hy.ETC.mkdir(parents=True,exist_ok=True)
hy.atomic_write(hy.STATE,hy.json_text({'owner':hy.MARKER,'sentinel':'unchanged'}))
state_bytes=hy.STATE.read_bytes()
for name in (hy.SERVICE,hy.VLESS_SERVICE):
    subprocess.run(['systemctl','stop',name],capture_output=True)
    hy.remove_log_dropin(name)
    hy.atomic_write(hy.UNIT_DIR/name,'# '+hy.MARKER+'\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n',0o644)
run(['systemctl','daemon-reload'])
run(['systemctl','start',hy.SERVICE])
run(['systemctl','enable',hy.VLESS_SERVICE])
old_pid=pid(hy.SERVICE)
default_pid=pid('systemd-journald')
run(['systemd-cat','-t','hy-unrelated-test'],input='unrelated-journal-preserved\n')
hy.logs_setup()
assert pid(hy.SERVICE)!=old_pid
assert pid(hy.VLESS_SERVICE)=='0'
assert run(['systemctl','is-enabled',hy.VLESS_SERVICE])=='enabled'
assert subprocess.run(['systemctl','is-enabled','--quiet',hy.SERVICE]).returncode!=0
assert hy.STATE.read_bytes()==state_bytes
assert pid('systemd-journald')==default_pid
new_pid=pid(hy.SERVICE)
hy.logs_setup()
assert new_pid==pid(hy.SERVICE)
print('PASS migration, stopped/autostart states, idempotence, unrelated journald untouched',flush=True)

writer=Path('/tmp/hy-log-fill.py')
writer.write_text("import os,sys,time\nprint('HY-OLDEST-ROTATION-MARKER',flush=True)\nfor i in range(18000):\n print(os.urandom(4096).hex())\n if i%128==0:sys.stdout.flush();time.sleep(.01)\nprint('HY-NEWEST-ROTATION-MARKER',flush=True)\n")
subprocess.run(['systemctl','stop','hy-log-fill','hy-log-newest'],capture_output=True)
run(['systemd-run','--unit=hy-log-fill','--wait','--property=LogNamespace='+hy.LOG_NAMESPACE,
     '--property=LogRateLimitIntervalSec=0','/usr/bin/python3',str(writer)],timeout=100)
run(['systemd-run','--unit=hy-log-newest','--wait','--property=LogNamespace='+hy.LOG_NAMESPACE,
     '/bin/echo','HY-NEWEST-ROTATION-MARKER'])
# 服务退出后，等待 journald 消费完 stdout 管道，再检查自动轮转结果。
messages = ''
for _ in range(40):
    result = subprocess.run(['journalctl','--namespace='+hy.LOG_NAMESPACE,'-o','cat','--no-pager','--grep=HY-.*-ROTATION-MARKER'],capture_output=True,text=True)
    messages = result.stdout
    if 'HY-NEWEST-ROTATION-MARKER' in messages:
        break
    time.sleep(.25)
run(['journalctl','--namespace='+hy.LOG_NAMESPACE,'--sync'])
nslog=Path('/var/log/journal')/(Path('/etc/machine-id').read_text().strip()+'.'+hy.LOG_NAMESPACE)
size=sum(p.stat().st_blocks*512 for p in nslog.glob('*.journal*'))
assert 'HY-NEWEST-ROTATION-MARKER' in messages,messages
assert 'HY-OLDEST-ROTATION-MARKER' not in messages,messages
# journald 按完整文件轮转，允许活动文件和元数据的短时开销。
assert 0<size<=60*1024*1024,size
assert 'unrelated-journal-preserved' in run(['journalctl','-t','hy-unrelated-test','-o','cat','--no-pager'])
print('PASS automatic rotation after >140 MiB input, retained bytes:',size,flush=True)
print('LIVE_LOGS_OK',flush=True)
