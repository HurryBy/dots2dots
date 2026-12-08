"""Verify real clients against local workerd or the deployed relay, no TUN."""
import argparse, hashlib, json, os, subprocess, time, uuid
from pathlib import Path
root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--relay',required=True);p.add_argument('--output',required=True);a=p.parse_args()
folder=root/'.tools'/('room-check-'+uuid.uuid4().hex);folder.mkdir()
exe=root/'target/release/d2d.exe';password=uuid.uuid4().hex;network='room-regression-'+uuid.uuid4().hex
def snapshots(path):
    return [json.loads(l) for l in path.read_text(encoding='utf-8',errors='replace').splitlines() if l.startswith('{"state":')]
def start(name,password,duration,identity=None,debug=None):
    path=folder/(name+'.log');f=path.open('wb');env=os.environ.copy();env['D2D_PASSWORD']=password
    cmd=[str(exe),'join','--relay',a.relay,'--network',network,'--name',name,'--no-tun','--json','--duration',str(duration)]
    if identity:cmd+=['--identity',str(identity)]
    if debug:cmd+=['--debug-output',str(debug)]
    child=subprocess.Popen(cmd,cwd=root,env=env,stdout=f,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0));return child,path,f
def wait_online(path,timeout=20):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        ss=snapshots(path)
        for s in ss:
            if s['state']=='online':return s
            if s['state']=='rejected':raise AssertionError(s['message'])
        time.sleep(.2)
    raise AssertionError('online timeout')
running=[]
try:
    x=start('first',password,60);running.append(x);sx=wait_online(x[1])
    y=start('second',password,27,debug=folder/'export.json');running.append(y);sy=wait_online(y[1])
    failures=[]
    for i in range(4):
        bad=start('bad'+str(i),'wrong-'+password if i<3 else password,4,identity=folder/'failed-device.key');running.append(bad)
        bad[0].wait(timeout=12);bad[2].close();ss=snapshots(bad[1]);rejected=[s for s in ss if s['state']=='rejected'];assert rejected,ss
        failures.append({'attempt':i+1,'rejected':True,'message':rejected[-1]['message']})
        assert rejected[-1]['reconnects']==0
    assert '已锁定' in failures[2]['message'] and '已锁定' in failures[3]['message']
    y[0].wait(timeout=35);y[2].close()
    report=json.loads((folder/'export.json').read_text(encoding='utf-8'));assert report['room']['available']
    nodes={e.get('node') for e in report['room']['events']};assert sx['node_id'] in nodes and sy['node_id'] in nodes
    content=json.dumps(report,ensure_ascii=False);assert password not in content and 'session_token' not in content and '"credential"' not in content
    final=snapshots(x[1])[-1];assert final['state']=='online'
    result={'version':'0.1.5','relay':a.relay,'passed':True,'first_and_second_online':True,'wrong_password_attempts':failures,'same_device_correct_password_after_lock_rejected':True,'owner_remains_online':True,'export_has_both_nodes':True,'export_event_count':len(report['room']['events']),'password_and_token_not_exported':True,'binary_sha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'scope':'Two host CLI clients through the actual relay, no Android/VPN/public NAT claim'}
    (root/a.output).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps({k:v for k,v in result.items() if k!='wrong_password_attempts'},ensure_ascii=False))
finally:
    for proc,_,f in running:
        if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
        f.close()
