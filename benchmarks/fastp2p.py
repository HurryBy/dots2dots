"""Official FastP2P binary + upstream local TLS coordinator fixture.
No installation, public gateway, service registration or external account is used.
The workload is UDP application forwarding, separate from the memory-TUN test.
"""
import argparse, datetime, ipaddress, json, os, pathlib, secrets, socket, ssl, subprocess, threading, time, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

p=argparse.ArgumentParser();p.add_argument('--binary',required=True);p.add_argument('--output',default='reports/fastp2p.json');p.add_argument('--seconds',type=int,default=3);p.add_argument('--samples',type=int,default=200);p.add_argument('--payload',type=int,default=1200);p.add_argument('--paths',default='tcp,quic');p.add_argument('--isolated-host',action='store_true',help='Acknowledge an isolated test host: the upstream Windows binary manages globally named firewall rules');args=p.parse_args()
if os.name=='nt' and not args.isolated_host:
    raise SystemExit('Run the FastP2P reference only in an isolated Windows test host with --isolated-host; its startup modifies FastP2P firewall rules.')
root=pathlib.Path(__file__).resolve().parents[1];runtime=root/'.tools'/'fastp2p-bench'/secrets.token_hex(5);runtime.mkdir(parents=True,exist_ok=True)
binary=pathlib.Path(args.binary).resolve();fixture=root/'.reference'/'fastp2p'/'tests'/'gateway_fixture.py'
def available(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET,kind)as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def quantile(v,q):v=sorted(v);return v[round((len(v)-1)*q)]if v else None
def certificates():
    now=datetime.datetime.now(datetime.timezone.utc);ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Dots2Dots benchmark-only CA')])
    ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=7)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(ca_key,hashes.SHA256())
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'127.0.0.1')])).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=7)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(ca_key,hashes.SHA256())
    (runtime/'ca.crt').write_bytes(ca.public_bytes(serialization.Encoding.PEM));(runtime/'server.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM));(runtime/'server.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
certificates();token=secrets.randbelow(8*10**15)+10**15
env=os.environ.copy();env.update(FASTP2P_TOKEN=str(token),FASTP2P_USER='benchmark-user',FASTP2P_PASSWORD=secrets.token_urlsafe(24))
flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
logs=[];processes=[]
def start(command,name,cwd=runtime):
    log=(runtime/(name+'.log')).open('wb');logs.append(log)
    process=subprocess.Popen([str(s)for s in command],cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,creationflags=flags);processes.append(process);return process
results={'product':'FastP2P','version':'2.0.168','timestamp':int(time.time()),'topology':'two official clients + unmodified upstream local TLS coordinator fixture; UDP application port forwarding','payload_bytes':args.payload,'cases':[],
         'notes':['Separate application-gateway workload; not the same interface as the D2D/WireGuard in-memory TUN harness.','The TLS coordinator is the upstream test fixture, not a deployed product gateway. All credentials and destinations are local to this test.']}
try:
    coordinator=start([os.sys.executable,fixture,'--cert',runtime/'server.crt','--key',runtime/'server.key','--enrollment-ca',runtime/'ca.crt'],'coordinator')
    context=ssl.create_default_context(cafile=str(runtime/'ca.crt'));ready=False
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    for _ in range(50):
        if coordinator.poll()is not None:raise RuntimeError('Coordinator fixture exited; expected loopback ports 27180–27183 to be available')
        try:
            with opener.open('https://127.0.0.1:27183/healthz',timeout=.3)as response:
                if response.status==200:ready=True;break
        except Exception:time.sleep(.1)
    if not ready:raise RuntimeError('Local coordinator did not become ready')
    for transport in args.paths.split(','):
        stop=threading.Event();received=[0];clients=[]
        server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);server.bind(('127.0.0.1',0));server.settimeout(.2);server.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024);echo=server.getsockname()[1]
        def echo_loop():
            while not stop.is_set():
                try:
                    data,source=server.recvfrom(65535)
                    if data.startswith(b'D2DE'):server.sendto(data,source)
                    elif data.startswith(b'D2DT'):received[0]+=1
                except socket.timeout:pass
                except OSError:break
        thread=threading.Thread(target=echo_loop,daemon=True);thread.start();case={'underlay':transport,'status':'unavailable'}
        try:
            target=f'd2d-target-{transport}';source=f'd2d-source-{transport}';forward=available(socket.SOCK_DGRAM)
            for index,name in enumerate([target,source]):
                directory=runtime/name;directory.mkdir(exist_ok=True)
                rule={'AppName':'benchmark-udp','Protocol':'udp','SrcPort':forward,'PeerNode':target,'DstHost':'127.0.0.1','DstPort':echo,'BindIP':'127.0.0.1','UnderlayProtocol':transport,'PunchPriority':3 if transport=='tcp'else 4,'Enabled':1}
                cfg={'network':{'Node':name,'Token':token,'ServerHost':'127.0.0.1','ServerPort':27183,'ShareBandwidth':0,'PublicIPPort':available(socket.SOCK_DGRAM)},'CACertFile':str(runtime/'ca.crt'),'LogLevel':0,'apps':[]if index==0 else[rule]}
                file=directory/'config.json';file.write_text(json.dumps(cfg),encoding='utf-8')
                clients.append(start([binary,'run','--config',file,'--run-seconds','70'],name,directory))
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as client:
                client.bind(('127.0.0.1',0));client.settimeout(.4);deadline=time.monotonic()+35;ready=False
                while time.monotonic()<deadline:
                    if any(c.poll()is not None for c in clients):raise RuntimeError('Reference client exited; see private fixture logs')
                    data=b'D2DE'+secrets.token_bytes(60);client.sendto(data,('127.0.0.1',forward))
                    try:
                        if client.recv(4096)==data:ready=True;break
                    except (socket.timeout, ConnectionResetError):pass
                if not ready:raise RuntimeError('No forwarded UDP packet received within 35 seconds')
                values=[];lost=0;client.settimeout(1)
                for i in range(args.samples+20):
                    data=b'D2DE'+i.to_bytes(8,'big')+bytes(52);start_at=time.perf_counter_ns();client.sendto(data,('127.0.0.1',forward))
                    try:
                        if client.recv(4096)==data and i>=20:values.append((time.perf_counter_ns()-start_at)/1e6)
                    except (socket.timeout, ConnectionResetError):
                        if i>=20:lost+=1
                begin=received[0];sent=0;start_at=time.perf_counter();data=b'D2DT'+bytes(args.payload-4)
                while time.perf_counter()-start_at<args.seconds:client.sendto(data,('127.0.0.1',forward));sent+=1
                duration=time.perf_counter()-start_at;time.sleep(.35);rx=received[0]-begin
                case.update(status='ok',rtt_samples=len(values),rtt_timeouts=lost,rtt_p50_ms=quantile(values,.5),rtt_p95_ms=quantile(values,.95),rtt_p99_ms=quantile(values,.99),sent_packets=sent,received_packets=rx,throughput_seconds=duration,receive_goodput_mbps=rx*args.payload*8/(time.perf_counter()-start_at)/1e6,delivery_pct=100*rx/sent if sent else 0)
        except Exception as error:case['detail']=str(error)
        finally:
            stop.set();server.close();thread.join(timeout=1)
            for c in clients:
                if c.poll()is None:c.terminate()
            for c in clients:
                try:c.wait(timeout=5)
                except subprocess.TimeoutExpired:c.kill();c.wait()
        results['cases'].append(case);print(json.dumps(case),flush=True)
except Exception as error:results['setup_error']=str(error)
finally:
    for c in processes:
        if c.poll()is None:c.terminate()
    for c in processes:
        try:c.wait(timeout=5)
        except subprocess.TimeoutExpired:c.kill();c.wait()
    for f in logs:f.close()
out=pathlib.Path(args.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(results,indent=2),encoding='utf-8')
