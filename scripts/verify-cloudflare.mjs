import { writeFileSync, readFileSync } from 'node:fs';
import { request } from 'node:https';
import { createHash } from 'node:crypto';
const relay='wss://dots2dots-relay.hurryos.workers.dev';
const base=relay.replace(/^wss:/,'https:');
const upgrade={Upgrade:'websocket',Connection:'Upgrade','Sec-WebSocket-Version':'13','Sec-WebSocket-Key':'dGhlIHNhbXBsZSBub25jZQ=='};
const path='/connect?network='+'0'.repeat(64)+'&node='+'1'.repeat(32);
function get(path, headers={}) {
  return new Promise((resolve,reject)=>{
    const req=request(base+path,{headers,timeout:15000},res=>{
      let body='';res.on('data',b=>body+=b);res.on('end',()=>resolve({status:res.statusCode,body,automatic_ticket_present:typeof res.headers['x-d2d-admission']==='string'}));
    });req.on('error',reject);req.on('timeout',()=>req.destroy(new Error('timeout')));req.end();
  });
}
const [health,anonymous,invalid]=await Promise.all([get('/health'),get(path,upgrade),get(path,{...upgrade,Authorization:'Bearer invalid-test-token'})]);
if(health.status!==200||anonymous.status!==401||!anonymous.automatic_ticket_present||invalid.status!==401)throw new Error('Relay admission check failed');
const bundle=readFileSync(new URL('../workers/relay/deployed/worker-0.1.5.js',import.meta.url));
const report={date:'2026-12-05',relay_url:relay,health,anonymous,invalid_token:invalid,automatic_admission:true,
  compatibility_date:'2026-11-01',max_peers:128,bytes_per_second:4194304,admission_ticket_seconds:120,admission_attempts_per_ip_per_minute:30,
  durable_object_class:'NetworkRoom',durable_object_storage:'sqlite',relay_token_binding:'server-side secret_text',workers_dev_enabled:true,preview_urls_enabled:false,
  deployed_bundle_sha256:createHash('sha256').update(bundle).digest('hex')};
writeFileSync(new URL('../reports/cloudflare-health-latest.json',import.meta.url),JSON.stringify(report,null,2));
const info='Dots2Dots 0.1.5 连接说明\n\n中继服务器地址只需填写：\n'+relay+'\n\n软件自动协商连接凭据，不需要 token 或 # 后缀。\n加入同一网络的设备填写相同的虚拟网络名与密码。\n';
writeFileSync(new URL('../dist/CONNECTION.txt',import.meta.url),info);
writeFileSync(new URL('../dist/PRIVATE-CONNECTION.txt',import.meta.url),info);
console.log(JSON.stringify({relay_url:relay,health:health.status,automatic_ticket:anonymous.automatic_ticket_present,invalid_token:invalid.status}));
