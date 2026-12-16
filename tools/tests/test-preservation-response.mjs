import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {webcrypto} from 'node:crypto';
import vm from 'node:vm';
const dir=process.argv[2];
const s=readFileSync(new URL('../../static/admin.html',import.meta.url),'utf8');
const begin=s.indexOf('  async function rgHash('),end=s.indexOf('  function rgDownload(',begin);
assert(begin>=0&&end>begin);
const context=vm.createContext({crypto:webcrypto,Uint8Array,Response,rgBundleLimit:(36<<20)+8192,rgHead:v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v),cryptoAvailable:()=>true});
vm.runInContext(s.slice(begin,end)+'\nglobalThis.verify=rgReadExportResponse; globalThis.hash=rgHash;',context);
const raw=readFileSync(dir+'/synthetic-export.zip'),sha=readFileSync(dir+'/synthetic-export.sha256','utf8').trim();
const path='/api/audit/retention/export';
const headers={'Content-Type':'application/zip','Content-Length':String(raw.length),'X-WAF-Preservation-SHA256':sha};
const response=(h={},b=raw)=>new Response(b,{headers:{...headers,...h}});
const accepted=await context.verify(response(),path,'POST');assert.equal(accepted.sha,sha);assert.deepEqual(Buffer.from(accepted.bytes),raw);assert.equal(await context.hash(raw),sha);console.log('PASS native Node WebCrypto exact actual-route ZIP bytes');
for(const [label,r,p,m] of [['digest',response({'X-WAF-Preservation-SHA256':'f'.repeat(64)}),path,'POST'],['short',response({'Content-Length':String(raw.length+1)}),path,'POST'],['overrun',response({'Content-Length':String(raw.length-1)}),path,'POST'],['oversize',response({'Content-Length':String((36<<20)+8193)}),path,'POST'],['wrong type',response({'Content-Type':'application/json'}),path,'POST'],['wrong route',response(),'/api/audit','POST'],['wrong method',response(),path,'GET']]){await assert.rejects(context.verify(r,p,m));console.log('PASS reject '+label);}
