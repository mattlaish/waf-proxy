#!/usr/bin/env python3
"""Shipping R13/R15 UI + real API transport in Chromium, replaying captured synthetic Go route responses; no live WAF."""
import json
import hashlib
import os
import pathlib
import re
import sys
import zipfile
from playwright.sync_api import sync_playwright

root = pathlib.Path(__file__).resolve().parents[2]
fixture = pathlib.Path(sys.argv[1])
raw = (fixture / 'synthetic-export.zip').read_bytes()
digest = (fixture / 'synthetic-export.sha256').read_text().strip()
inventory = json.loads((fixture / 'synthetic-inventory.json').read_text())
audit = json.loads((fixture / 'synthetic-audit.json').read_text())
prepared = next(e for e in audit if e['action'] == 'retention_preservation.export_prepared' and digest in e['detail'])
with zipfile.ZipFile(fixture / 'synthetic-export.zip') as z:
    manifest = json.loads(z.read('manifest.json'))
assert manifest['head'] == inventory['head'] and manifest['segment']['source_sha256'] == inventory['segments'][0]['source_sha256']
actor = prepared['user']
r16raw = (fixture / 'r16-export.zip').read_bytes()
r16 = json.loads((fixture / 'r16-receipt.json').read_text())
capacity = json.loads((fixture / 'r18-capacity.json').read_text())
r27 = json.loads((fixture / 'r27-preparation.json').read_text())
r27record = json.loads((fixture / 'r27-registry.json').read_text())
r27request = json.loads((fixture / 'r27-request.json').read_text())
r27pub = (fixture / 'r27-public.der').read_bytes()
r27signed = (fixture / 'r27-receipt.json').read_bytes()
assert r27record['external_signature']['request']==r27request

r16reported = json.loads((fixture / 'r16-reported.json').read_text())
assert hashlib.sha256(r16raw).hexdigest() == r16['bundle_sha256'] == r16reported['bundle_sha256']
assert r16['preparation']['event_id'] == r16reported['preparation']['event_id']
state = dict(head=inventory['head'], policy_days=inventory['policy_days'], revisions=[], holds=[], revision_limit=256, physical_deletion='disabled', coverage=inventory['coverage'], advisory_only=True, custody_state='committed', recovered_on_open=False)
s = (root / 'static/admin.html').read_text()
html = s[s.index('    <section id="rg_panel"'):s.index('  <!-- ══ API SECURITY ══ -->')].rsplit('  </div>', 1)[0]
js = s[s.index('  // E06.2 R13:'):s.index('  // End E06.2 R13.')]
transport = s[s.index('  async function api('):s.index('  // The server returns a saved draft')]
css = ''.join(re.findall(r'<style[^>]*>(.*?)</style>', s, re.S))
bootstrap = f'''
const $=id=>document.getElementById(id), actor={json.dumps(actor)};
let curUser={{user:actor,role:'admin',can_review:true,scope:'global',auth_method:'oidc_mfa',scope_policy_required:true}};
const uxState={{pending:new Set()}}, getToken=()=>"synthetic-test-token", requiredCapability=()=>"", hasCapability=()=>true;
function resourceSuccess(){{}} function resourceFailure(){{}} function noteServerDraft(){{}}
function showGate(){{curUser=null;rgOwner="";rgClear();}}
window.confirm=()=>true;
'''
# The managed browser blocks HTTPS navigation in this environment. Do not change its policy.
# Use the shipping transport against in-memory Response objects; Python is the independent
# SHA-256 adapter for this insecure fixture only. Production still requires native Web Crypto.
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get('WAF_BROWSER_EXECUTABLE','/usr/bin/chromium'), headless=True, args=['--no-sandbox'])
    page = browser.new_page(viewport={'width':390,'height':844}, accept_downloads=True)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    downloads = []
    page.on('download', lambda d: downloads.append(d))
    page.set_content('<style>'+css+'</style>'+html)
    page.add_script_tag(content=bootstrap+transport+js+'\nrgIdentityChanged();')
    page.evaluate('''data=>{window.fixture=data;window.calls=[];window.mode={inventory:"normal",export:"normal",audit:"normal",registry:"normal",capacity:"normal",external:"normal"};
      Object.defineProperty(window,"sessionStorage",{value:{removeItem(){}}});
      window.fetch=async (path,opts)=>{
        calls.push([opts.method||"GET",path,opts.body??null]);if(opts.headers.Authorization!=="Bearer synthetic-test-token")throw Error("missing fixture auth");
        const resp=v=>new Response(JSON.stringify(v),{headers:{"Content-Type":"application/json"}});
        if(path==="/api/audit/retention")return resp(fixture.state);
        if(path==="/api/audit/retention/inventory"){
          const v=structuredClone(fixture.inventory),x=v.segments[0];if(mode.inventory==="stale")v.head="f".repeat(64);
          if(mode.inventory==="bad_count")x.held_rows++;if(mode.inventory==="empty"){x.other_rows+=x.held_rows;x.held_rows=0;}return resp(v);
        }
        if(path==="/api/audit/retention/export"){
          const m=mode.export;if(["409","403","401"].includes(m))return new Response("synthetic refusal",{status:Number(m)});if(m==="network")throw Error("synthetic network failure");if(m==="abort")throw new DOMException("synthetic aborted request","AbortError");
          const headers={"Content-Type":"application/zip","Content-Length":String(fixture.raw.length),"X-WAF-Preservation-SHA256":fixture.digest,"Cache-Control":"no-store"};
          if(m==="digest")headers["X-WAF-Preservation-SHA256"]="f".repeat(64);if(m==="type")headers["Content-Type"]="application/json";if(m==="missing")delete headers["X-WAF-Preservation-SHA256"];if(m==="oversize")headers["Content-Length"]=String((36<<20)+8193);
          return new Response(Uint8Array.from(fixture.raw),{headers});
        }
        if(path==="/api/audit/retention/receipt?capacity=1"){
          if(mode.capacity==="denied")return new Response("denied",{status:403});
          const v=structuredClone(fixture.capacity);if(mode.capacity==="invalid")v.archived_groups=3;return resp(v);
        }
        if(path==="/api/audit/retention/receipt?external=1&bundle_sha256="+fixture.r27.bundle_sha256){
          if(mode.external==="denied")return new Response("denied",{status:403});if(mode.external==="network")throw Error("lost response");
          const v=structuredClone(fixture.r27record);if(mode.external==="wrong")v.external_signature.request.receiver_id="wrong";return resp(v);
        }
        if(path==="/api/audit/retention/receipt?bundle_sha256="+fixture.r27.bundle_sha256)return resp(fixture.r27);
        if(path.startsWith("/api/audit/retention/receipt?")){
          const m=mode.registry;if(m==="missing"||path!=="/api/audit/retention/receipt?bundle_sha256="+fixture.r16.bundle_sha256)return new Response("not found",{status:404});if(m==="denied")return new Response("denied",{status:403});
          const v=structuredClone(m==="reported"?fixture.r16reported:fixture.r16);if(m==="malformed")v.external_receipt="verified";if(m==="bad_binding")v.source_sha256="f".repeat(64);return resp(v);
        }
        if(path==="/api/audit/retention/receipt"){
          if(mode.registry==="post_failure")throw Error("fixture lost response");if(mode.registry==="conflict")return new Response("conflict",{status:409});return resp(fixture.r16reported);
        }
        if(path==="/api/audit?limit=200"){
          const m=mode.audit,p=fixture.prepared;let v=structuredClone(fixture.audit);
          if(m==="absent")v=[];if(m==="duplicate")v.push(structuredClone(p));if(m==="nondurable")v=[{...p,durable:false}];if(m==="truncated")v=[{...p,truncated:true}];if(m==="malformed")v=[{...p,detail:p.detail+" extra"}];if(m==="denied")return new Response("denied",{status:403});return resp(v);
        }throw Error("unexpected path");
      };
    }''',dict(raw=list(raw),digest=digest,inventory=inventory,audit=audit,prepared=prepared,state=state,r16=r16,r16reported=r16reported,capacity=capacity,r27=r27,r27record=r27record))
    assert not page.evaluate('cryptoAvailable()'), 'fixture should not claim native secure-context crypto'
    page.evaluate('rgState=fixture.state;rgInventory=fixture.inventory;rgControls();')
    assert page.locator('#rg_export').is_disabled() and page.locator('#rg_receipt_check').is_disabled()
    page.evaluate('rgClear()');print('PASS insecure context denies binary export and receipt verification')
    page.expose_function('fixtureDigest',lambda values:list(hashlib.sha256(bytes(values)).digest()))
    page.evaluate('Object.defineProperty(crypto,"subtle",{value:{digest:async (alg,bytes)=>Uint8Array.from(await fixtureDigest(Array.from(new Uint8Array(bytes.buffer||bytes,bytes.byteOffset||0,bytes.byteLength)))).buffer}});rgControls()')
    def setmode(key,value):page.evaluate('([k,v])=>mode[k]=v',[key,value])
    def count():return page.evaluate('calls.length')
    def lastcall():return page.evaluate('calls.at(-1)')
    def loc(k):return page.locator('#rg_'+k)
    def click(k):loc(k).click()
    def fill(k,v):loc(k).fill(v)
    def wait():page.wait_for_function('!rgBusy')
    def text(k):return loc(k).inner_text()
    def refresh():click('refresh');wait()
    def inv():click('inv_refresh');wait()
    def identity(role='admin'):
        page.evaluate('(role)=>{curUser={user:actor,role,can_review:role!=="viewer",scope:"global",auth_method:"oidc_mfa",scope_policy_required:true};rgIdentityChanged()}',role)
    def prepare():
        inv();loc('export_segment').select_option('0');fill('export_ticket',manifest['ticket']);fill('export_reason',manifest['reason'])
    def pick(payload=raw,expected=digest):
        loc('receipt_file').set_input_files({'name':'saved.zip','mimeType':'application/zip','buffer':payload});fill('receipt_digest',expected)
    def verify():click('receipt_check');wait()
    assert page.evaluate('cryptoAvailable()') and count()==0 and loc('preservation').is_hidden()
    refresh();inv();assert 'Advisory only' in text('inv_status') and inventory['segments'][0]['source_sha256'] in text('inv_rows');assert loc('inv_rows').locator('tr').count()==len(inventory['segments']);print('PASS explicit bounded actual-route inventory')
    setmode('inventory','stale');inv();assert 'stale' in text('inv_status') and loc('export').is_disabled();setmode('inventory','bad_count');inv();assert loc('export').is_disabled();setmode('inventory','normal');print('PASS stale head and invalid counts fail closed')
    setmode('inventory','empty');inv();assert loc('export_segment').locator('option').count()==1 and loc('export').is_disabled();setmode('inventory','normal');print('PASS no held rows cannot export')
    prepare();page.evaluate('window.confirm=()=>false');n=count();click('export');wait();assert count()==n;page.evaluate('window.confirm=()=>true');fill('export_reason','測'*81);click('export');wait();assert count()==n;fill('export_reason',manifest['reason']);print('PASS confirmation and bounded UTF-8 validation')
    with page.expect_download() as result:click('export')
    download=result.value;wait();assert pathlib.Path(download.path()).read_bytes()==raw and download.suggested_filename=='waf-preservation-segment-0.zip';assert digest in text('export_status') and 'not confirmed saved' in text('export_status') and loc('export').is_disabled()
    assert json.loads(lastcall()[2])=={'expected_head':inventory['head'],'segment':0,'source_sha256':inventory['segments'][0]['source_sha256'],'ticket':manifest['ticket'],'reason':manifest['reason']};assert loc('receipt_digest').input_value()=='';print('PASS exact export POST, real verified browser download, independent digest not auto-filled')
    pick(pathlib.Path(download.path()).read_bytes());verify();assert 'Unique durable preparation audit match: '+prepared['event_id'] in text('receipt_status') and 'NOT VERIFIED' in text('receipt_status') and 'Local file SHA-256 MATCH' in text('receipt_status');assert lastcall()==['GET','/api/audit?limit=200',None];print('PASS actual saved bytes and actual Go route audit correlation, no upload')
    pick(raw+b'altered');n=count();verify();assert 'mismatch' in text('receipt_status') and count()==n;print('PASS modified file refuses before audit lookup')
    pick();
    for m in ('absent','duplicate','nondurable','truncated','malformed'):
        setmode('audit',m);verify();assert 'not uniquely matched' in text('receipt_status') and 'NOT VERIFIED' in text('receipt_status')
    setmode('audit','denied');verify();assert 'SHA-256 MATCH' in text('receipt_status') and 'audit unavailable' in text('receipt_status');setmode('audit','normal');print('PASS absent/duplicate/non-durable/truncated/malformed/denied preparation evidence is not a receipt')
    for m in ('digest','type','missing','oversize','409','403','network','abort'):
        setmode('export',m);prepare();n=count();d=len(downloads);click('export');wait();assert count()==n+1 and len(downloads)==d and 'no automatic retry' in text('export_status') and loc('export').is_disabled(),m
    setmode('export','normal');print('PASS binary validation, network, conflict and refusal never download or retry')
    # Exercise exact reader with declared-length mismatch independent of browser HTTP framing.
    assert page.evaluate('''async ({digest})=>{const r=new Response(new Uint8Array([1,2]),{headers:{"Content-Type":"application/zip","Content-Length":"3","X-WAF-Preservation-SHA256":digest}});try{await rgReadExportResponse(r,"/api/audit/retention/export","POST");return false}catch(e){return true}}''',{'digest':digest});print('PASS incomplete stream rejected')
    identity('reviewer');refresh();inv();assert loc('export_editor').is_hidden();n=count();page.evaluate('rgExport();rgCheckReceipt()');assert count()==n;identity('operator');refresh();inv();assert loc('export_editor').is_hidden();identity('viewer');assert loc('panel').is_hidden();print('PASS Reviewer/Operator inventory only and Viewer denied')
    identity();refresh();prepare();setmode('export','401');click('export');wait();assert loc('panel').is_hidden() and text('export_status')=='' and text('receipt_status')=='';setmode('export','normal');print('PASS session expiry clears sensitive state')
    identity();refresh();prepare();page.evaluate('''window.originalFetch=window.fetch;window.fetch=(...args)=>args[0]==='/api/audit/retention/export'?new Promise(r=>window.pendingExport=r):originalFetch(...args);void rgExport()''');page.wait_for_function('typeof pendingExport==="function"');n=count();d=len(downloads);page.evaluate('rgExport();rgLoadInventory();rgCheckReceipt()');assert count()==n;page.evaluate('''({raw,digest})=>{showGate();pendingExport(new Response(Uint8Array.from(raw),{headers:{"Content-Type":"application/zip","Content-Length":String(raw.length),"X-WAF-Preservation-SHA256":digest}}));}''',{'raw':list(raw),'digest':digest});page.wait_for_function('uxState.pending.size===0');assert len(downloads)==d and loc('panel').is_hidden() and text('export_status')=='';page.evaluate('()=>{window.fetch=originalFetch;}');print('PASS duplicate suppression and late export response after logout cannot download')
    identity();refresh();pick();page.evaluate('''window.originalFetch=window.fetch;window.fetch=(...args)=>args[0]==='/api/audit?limit=200'?new Promise(r=>window.pendingAudit=r):originalFetch(...args);void rgCheckReceipt()''');page.wait_for_function('typeof pendingAudit==="function"');page.evaluate('''audit=>{showGate();pendingAudit(new Response(JSON.stringify(audit),{headers:{"Content-Type":"application/json"}}));}''',audit);page.wait_for_timeout(50);assert loc('panel').is_hidden() and text('receipt_status')=='' and loc('receipt_file').input_value()=='' and loc('receipt_digest').input_value()=='';page.evaluate('()=>{window.fetch=originalFetch;}');print('PASS late receipt audit response after logout cannot repopulate state')
    identity();refresh();prepare();
    for width in (390,1440):
        page.set_viewport_size({'width':width,'height':844});assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
    print('PASS mobile/desktop overflow check')
    # R16 actual shipping record responses from the Go route, not fabricated success.
    r16sha=r16['bundle_sha256'];pick(r16raw,r16sha);n=count();click('receipt_lookup');wait();assert count()==n+1 and lastcall()==['GET','/api/audit/retention/receipt?bundle_sha256='+r16sha,None] and 'Local match not reported' in text('registry_status');print('PASS R16 historical exact digest lookup independent of recent audit')
    pick(r16raw+b'altered',r16sha);n=count();click('receipt_report');wait();assert count()==n and 'mismatch' in text('registry_status');print('PASS R16 mismatch refuses before registry request')
    pick(r16raw,r16sha);page.evaluate('window.confirm=()=>false');n=count();click('receipt_report');wait();assert count()==n+1;page.evaluate('window.confirm=()=>true');n=count();click('receipt_report');wait();assert count()==n+2 and lastcall()[0:2]==['POST','/api/audit/retention/receipt'];assert json.loads(lastcall()[2])=={'bundle_sha256':r16sha,'preparation_event_id':r16['preparation']['event_id']};assert 'Operator-reported local SHA-256 match' in text('registry_status') and 'NOT VERIFIED' in text('registry_status');print('PASS R16 explicit single actor confirmation and metadata-only report')
    setmode('registry','reported');n=count();click('receipt_report');wait();assert count()==n+1 and 'Operator-reported' in text('registry_status');print('PASS R16 previously reported record no new POST')
    for mode in ('missing','denied','malformed','bad_binding'):
        setmode('registry',mode);n=count();click('receipt_report');wait();assert count()==n+1 and 'Operator-reported' not in text('registry_status')
    for mode in ('post_failure','conflict'):
        setmode('registry',mode);n=count();click('receipt_report');wait();assert count()==n+2 and 'not confirmed' in text('registry_status')
    setmode('registry','normal');print('PASS R16 invalid lookup and uncertain POST never retry or claim success')
    identity('reviewer');refresh();n=count();page.evaluate('rgRegistry(false);rgRegistry(true)');assert count()==n and loc('receipt_lookup').is_disabled() and loc('receipt_report').is_disabled();identity();refresh();pick(r16raw,r16sha)
    page.evaluate("window.originalFetch=window.fetch;window.fetch=(...args)=>args[0].startsWith('/api/audit/retention/receipt?')?new Promise(r=>window.pendingRegistry=r):originalFetch(...args);void rgRegistry(true)");page.wait_for_function('typeof pendingRegistry==="function"');n=count();page.evaluate('record=>{showGate();pendingRegistry(new Response(JSON.stringify(record),{headers:{"Content-Type":"application/json"}}));}',r16);page.wait_for_timeout(50);assert count()==n and text('registry_status')=='' and loc('receipt_digest').input_value()=='';print('PASS R16 unauthorized role and late lookup after logout cannot submit');page.evaluate('()=>{window.fetch=originalFetch;}')
    identity();refresh();n=count();click('receipt_capacity');wait();assert count()==n+1 and lastcall()==['GET','/api/audit/retention/receipt?capacity=1',None] and 'Receipts 513/2048' in text('capacity_status') and 'sealed groups 1/3' in text('capacity_status');print('PASS R18 actual route archived capacity snapshot')
    for m in ('invalid','denied'):
        setmode('capacity',m);click('receipt_capacity');wait();assert 'unavailable or invalid' in text('capacity_status') and '513/2048' not in text('capacity_status')
    setmode('capacity','normal');print('PASS R18 malformed or denied capacity not accepted')
    identity('reviewer');refresh();n=count();page.evaluate('rgReceiptCapacity()');assert count()==n and loc('receipt_capacity').is_disabled();identity();refresh();page.evaluate("window.originalFetch=window.fetch;window.fetch=(...args)=>args[0]==='/api/audit/retention/receipt?capacity=1'?new Promise(r=>window.pendingCapacity=r):originalFetch(...args);void rgReceiptCapacity()");page.wait_for_function('typeof pendingCapacity==="function"');page.evaluate('v=>{showGate();pendingCapacity(new Response(JSON.stringify(v),{headers:{"Content-Type":"application/json"}}));}',capacity);page.wait_for_timeout(50);assert text('capacity_status')=='' and loc('receipt_capacity').is_disabled();print('PASS R18 authorization and late capacity response logout isolation')
    page.evaluate('()=>{window.fetch=originalFetch;}');identity();refresh()
    def ext_inputs():
        fill('receipt_digest',r27['bundle_sha256']);fill('ext_receiver',r27request['receiver_id']);fill('ext_pin',r27request['receiver_key_sha256']);fill('ext_challenge',r27request['challenge'])
        loc('ext_key').set_input_files({'name':'public.der','mimeType':'application/octet-stream','buffer':r27pub})
        loc('ext_receipt').set_input_files({'name':'receipt.json','mimeType':'application/json','buffer':r27signed})
    ext_inputs();page.evaluate('window.confirm=()=>false');n=count();click('ext_import');wait();assert count()==n+1 and lastcall()[0]=='GET';page.evaluate('window.confirm=()=>true');n=count();click('ext_import');wait();assert count()==n+2 and lastcall()[0:2]==['POST','/api/audit/retention/receipt?external=1&bundle_sha256='+r27['bundle_sha256']] and json.loads(lastcall()[2])==r27request and 'signature recorded' in text('ext_status') and 'NOT VERIFIED' in text('ext_status');assert 'Operator-reported' in text('registry_status') and 'External receiver signature recorded' in text('registry_status');print('PASS R27 independent case fields, real signed fixture and explicit metadata-only import')
    for mode in ('denied','network','wrong'):
        setmode('external',mode);n=count();click('ext_import');wait();assert count()==n+2 and 'not confirmed' in text('ext_status')
    setmode('external','normal');fill('ext_pin','');n=count();click('ext_import');wait();assert count()==n and 'required' in text('ext_status');print('PASS R27 uncertain or invalid submission never retries or asserts success')
    identity('reviewer');refresh();n=count();page.evaluate('rgExternalImport()');assert count()==n and loc('ext_import').is_disabled();identity();refresh();ext_inputs()
    page.evaluate("window.originalFetch=window.fetch;window.fetch=(...args)=>args[0].startsWith('/api/audit/retention/receipt?bundle_sha256=')?new Promise(r=>window.pendingExternal=r):originalFetch(...args);void rgExternalImport()")
    page.wait_for_function('typeof pendingExternal==="function"');n=count();page.evaluate('v=>{showGate();pendingExternal(new Response(JSON.stringify(v),{headers:{"Content-Type":"application/json"}}));}',r27);page.wait_for_timeout(50);assert count()==n and loc('ext_key').input_value()=='' and loc('ext_pin').input_value()=='' and text('ext_status')=='';print('PASS R27 role and logout isolation')
    assert not errors,errors
    browser.close()
