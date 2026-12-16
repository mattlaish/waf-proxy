#!/usr/bin/env python3
"""Actual shipping retention panel + JS in Chromium with fake API. No WAF deployment."""
import os, pathlib, re
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parents[2]
s=(root/'static/admin.html').read_text()
html=s[s.index('    <section id="rg_panel"'):s.index('  <!-- ══ API SECURITY ══ -->')].rsplit('  </div>',1)[0]
js=s[s.index('  // E06.2 R13:'):s.index('  // End E06.2 R13.')]
css=''.join(re.findall(r'<style[^>]*>(.*?)</style>',s,re.S))
fixture='''
const $=id=>document.getElementById(id), actor='oidc:'+'a'.repeat(64), genesis='0'.repeat(64), hold='b'.repeat(32), target='c'.repeat(32);
let curUser={user:actor,role:'admin',can_review:true,scope:'global',auth_method:'oidc_mfa',scope_policy_required:true}, calls=[], mode='', pending, accept=true;
window.confirm=()=>accept;
let state={head:genesis,policy_days:7,revisions:[],holds:[],revision_limit:256,physical_deletion:'disabled',coverage:'local_persistent_security_metadata_only',advisory_only:true,custody_state:'committed',recovered_on_open:true};
function failure(status){const e=Error('fixture failure');e.status=status;throw e;}
async function api(path,opts,local){calls.push({path,opts,local});if(mode==='delay')return await new Promise(r=>pending=r);if(mode==='409')failure(409);if(mode==='403')failure(403);if(mode==='503')failure(503);if(mode==='timeout')throw Error('timeout');
 if(path.startsWith('/api/audit/retention/impact'))return {head:mode==='stale'?'f'.repeat(64):state.head,days:Number(path.split('=')[1]),as_of:'2026-12-08T00:00:00Z',total_rows:4,archived_rows:2,held_rows:2,held_archived_rows:1,age_eligible_unheld_rows:1,age_eligible_unheld_archived_rows:1,other_rows:1,advisory_only:true,physical_deletion:'disabled',coverage:state.coverage};
 if(opts.method==='POST'){const c=JSON.parse(opts.body);if(mode==='badcommit')return structuredClone(state);if(c.action==='set_policy')state.policy_days=c.days;if(c.action==='create_hold')state.holds.push({id:c.hold_id,target:c.target,target_id:c.target_id,active:true});if(c.action==='release_hold')state.holds.find(h=>h.id===c.hold_id).active=false;state.head=String(state.revisions.length+1).padStart(64,'0');state.revisions.push({number:state.revisions.length+1,at:'2026-12-08T00:00:00Z',actor,change:c,digest:state.head});}
 return structuredClone(state);}
'''
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('WAF_BROWSER_EXECUTABLE','/usr/bin/chromium'),headless=True,args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':390,'height':844});page.route('**/*',lambda route:route.abort());errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_content('<style>'+css+'</style>'+html);page.add_script_tag(content=fixture+js+'\nrgIdentityChanged();')
    def loc(k):return page.locator('#rg_'+k)
    def evaluate(expr):return page.evaluate(expr)
    def fill(k,v):loc(k).fill(v)
    def select(k,v):loc(k).select_option(v)
    def click(k):loc(k).click()
    def wait():page.wait_for_function('!rgBusy')
    def refresh():click('refresh');wait()
    def reason():fill('ticket','CASE-13');fill('reason','Reviewed <img src=x onerror=alert(1)>')
    def post():click('submit');wait()
    def count():return evaluate('calls.length')
    assert count()==0 and loc('submit').is_disabled() and loc('read').is_hidden();refresh();assert '7 days' in loc('summary').inner_text() and 'Recovered on open: yes' in loc('summary').inner_text() and evaluate('calls[0].path')=='/api/audit/retention';print('PASS explicit load, no poll, committed custody diagnostics')
    fill('preview_days','3650');click('preview');wait();assert 'Held: 2' in loc('impact').inner_text() and 'Not a deletion list' in loc('impact').inner_text() and evaluate('calls.at(-1).path')=='/api/audit/retention/impact?days=3650';fill('preview_days','6');n=count();click('preview');assert count()==n and 'whole days' in loc('impact').inner_text();print('PASS read-only exact preview and validation')
    fill('days','30');reason();evaluate('accept=false');n=count();post();assert count()==n;evaluate('accept=true');post();assert evaluate('JSON.parse(calls.at(-1).opts.body)')==dict(expected_head='0'*64,action='set_policy',ticket='CASE-13',reason='Reviewed <img src=x onerror=alert(1)>',days=30);assert '30 days' in loc('summary').inner_text() and 'confirmed' in loc('status').inner_text() and loc('revisions').locator('img').count()==0 and '<img' in loc('revisions').inner_text();print('PASS single actor policy submit, cancellation and text-only revision history')
    select('action','create_hold');click('generate');assert re.fullmatch('[0-9a-f]{32}',loc('id').input_value());fill('id','b'*32);select('target','incident');fill('target_id','c'*32);reason();post();assert evaluate('JSON.parse(calls.at(-1).opts.body).target_id')=='c'*32 and 'Active' in loc('holds').inner_text();assert '1 active holds' in loc('summary').inner_text();print('PASS exact incident hold and active inventory')
    # All-scope payload must omit any prior target ID.
    fill('id','d'*32);select('target','all');reason();post();assert 'target_id' not in evaluate('JSON.parse(calls.at(-1).opts.body)');assert loc('holds').locator('tr').count()==2;print('PASS global hold omits hidden target')
    select('action','release_hold');select('release_id','b'*32);reason();post();assert evaluate('JSON.parse(calls.at(-1).opts.body).hold_id')=='b'*32 and 'Released' in loc('holds').inner_text() and loc('release_id').locator('option').count()==2;print('PASS explicit release, no deletion, other hold remains active')
    select('action','set_policy');fill('days','40');reason();evaluate('mode="409"');n=count();post();assert count()==n+1 and 'conflict' in loc('status').inner_text() and loc('read').is_hidden() and loc('submit').is_disabled();evaluate('rgSubmit()');assert count()==n+1;evaluate('mode=""');refresh();print('PASS conflict clears head, no auto retry')
    fill('days','40');reason();evaluate('mode="timeout"');post();assert 'not confirmed' in loc('status').inner_text() and loc('submit').is_disabled();evaluate('mode=""');refresh();fill('days','40');reason();evaluate('mode="badcommit"');post();assert 'not confirmed' in loc('status').inner_text();evaluate('mode=""');refresh();print('PASS uncertain or unconfirmed commit requires refresh')
    evaluate('mode="stale"');click('preview');wait();assert 'changed during preview' in loc('status').inner_text() and loc('read').is_hidden();evaluate('mode=""');refresh();evaluate('mode="503"');click('preview');wait();assert 'Impact unavailable' in loc('status').inner_text() and loc('read').is_hidden();evaluate('mode=""');refresh();print('PASS stale preview and unavailable governance clear snapshot')
    evaluate('mode="403"');fill('days','50');reason();post();assert loc('submit').is_disabled() and loc('read').is_hidden();evaluate('mode="";curUser.role="reviewer";rgIdentityChanged()');refresh();assert loc('editor').is_hidden() and loc('preview').is_enabled();n=count();evaluate('rgSubmit()');assert count()==n;print('PASS backend denial, Reviewer read only')
    for role in ['operator','viewer','admin']:
        evaluate(f'curUser.role="{role}";curUser.can_review={str(role!="viewer").lower()};rgIdentityChanged()')
        if role=='operator':refresh();assert loc('editor').is_hidden()
        if role=='viewer':assert loc('panel').is_hidden()
    for field,value in [('scope','site'),('auth_method','password'),('scope_policy_required',False),('user','root')]:
        import json
        evaluate('curUser={user:actor,role:"admin",can_review:true,scope:"global",auth_method:"oidc_mfa",scope_policy_required:true};curUser['+json.dumps(field)+']='+json.dumps(value)+';rgIdentityChanged()');n=count();evaluate('rgRefresh()');assert count()==n and loc('panel').is_hidden()
    print('PASS operator read-only and denied identities never call governance')
    evaluate('curUser={user:actor,role:"admin",can_review:true,scope:"global",auth_method:"oidc_mfa",scope_policy_required:true};rgIdentityChanged();mode="delay";void rgRefresh()');page.wait_for_function('typeof pending==="function"');n=count();evaluate('rgRefresh();rgPreview();rgSubmit()');assert count()==n;evaluate('curUser=null;rgIdentityChanged();pending(structuredClone(state))');page.wait_for_timeout(30);assert loc('panel').is_hidden() and loc('summary').inner_text()=='' and loc('revisions').locator('tr').count()==0;print('PASS single in-flight, identity loss and late response isolation')
    evaluate('curUser={user:actor,role:"admin",can_review:true,scope:"global",auth_method:"oidc_mfa",scope_policy_required:true};rgIdentityChanged();mode=""');refresh();select('action','create_hold');fill('id','b'*32);reason();n=count();post();assert count()==n;fill('id','e'*32);fill('reason','測'*81);post();assert count()==n;print('PASS duplicate hold ID and UTF-8 byte limit')
    # Additional precise scopes and invalid target validation, exact mutation keys.
    fill('reason','Evidence hold');select('target','request');fill('target_id','invalid');n=count();post();assert count()==n
    fill('target_id','f'*32);post();assert evaluate('JSON.parse(calls.at(-1).opts.body).target')=='request'
    fill('id','1'*32);select('target','event');fill('target_id','2'*32);reason();post();assert evaluate('JSON.parse(calls.at(-1).opts.body).target_id')=='2'*32
    print('PASS request/event scopes and invalid target rejection')
    select('action','set_policy');fill('days','70');reason();evaluate('mode="delay";void rgSubmit()');page.wait_for_function('rgBusy');n=count();evaluate('rgSubmit();rgRefresh();rgPreview()');assert count()==n
    evaluate('curUser=null;rgIdentityChanged();pending(structuredClone(state))');page.wait_for_timeout(30);assert loc('panel').is_hidden() and loc('revisions').locator('tr').count()==0
    print('PASS duplicate mutation suppressed and late POST cannot repopulate signed-out DOM')
    evaluate('curUser={user:actor,role:"admin",can_review:true,scope:"global",auth_method:"oidc_mfa",scope_policy_required:true};rgIdentityChanged();mode="503"');refresh();assert 'unavailable' in loc('status').inner_text() and loc('submit').is_disabled()
    evaluate('mode=""');refresh()
    for width in (390,1440):
        page.set_viewport_size({'width':width,'height':844});assert evaluate('document.documentElement.scrollWidth<=innerWidth'),width
    print('PASS failed refresh disables writes and 390/1440px panel has no page overflow')
    assert not errors,errors
    browser.close()
