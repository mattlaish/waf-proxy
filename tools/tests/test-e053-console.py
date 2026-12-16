#!/usr/bin/env python3
"""Actual Chromium DOM, shipping review fragment and JS; fake API, no WAF/IdP."""
import json
import os
import pathlib
import re
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parents[2]
s=(root/'static/admin.html').read_text()
fragment=s[s.index('  <div id="view-policy-review"'):s.index('  <div id="view-api"')]
review=s[s.index('  // E05.3: version-specific review'):s.index('  // ── tabs ──')]
helpers=s[s.index('  function stableConfig('):s.index('  function snapshotEditors(')]
fixture='''
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let curUser={user:'author',role:'operator',auth_method:'oidc_mfa',scope:'global',scope_policy_required:true,can_review:true,can_edit_config:true};
let pending={version:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',author:'author',state:'pending',expires_at:new Date(Date.now()+600000).toISOString(),base_sha256:'base',target_sha256:'target',before:{engine_mode:'DetectionOnly'},after:{engine_mode:'On',note:'<img src=x onerror=alert(1)>'}};
let healthy=true, calls=[], failure=false, applyFailure=false;
let activeProjection={engine_mode:'DetectionOnly',policies:[],sites:[{name:'shop',page_policies:[]},{name:'other',page_policies:[{path:'/keep',match:'exact'}]}]};
async function api(path,opts={}){calls.push([path,opts]);if(opts.method==='POST'){if(failure)throw Error('injected failure');const body=JSON.parse(opts.body);if(path==='/api/policy-review'){pending={version:'a'.repeat(32),author:curUser.user,state:'pending',expires_at:new Date(Date.now()+600000).toISOString(),base_sha256:body.base_sha256,target_sha256:'target',before:activeProjection,after:body.policy,emergency:body.emergency};return pending;}if(applyFailure)throw Error('injected apply failure');if(body.action==='apply'){activeProjection=pending.after;pending={...pending,state:'applied'};return pending;}return {ok:true};}if(path==='/api/policy-review')return {active:activeProjection,base_sha256:'base',review:pending,authorization_mode:'single_actor'};return {journal_healthy:healthy,versions:[{version:pending.version,state:pending.state,has_snapshot:true}],snapshot:{proposal:pending,state:pending.state}};}
function navigateView(){return Promise.resolve()}function toast(){}
window.confirm=()=>true;
'''
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('WAF_BROWSER_EXECUTABLE','/usr/bin/chromium'),headless=True,args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':390,'height':844})
    page.route('**/*',lambda route:route.abort())
    errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_content('<button id="pr_open"></button>'+fragment)
    page.add_script_tag(content=fixture+helpers+review)
    page.evaluate('refreshPolicyReview()')
    assert page.locator('#pr_approve').is_enabled() and page.locator('#pr_optional').is_disabled() and page.locator('#pr_reject').is_disabled()
    assert page.locator('#pr_withdraw').is_enabled() and page.locator('#pr_submit').is_enabled()
    assert page.locator('#pr_diff').inner_text().find('engine_mode')>=0
    assert page.locator('#pr_after img').count()==0 and page.locator('#pr_diff img').count()==0
    print('PASS author actions / exact diff / text-safe rendering')
    page.locator('#pr_candidate').fill('{"engine_mode":"On"}')
    page.evaluate('prMutation("submit")')
    body=page.evaluate('JSON.parse(calls.at(-1)[1].body)')
    assert body=={'base_sha256':'base','policy':{'engine_mode':'On'},'replace_version':'a'*32,'replace_target_sha256':'target'}
    assert page.locator('#pr_submit').is_disabled()
    print('PASS exact replacement payload / post-mutation disabled')
    page.evaluate('curUser={...curUser,user:"reviewer",can_edit_config:false};refreshPolicyReview()')
    assert page.locator('#pr_approve').is_disabled() and page.locator('#pr_optional').is_enabled() and page.locator('#pr_reject').is_enabled()
    assert page.locator('#pr_submit').is_disabled() and page.locator('#pr_withdraw').is_disabled()
    page.locator('#pr_versions').select_option('a'*32)
    page.evaluate('$("pr_inspect").onclick()')
    assert 'target' in page.locator('#pr_history').inner_text()
    print('PASS reviewer controls / historical snapshot inspection')
    page.evaluate('failure=true;prMutation("optional")')
    assert page.evaluate('JSON.parse(calls.at(-1)[1].body)')=={'version':'a'*32,'target_sha256':'target','action':'approve'}
    assert 'uncertain' in page.locator('#pr_status').inner_text() and page.locator('#pr_optional').is_disabled()
    before=page.evaluate('calls.length');page.evaluate('prMutation("optional")');assert page.evaluate('calls.length')==before
    print('PASS exact approval payload / uncertain response / no replay')
    page.evaluate('healthy=false;refreshPolicyReview()')
    assert page.locator('#pr_approve').is_disabled() and page.locator('#pr_submit').is_disabled()
    page.evaluate('healthy=true;pending.expires_at=new Date(Date.now()-1000).toISOString();refreshPolicyReview()')
    assert page.locator('#pr_approve').is_disabled()
    page.evaluate('pending.expires_at=new Date(Date.now()+600000).toISOString();pending.emergency={ticket:"INC-123",reason:"test incident"};refreshPolicyReview()')
    assert page.locator('#pr_approve').is_disabled() and page.locator('#pr_reject').is_enabled()
    assert 'INC-123' in page.locator('#pr_current').inner_text()
    page.evaluate('curUser={...curUser,role:"admin",user:"author",can_edit_config:true};refreshPolicyReview()')
    assert page.locator('#pr_approve').is_enabled()
    print('PASS emergency proposal displayed / same administrator apply UI')
    page.evaluate('curUser={...curUser,user:"author",role:"admin",can_edit_config:true};failure=false;refreshPolicyReview()')
    page.locator('#pr_emergency').check()
    assert page.locator('#pr_ticket').is_enabled()
    before=page.evaluate('calls.length');page.evaluate('prMutation("submit")');assert page.evaluate('calls.length')==before
    page.locator('#pr_ticket').fill('INC-123');page.locator('#pr_reason').fill('test incident')
    page.evaluate('prMutation("submit")')
    assert page.evaluate('JSON.parse(calls.at(-1)[1].body).emergency')=={'ticket':'INC-123','reason':'test incident'}
    assert page.locator('#pr_submit').is_disabled()
    print('PASS emergency metadata required / exact submission payload')
    page.evaluate('refreshPolicyReview();')
    assert page.locator('#pr_approve').is_enabled()
    page.evaluate('prMutation("approve")')
    assert page.evaluate('JSON.parse(calls.at(-1)[1].body).action')=='apply'
    print('PASS same-actor apply exact version payload')
    # Exercise the exact helper called by graphical Save/Delete/Undo.
    page.evaluate('activeProjection={engine_mode:"On",policies:[],sites:[{name:"shop",page_policies:[]},{name:"other",page_policies:[{path:"/keep",match:"exact"}]}]};pending.state="applied";calls=[];curUser.role="operator";')
    page.evaluate('applyLegacyPageChange("shop","/login","exact",null,{path:"/login",match:"exact",mode:"On"})')
    assert page.evaluate('activeProjection.sites[0].page_policies')==[{'path':'/login','match':'exact','mode':'On'}]
    assert page.evaluate('activeProjection.sites[1].page_policies')==[{'path':'/keep','match':'exact'}]
    assert page.evaluate('calls.filter(c=>c[1].method==="POST").map(c=>c[0])')==['/api/policy-review','/api/policy-review/decision']
    page.evaluate('applyLegacyPageChange("shop","/login","exact",{path:"/login",match:"exact",mode:"On"},{path:"/login",match:"exact",mode:"DetectionOnly"})')
    assert page.evaluate('activeProjection.sites[0].page_policies[0].mode')=='DetectionOnly'
    page.evaluate('applyLegacyPageChange("shop","/login","exact",{path:"/login",match:"exact",mode:"DetectionOnly"},null)')
    assert page.evaluate('activeProjection.sites[0].page_policies')==[]
    print('PASS graphical page helper create/update/delete and other-site preservation')
    assert 'changed' in page.evaluate('applyLegacyPageChange("shop","/login","exact",{path:"/login"},null).catch(e=>e.message)')
    page.evaluate('pending.state="pending"')
    assert 'already pending' in page.evaluate('applyLegacyPageChange("shop","/login","exact",null,{path:"/login",match:"exact"}).catch(e=>e.message)')
    page.evaluate('pending.state="applied";applyFailure=true;calls=[]')
    assert 'do not retry' in page.evaluate('applyLegacyPageChange("shop","/login","exact",null,{path:"/login",match:"exact"}).catch(e=>e.message)')
    assert page.evaluate('calls.filter(c=>c[1].method==="POST").length')==2
    print('PASS stale page, pending draft and uncertain apply refusal without fallback')
    assert not errors,errors
    print('PASS unhealthy journal and expired proposal disable actions')
    browser.close()
