#!/usr/bin/env python3
"""Shipping scoped audit fragment and code, real Chromium with fake API only."""
import os,pathlib
from playwright.sync_api import sync_playwright
s=(pathlib.Path(__file__).resolve().parents[2]/'static/admin.html').read_text()
fragment=s[s.index('<div class="wrap" id="scoped_wrap"'):s.index('<div class="wrap" id="wrap"')].replace('style="display:none"','',1).replace('id="scoped_audit" hidden','id="scoped_audit"')
script=s[s.index('  // E06.2 R4: isolated site reader'):s.index('  async function loadScopedPolicies(){')]
fixture='''const $=id=>document.getElementById(id);let calls=[],mode="ok",resolvePending;
const good={schema:"waf.audit.local.v1",coverage:"site_binding_bounded_samples_only",matched_in_sample:1,events:[{kind:"access",site:"shop&test",occurred_at:"2026-12-08T00:00:00Z",request_id:"a".repeat(32),method:"GET",http_status:403}]};
async function api(path,opts,local){calls.push(path);if(mode==="fail")throw Error("private error");if(mode==="delay")return new Promise(r=>resolvePending=r);if(mode==="persistent")return {...good,coverage:"site_binding_persistent_current_runtime_only"};if(mode==="foreign")return {...good,events:[{kind:"access",site:"foreign",client_ip:"private"}]};return good;}'''
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('WAF_BROWSER_EXECUTABLE','/usr/bin/chromium'),headless=True,args=['--no-sandbox']);p=b.new_page();p.route('**/*',lambda r:r.abort());errs=[];p.on('pageerror',lambda e:errs.append(str(e)));p.set_content(fragment);p.add_script_tag(content=fixture+script)
 p.evaluate('$("scoped_site").append(new Option("shop&test","shop&test"));$("scoped_audit_run").onclick=runScopedAudit;0')
 assert p.evaluate('calls.length')==0
 p.locator('#scoped_audit_request').fill('a'*32);p.locator('#scoped_audit_run').click();p.wait_for_function('!$("scoped_audit_run").disabled');assert p.evaluate('calls[0]')=='/api/scoped/audit/search?site=shop%26test&limit=100&request_id='+'a'*32;assert 'Showing 1 of 1' in p.locator('#scoped_audit_status').inner_text();assert '403' in p.locator('#scoped_audit_results').inner_text();print('PASS exact scoped endpoint, site/ID encoding, no global calls or automatic poll')
 p.evaluate('mode="foreign";runScopedAudit()');assert 'unavailable' in p.locator('#scoped_audit_status').inner_text();assert p.locator('#scoped_audit_results').inner_text()=='';print('PASS unexpected foreign rows rejected, previous results cleared')
 p.evaluate('mode="delay";void runScopedAudit()');p.wait_for_function('typeof resolvePending==="function"');p.evaluate('clearScopedAudit();resolvePending(good)');p.wait_for_timeout(50);assert p.locator('#scoped_audit_results').inner_text()=='';assert p.locator('#scoped_audit_request').input_value()=='';print('PASS reset invalidates late result and clears ID filter')
 p.evaluate('mode="fail";runScopedAudit()');assert 'unavailable' in p.locator('#scoped_audit_status').inner_text();assert 'private error' not in p.locator('#scoped_audit_status').inner_text();assert not errs,errs;print('PASS generic errors and no stale results')
 p.evaluate('mode="persistent";$("scoped_audit_history").value="security";runScopedAudit()');p.wait_for_function('!$("scoped_audit_run").disabled');assert 'history=security' in p.evaluate('calls.at(-1)') and 'authorized persistent rows' in p.locator('#scoped_audit_status').inner_text();print('PASS persistent scoped history selects isolated endpoint and correct coverage');b.close()
