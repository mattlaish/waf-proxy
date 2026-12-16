#!/usr/bin/env python3
"""Shipping audit fragment and JS in real Chromium; fake API, not live product."""
import os, pathlib
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parents[2]
s=(root/'static/admin.html').read_text()
fragment=s[s.index('  <div id="view-audit-search"'):s.index('  <!-- ══ API SECURITY ══ -->')]
script=s[s.index('  // E06.2 R1: bounded'):s.index('  // ── global engine ──')]
fixture='''
const $=id=>document.getElementById(id);let calls=[],fail=false,delay=false,resolvePending;
const good={schema:"waf.audit.local.v1",coverage:"local_bounded_samples_only",matched_in_sample:4,result_truncated:true,sources:[{kind:"admin_audit",available:true,sample_count:500,capacity:500,unknown_time:1,at_capacity:true},{kind:"access",available:false}],events:[{kind:"admin_audit",occurred_at:null,actor:"<img src=x onerror=alert(1)>",action:"policy_review.applied",event_id:"a".repeat(32),durability:"source_reported_committed"}]};
async function api(path,opts,localFeedback){calls.push({path,opts,localFeedback});if(fail)throw Error("forbidden");if(delay)return await new Promise(r=>resolvePending=r);return good;}
'''
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('WAF_BROWSER_EXECUTABLE','/usr/bin/chromium'),headless=True,args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':390,'height':844});page.route('**/*',lambda route:route.abort())
    errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_content(fragment);page.add_script_tag(content=fixture+script)
    assert page.evaluate('calls.length')==0
    page.locator('#as_site').fill('shop&test');page.locator('#as_kind').select_option('rule_match');page.locator('#as_from').fill('2026-12-08T00:00:00+08:00')
    page.locator('#as_run').click();page.wait_for_function('calls.length===1 && !$("as_run").disabled')
    assert page.evaluate('calls[0].path')=='/api/audit/search?kind=rule_match&site=shop%26test&from=2026-12-08T00%3A00%3A00%2B08%3A00&limit=100'
    assert page.evaluate('calls[0].localFeedback') is True and page.evaluate('Object.keys(calls[0].opts).length')==0
    print('PASS exact encoded filters, GET only, no automatic poll')
    assert 'Showing 1 of 4' in page.locator('#as_status').inner_text() and 'limited' in page.locator('#as_status').inner_text()
    assert 'not verified' in page.locator('#as_coverage').inner_text() and 'at capacity' in page.locator('#as_coverage').inner_text() and 'unavailable' in page.locator('#as_coverage').inner_text()
    print('PASS sample coverage, unknown time, saturation and external receipt')
    assert page.locator('#as_results img').count()==0 and '<img' in page.locator('#as_results').inner_text() and 'Unknown' in page.locator('#as_results').inner_text()
    print('PASS text-only rendering and unknown timestamp')
    page.evaluate('fail=true;runAuditSearch()');assert 'unavailable' in page.locator('#as_status').inner_text() and page.locator('#as_results tr').count()==0 and page.locator('#as_coverage').inner_text()==''
    print('PASS failure clears stale results, does not report no events')
    page.evaluate('fail=false;delay=true;void runAuditSearch()');page.wait_for_function('typeof resolvePending==="function"')
    before=page.evaluate('calls.length');page.evaluate('runAuditSearch()');assert page.evaluate('calls.length')==before
    page.evaluate('clearAuditSearch(true);resolvePending(good)');page.wait_for_timeout(50)
    assert page.locator('#as_results tr').count()==0 and page.locator('#as_site').input_value()=='' and page.locator('#as_limit').input_value()=='100'
    assert not errors,errors
    print('PASS single in-flight search, logout/reset invalidates late response and clears filters')
    page.evaluate('delay=false;good.events=[{kind:"access",request_id:"a".repeat(32),incident_id:"b".repeat(32),coraza_observed:true,security_block_observed:true,transaction_rules_truncated:true,correlation_basis:"server_request_context"}];good.sources=[{kind:"access",available:true,sample_count:1000,capacity:1000,unknown_time:0,at_capacity:true,missing_request_ids:2,observed_transactions:998,truncated_requests:1},{kind:"transaction_match",available:true,sample_count:100,capacity:16000,unknown_time:0,parent_at_capacity:true}];runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled && $("as_results").querySelectorAll("button").length===2')
    assert '1 requests with limited rules' in page.locator('#as_coverage').inner_text() and 'underlying ring at capacity' in page.locator('#as_coverage').inner_text()
    assert 'Security block observed' in page.locator('#as_results').inner_text() and 'Rule evidence limited' in page.locator('#as_results').inner_text()
    page.locator('#as_site').fill('other');page.locator('#as_results button').first.click();page.wait_for_function('!$("as_run").disabled')
    assert page.evaluate('calls.at(-1).path')=='/api/audit/search?limit=100&request_id='+'a'*32 and page.locator('#as_site').input_value()==''
    page.locator('#as_results button').last.click();page.wait_for_function('!$("as_run").disabled')
    assert page.evaluate('calls.at(-1).path')=='/api/audit/search?limit=100&incident_id='+'b'*32 and page.locator('#as_request_id').input_value()==''
    assert not errors,errors
    print('PASS exact request and incident drill-down, evidence and coverage warnings')
    page.evaluate('good.delivery={mode:"siem_receiver_assertion",state:"ready",queue_depth:0,queue_capacity:256,process_ingress_dropped:2,durable_pending:1,held_policy_mismatch:0,transport_accepted:1,terminal_refused:0,expired:0,receiver_assertions:1,receiver_reported_duplicates:1,retained_outcomes:1,matched_pending:1,matched_outcomes:1,pending:[{event_id:"c".repeat(32),retry_failures:1,last_attempt_reason:"receipt_missing_or_invalid"}],outcomes:[{event_id:"d".repeat(32),status:"transport_accepted",receiver_assertion:{status:"already_persisted",payload_sha256:"e".repeat(64)}}]};good.syslog_delivery={state:"sent_unconfirmed",sent:5,failures:0,dropped:1,queue_depth:0,queue_capacity:4096};good.events=[{kind:"attack_notification",event_id:"d".repeat(32)}];runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled && $("as_delivery").textContent.includes("already_persisted")')
    assert 'not independently verified' in page.locator('#as_delivery').inner_text() and 'receipt_missing_or_invalid' in page.locator('#as_delivery').inner_text() and 'sent_unconfirmed' in page.locator('#as_delivery').inner_text()
    page.locator('#as_results button').click();page.wait_for_function('!$("as_run").disabled')
    assert page.evaluate('calls.at(-1).path')=='/api/audit/search?event_id='+'d'*32+'&limit=100'
    page.evaluate('fail=true;runAuditSearch()');assert page.locator('#as_delivery').inner_text()==''
    assert not errors,errors
    print('PASS receipt diagnostics, pending retries, Syslog uncertainty, exact event drill-down and stale clear')
    page.evaluate('fail=false;good.events=[{kind:"access",request_id:"a".repeat(32)}];clearAuditSearch(true);$("as_mask").value="metadata";runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled && $("as_results").querySelector("button")')
    page.locator('#as_results button').click();page.wait_for_function('!$("as_run").disabled')
    assert page.evaluate('calls.at(-1).path')=='/api/audit/search?limit=100&request_id='+'a'*32+'&mask=metadata'
    print('PASS masked projection retained across correlation drill-down')
    page.evaluate('clearAuditSearch(true);good.coverage="local_retained_admin_segments_only";good.retained_admin={segments:2,bytes:1234,valid_rows:521,invalid_rows:1,unknown_time:1,missing_event_ids:1};good.events=[{kind:"admin_audit",event_id:"a".repeat(32),durability:"retained_file_observed"}];good.matched_in_sample=521')
    page.locator('#as_site').fill('other');page.locator('#as_history').select_option('retained');page.locator('#as_mask').select_option('metadata');page.locator('#as_run').click()
    page.wait_for_function('!$("as_run").disabled && $("as_results").querySelector("button")')
    assert 'history=retained' in page.evaluate('calls.at(-1).path') and 'site=' not in page.evaluate('calls.at(-1).path')
    assert '521 matching retained admin rows' in page.locator('#as_status').inner_text() and '1 invalid rows skipped' in page.locator('#as_coverage').inner_text() and 'only' in page.locator('#as_delivery').inner_text()
    page.evaluate('Object.assign(good.retained_admin,{segments:5,segment_limit:5,sealed_segments:4,active_bytes:4194304,active_byte_limit:4194304,custody:"sealed_sha256_verified",capacity_exhausted:true,physical_deletion:"disabled"});runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled && $("as_coverage").textContent.includes("sealed_sha256_verified")')
    assert '5/5 segments' in page.locator('#as_coverage').inner_text() and 'capacity refusal yes' in page.locator('#as_coverage').inner_text() and 'physical deletion disabled' in page.locator('#as_coverage').inner_text()
    print('PASS R19 retained admin archive custody and capacity diagnostics')
    page.evaluate('good.retained_admin.rotation_recovered_on_open=true;runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled')
    assert 'Rotation recovered on open: yes' in page.locator('#as_coverage').inner_text()
    page.evaluate('good.retained_admin.rotation_recovered_on_open=false;runAuditSearch()')
    page.wait_for_function('!$("as_run").disabled')
    assert 'Rotation recovered on open: no' in page.locator('#as_coverage').inner_text()
    print('PASS R20 rotation recovery status')
    page.locator('#as_results button').click();page.wait_for_function('!$("as_run").disabled')
    assert 'history=retained' in page.evaluate('calls.at(-1).path') and 'mask=metadata' in page.evaluate('calls.at(-1).path')
    page.locator('#as_history').select_option('');assert page.locator('#as_results tr').count()==0
    print('PASS retained mode, coverage warnings, ID drill-down and mode switch clearing')
    page.evaluate('clearAuditSearch(true);good.coverage="local_persistent_security_metadata_only";good.security_history={state:"capacity_refused",rows:8,row_limit:200000,bytes:1000,byte_limit:134217728,segments:4,segment_limit:4,archived_rows:6,archive_transition_receipts:2,archive_recovered_on_open:true,archived_bytes:800,active_rows:2,active_row_limit:50000,active_bytes:200,active_byte_limit:33554432,visible_rows:7,outside_visibility_window:1,expired_rows:1,future_rows:0,visibility_high_water:"2026-12-08T00:00:00Z",duplicate_identity_rows:1,missing_request_ids:0,queue_depth:0,queue_capacity:1024,process_dropped_batches:2,process_refused_batches:3};good.events=[{kind:"incident",incident_id:"a".repeat(32),action:"threshold_reached",durability:"local_history_observed"}];good.matched_in_sample=1')
    page.locator('#as_actor').fill('private');page.locator('#as_history').select_option('security');page.locator('#as_kind').select_option('incident');page.locator('#as_run').click();page.wait_for_function('!$("as_run").disabled && $("as_results").querySelector("button")')
    assert 'kind=incident' in page.evaluate('calls.at(-1).path') and 'history=security' in page.evaluate('calls.at(-1).path') and 'actor=' not in page.evaluate('calls.at(-1).path')
    assert 'capacity_refused' in page.locator('#as_coverage').inner_text() and 'Physical deletion disabled' in page.locator('#as_coverage').inner_text() and 'process dropped 2' in page.locator('#as_coverage').inner_text()
    assert '4/4 segments' in page.locator('#as_coverage').inner_text() and '6 archived rows' in page.locator('#as_coverage').inner_text() and 'active 2/50000 rows, 200/33554432 bytes' in page.locator('#as_coverage').inner_text()
    print('PASS R9 archive capacity and active segment diagnostics')
    assert '2 transition receipts' in page.locator('#as_coverage').inner_text() and 'recovery on open: yes' in page.locator('#as_coverage').inner_text()
    print('PASS R10 transition receipt and recovery diagnostics')
    assert '1 expired, 0 future' in page.locator('#as_coverage').inner_text() and 'Durable visibility checkpoint: 2026-12-08T00:00:00Z' in page.locator('#as_coverage').inner_text()
    page.locator('#as_results button').click();page.wait_for_function('!$("as_run").disabled');assert 'history=security' in page.evaluate('calls.at(-1).path') and 'incident_id='+'a'*32 in page.evaluate('calls.at(-1).path')
    assert not errors,errors
    print('PASS persistent history selector, coverage and loss diagnostics, incident drill-down preserves mode')
    page.evaluate('clearAuditSearch(true);good.visibility_policy_days=30;good.visibility_policy_head="b".repeat(64);good.visibility_retention_seconds=2592000;good.masking="metadata_without_client_ip_or_actor";good.events=[{kind:"access",request_id:"a".repeat(32)}]')
    page.locator('#as_client_ip').fill('192.0.2.1');page.locator('#as_history').select_option('security-policy')
    assert page.locator('#as_mask').input_value()=='metadata' and page.locator('#as_mask').is_disabled() and page.locator('#as_client_ip').input_value()=='' and page.locator('#as_client_ip').is_disabled()
    page.locator('#as_run').click();page.wait_for_function('!$("as_run").disabled && $("as_results").querySelector("button")')
    path=page.evaluate('calls.at(-1).path');assert 'history=security' in path and 'window=policy' in path and 'mask=metadata' in path and 'client_ip=' not in path and 'security-policy' not in path
    assert 'Current policy: 30 days' in page.locator('#as_coverage').inner_text() and 'outside 30-day visibility' in page.locator('#as_coverage').inner_text() and 'not TTL deletion' in page.locator('#as_coverage').inner_text()
    print('PASS R30 explicit masked policy search and truthful coverage')
    page.locator('#as_results button').click();page.wait_for_function('!$("as_run").disabled');path=page.evaluate('calls.at(-1).path');assert 'request_id='+'a'*32 in path and 'window=policy' in path and 'mask=metadata' in path
    page.evaluate('good.events[0].client_ip="192.0.2.1";runAuditSearch()');page.wait_for_function('!$("as_run").disabled');assert 'Invalid masked policy history response' in page.locator('#as_status').inner_text() and page.locator('#as_results tr').count()==0 and page.locator('#as_coverage').inner_text()==''
    page.evaluate('delete good.events[0].client_ip;delete good.visibility_policy_head;runAuditSearch()');page.wait_for_function('!$("as_run").disabled');assert 'Invalid masked policy history response' in page.locator('#as_status').inner_text()
    page.locator('#as_history').select_option('security');assert not page.locator('#as_mask').is_disabled() and not page.locator('#as_client_ip').is_disabled()
    assert not errors,errors
    print('PASS R30 policy drill-down retains scope, invalid/unmasked response refused, default mode unchanged')
    browser.close()
