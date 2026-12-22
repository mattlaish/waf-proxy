import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

test('Facility zero survives serialization and webhook removal is explicit draft state',()=>{
  const {copy,element}=consoleHarness();element('sl_facility').value='0';assert.equal(copy.collectSyslog().facility,0);
  copy.fillNotify({clear_webhook:true});assert.equal(copy.collectNotify().clear_webhook,true);assert.equal(element('nt_webhook_url').disabled,true);
  copy.fillNotify({});assert.equal(copy.collectNotify().clear_webhook,undefined);
});
test('delivery failures appear in attention while intentional disable does not',()=>{
  const {copy}=consoleHarness();const state={sites:[],syslog_delivery:{enabled:true,state:'degraded',dropped:2,failures:1},webhook_delivery:{enabled:false,state:'disabled',dropped:4}};
  const findings=copy.attentionItems(state,[],[],[],[]);assert.equal(findings.length,1);assert.match(findings[0].text,/SIEM delivery/);assert.equal(findings[0].view,'setup');
});
test('investigation filtering carries site and precise period without hiding legacy records',()=>{
  const {copy}=consoleHarness();Object.assign(copy.workflow,{logSite:'shop',logStart:'2026-11-25T00:00:00Z',logEnd:'2026-11-25T01:00:00Z'});
  assert.equal(copy.workflowLogMatch({site:'other'}),false);assert.equal(copy.workflowLogMatch({site:'shop',occurred_at:'2026-11-24T00:00:00Z'}),false);assert.equal(copy.workflowLogMatch({site:'shop',occurred_at:'2026-11-25T00:30:00Z'}),true);assert.equal(copy.workflowLogMatch({site:'shop',time:'00:30:00'}),true);
});

test('security notification settings round-trip and delivery states do not imply receipt', () => {
  const { copy, element } = consoleHarness();
  const settings = {webhook_allow_http:true,webhook_allow_private:true,on_attack:false,attack_threshold:20,attack_window_seconds:120,attack_min_severity:'ERROR'};
  copy.fillNotify(settings);
  const collected = copy.collectNotify();
  for(const [key,value] of Object.entries(settings))assert.equal(collected[key],value);
  assert.match(copy.deliveryState('unverified'),/Not verified/);
  assert.match(copy.deliveryState('last_send_succeeded'),/not a receipt/);
  assert.match(copy.deliveryState('sent_unconfirmed'),/unconfirmed/);
  assert.equal(copy.deliveryState('__proto__'),'Unknown');
  assert.equal(copy.deliveryCount(3),'3');assert.equal(copy.deliveryCount(-1),'unknown');assert.equal(copy.deliveryCount('3'),'unknown');
  assert.equal(element('nt_allow_http').checked,true);
});

test('IPv6 limiter exceptions are serialized only when explicitly supplied', () => {
  const {copy,element}=consoleHarness();
  element('l7_ipv6_prefix').value='';assert.equal(copy.collectL7Abuse().ipv6_prefix_length,undefined);
  element('l7_ipv6_prefix').value='128';assert.equal(copy.collectL7Abuse().ipv6_prefix_length,128);
});

const html = readFileSync(new URL('../../static/admin.html', import.meta.url), 'utf8');
const script = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/i)[1];

// Rendered text of a fake element tree (textContent plus appended children).
function renderedText(node) {
  if (!node) return '';
  return [node.textContent || '', ...(node.children || []).map(renderedText)].filter(Boolean).join('\n');
}

// Execute the shipping console, including its startup code and event bindings.
// No browser, live WAF, credentials, or external service is needed.
function consoleHarness(fixtures = {}) {
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, {
      value: '', checked: false, disabled: false, hidden: false, title: '',
      textContent: '', innerHTML: '', style: {}, dataset: {}, options: [{ value: '', disabled: false }],
      classList: { contains: () => false, toggle() {}, add() {}, remove() {} },
      addEventListener() {}, removeAttribute() {}, querySelectorAll: () => [],
      querySelector: () => null, closest: () => null, rows: [],
      get firstElementChild() { return (this.children || [])[0] || (this.firstChildStub ||= { textContent: '' }); },
      parentElement: { before() {}, append() {} },
      setAttribute() {}, before() {},
      append(...c) { (this.children ||= []).push(...c); },
      replaceChildren(...c) { this.children = [...c]; },
    });
    return elements.get(id);
  };
  const context = vm.createContext({
    document: {
      getElementById: element, querySelectorAll: () => [], addEventListener() {},
      createElement: () => element('created-' + elements.size),
      body: { dataset: {} },
    },
    sessionStorage: { getItem: () => '', removeItem() {}, setItem() {} },
    fetch: async (path, options) => typeof fixtures[path] === 'function' ? fixtures[path](options) : ({
      status: 200, ok: true,
      json: async () => fixtures[path] ?? [],
    }),
    setInterval() {}, setTimeout() {}, clearTimeout() {}, URL, AbortController,
    Option: function Option(text = '', value = '') { this.text = text; this.value = value; },
    window: { addEventListener() {} },
  });
  const exports = `
    globalThis.consoleCopy = { uiLabel, inspectionStep, fieldPolicyRow, siteCard,
      policyCard, loadAPISecurity, loadDoctor, collectL7Abuse, collectCIDRPolicy,
      configChanges, changeTable, stableConfig, affectedSites, validListen,
      validBackend, buildWizardSite, pageContext, pageErrors, pageRecord,
      loadOIDCStatus, loadWhoami, showGate, rgRefresh, startConsole, hasCapability, requiredCapability, attentionItems, renderL7ScopeStatus, renderListenerResources, renderHAStatus, api, loadIndependent, uxState, fillNotify, collectNotify, deliveryState, deliveryCount, renderWebhookHealth, collectSyslog, workflowLogMatch, workflow,
      setUserForTest(u) { curUser = u; } };
  `;
  assert.equal((script.match(/  resume\(\);/g) || []).length, 1);
  vm.runInContext(script.replace('  resume();', exports + '\n  resume();'), context);
  return { copy: context.consoleCopy, element };
}

test('console starts and displays modes without changing their API values', () => {
  const { copy } = consoleHarness();
  for (const [value, label] of Object.entries({
    LEARN: 'Learning', DETECT: 'Monitor', ENFORCE: 'Block',
    DetectionOnly: 'Monitor', On: 'Block', Off: 'Off',
    UNKNOWN_TRANSITION: 'Unexpected next step',
    FAILSAFE: 'Acceleration paused for safety',
    'Form (SQLi+XSS strict)': 'Forms — strict protection',
    API1_NORMALIZED_PATH: 'Observed URL fields',
  })) assert.equal(copy.uiLabel(value), label);
  assert.equal(copy.inspectionStep(2), 'Request content');
});

test('unrecognized values remain available and inherited object keys are not labels', () => {
  const { copy } = consoleHarness();
  for (const value of ['FUTURE_STATUS', 'constructor', '__proto__', '<img src=x>', 404]) {
    assert.equal(copy.uiLabel(value), String(value));
  }
  assert.equal(copy.uiLabel(null), '—');
});

test('friendly static dropdown labels preserve exact request values', () => {
  for (const [id, values] of Object.entries({
    api_sequence_mode: ['LEARN', 'DETECT'],
    api_bola_policy_action: ['REVIEW', 'SUPPRESS'],
    api_obj_action: ['INCLUDE', 'SUPPRESS'],
    api_obj_location: ['path', 'query', 'body', 'graphql_variable'],
    pp_match: ['prefix', 'exact'],
    pp_mode: ['', 'Off', 'DetectionOnly', 'On'],
    vector_mode: ['off', 'auto', 'required'],
  })) {
    const content = html.match(new RegExp(`<select id="${id}">([\\s\\S]*?)</select>`))[1];
    assert.deepEqual([...content.matchAll(/<option value="([^"]*)"/g)].map(x => x[1]), values, id);
  }
});

test('buttons that only save drafts do not promise activation', () => {
  for (const id of ['nodes_save', 'ai_save', 'ha_save', 'nt_save', 'sl_save']) {
    const label = html.match(new RegExp(`<button[^>]*id="${id}"[^>]*>([^<]*)</button>`))[1];
    assert.equal(label, 'Save draft', id);
  }
  assert.ok(html.includes('Connection tests use the active settings'));
});

test('field editor retains original field settings and escapes submitted names', () => {
  const { copy } = consoleHarness();
  const row = copy.fieldPolicyRow({
    name: '<password>', source: 'ARGS_POST', profile: 'password', required: true,
    min_length: 12, max_length: 128, exclude_rule_ids: [942100], discovery_source: 'both',
  }, 0);
  assert.ok(row.includes('value="&lt;password&gt;"'));
  assert.ok(row.includes('value="ARGS_POST" selected'));
  assert.ok(row.includes('value="password" selected'));
  assert.ok(row.includes('data-ff="required" checked>Required field'));
  assert.ok(row.includes('Live traffic and page scan'));
  assert.ok(row.includes('value="942100"'));
  assert.ok(!row.includes('Require acceleration'));
});

test('site and policy editors keep protection values and sensitivity settings', () => {
  const { copy } = consoleHarness();
  const site = copy.siteCard({ name: 'shop', listen: ':443', hostnames: [], engine_mode: 'DetectionOnly' }, 0);
  assert.ok(site.includes('class="modechip DetectionOnly">Monitor'));
  assert.ok(site.includes('value="DetectionOnly" selected'));
  const policy = copy.policyCard({ name: 'standard', paranoia_level: 3, exclusions: [] }, 0);
  assert.ok(policy.includes('Inspection sensitivity'));
  assert.ok(policy.includes('data-f="paranoia_level"'));
  assert.ok(policy.includes('value="3" selected>3 — Strict'));
});

test('API protection renders friendly findings and keeps mode-change payload selectors', async () => {
  const { copy, element } = consoleHarness({
    '/api/security/operations': [{ id: 'op', site: 'shop', method: 'POST', path: '/login' }],
    '/api/security/schema/enforcement': [{ operation_id: 'op', mode: 'DETECT', profile_version_id: 'profile' }],
    '/api/security/graphql/policies': [{ id: 'gql', endpoint_operation_id: 'op', mode: 'DETECT' }],
    '/api/security/graphql/violations?limit=100': [{ type: 'DEPTH_LIMIT', mode: 'DETECT', action: 'detect' }],
  });
  // API security loads only for a signed-in console session.
  copy.setUserForTest({ user: 'fixture', role: 'admin' });
  await copy.loadAPISecurity();
  for (const id of ['api_enforce_body', 'api_graphql_policies']) {
    const content = element(id).innerHTML;
    // Schema enforcement posts the target mode; GraphQL posts the reviewed
    // lifecycle action (detect / enforce / return_detect).
    assert.ok(content.includes(id === 'api_graphql_policies' ? 'data-mode="enforce"' : 'data-mode="ENFORCE"'), id);
    assert.ok(content.includes('>Block</button>'), id);
    assert.ok(content.includes('>Monitor</span>'), id);
  }
  assert.ok(element('api_graphql_violations').innerHTML.includes('Query is too deeply nested'));
  assert.ok(!element('toast').textContent, element('toast').textContent);
});

test('diagnostics explain results without claiming unexecuted checks passed', async () => {
  const { copy, element } = consoleHarness({
    '/api/doctor': {
      checks: [{ name: 'vectorscan.native', status: 'NOT_RUN', detail: 'acceleration disabled' }],
      truth_boundary: { real_coraza_gate: 'requires release-host qualification transcript' },
    },
  });
  await copy.loadDoctor();
  assert.ok(element('doctor_body').innerHTML.includes('Pattern-matching acceleration'));
  assert.ok(element('doctor_body').innerHTML.includes('Not checked'));
  assert.ok(!element('doctor_body').innerHTML.includes('Passed'));
  assert.ok(element('doctor_truth').innerHTML.includes('A separate deployment verification report is required.'));
});

test('renamed traffic controls serialize the same settings', () => {
  const { copy, element } = consoleHarness();
  element('l7_enabled').checked = true;
  element('l7_requests').value = '100';
  element('l7_window').value = '10';
  element('l7_concurrent').value = '5';
  element('l7_tls_handshakes').value = '20';
  assert.deepEqual(JSON.parse(JSON.stringify(copy.collectL7Abuse())), {
    enabled: true, requests_per_window: 100, window_seconds: 10,
    max_concurrent_connections: 5, tls_handshake_per_window: 20,
  });
});

test('change preview escapes content and redacts secrets inside added records', () => {
  const { copy } = consoleHarness();
  const preview = copy.changeTable(copy.configChanges({}, {
    sites: [{ name: '<shop>', tls_key_provider: { pin: 'PRIVATE-PIN' } }],
    ai: { api_key: 'PRIVATE-KEY', nested: [{ password: 'PRIVATE-PASSWORD' }] },
  }));
  assert.doesNotMatch(preview, /PRIVATE-PIN|PRIVATE-KEY|PRIVATE-PASSWORD|<shop>/);
  assert.match(preview, /hidden/);
  assert.match(preview, /&lt;shop&gt;/);
});

test('stable snapshots omit only editor metadata and preserve rule order', () => {
  const { copy } = consoleHarness();
  const snapshot = JSON.parse(JSON.stringify(copy.stableConfig({
    sites: [{ name: 'shop', _new: true, page_policies: [{ path: '/a' }, { path: '/' }] }],
  })));
  assert.equal('_new' in snapshot.sites[0], false);
  assert.deepEqual(snapshot.sites[0].page_policies.map(p => p.path), ['/a', '/']);
  const changes = copy.configChanges({ rules: [{ name: 'a' }, { name: 'b' }] }, { rules: [{ name: 'b' }, { name: 'a' }] });
  assert.equal(changes[0].path, 'rules.order');
});

test('affected-site preview follows direct site, group, policy and global changes', () => {
  const { copy } = consoleHarness();
  const config = { sites: [{ name: 'a', pool: 'one', policy: 'strict' }, { name: 'b', pool: 'two', policy: 'standard' }] };
  assert.deepEqual(Array.from(copy.affectedSites(config, config, [{ path: 'pools[one].scheme' }])), ['a']);
  assert.deepEqual(Array.from(copy.affectedSites(config, config, [{ path: 'policies[strict].rules' }])), ['a']);
  assert.deepEqual(Array.from(copy.affectedSites(config, config, [{ path: 'sites[b].listen' }])), ['b']);
  assert.deepEqual(Array.from(copy.affectedSites(config, config, [{ path: 'engine_mode' }])), ['a', 'b']);
});

test('site wizard rejects backend credentials and URL paths and defaults safe transport', () => {
  const { copy } = consoleHarness();
  assert.equal(copy.validListen('[::1]:443'), '');
  assert.notEqual(copy.validListen(':65536'), '');
  assert.notEqual(copy.validBackend('https://user:secret@server.test'), '');
  assert.notEqual(copy.validBackend('http://server.test/private'), '');
  assert.equal(copy.validBackend('https://server.test:8443'), '');
  const plan = copy.buildWizardSite({
    name: 'shop', domains: 'shop.test', listen: ':443', backend: 'https://server.test',
    tls: 'http', policy: 'standard', mode: 'DetectionOnly',
  }, { sites: [], pools: [], nodes: [] });
  assert.equal(plan.nodes[0].host, 'server.test');
  assert.equal(plan.pools[0].members[0].port, 443);
  assert.equal(plan.pools[0].scheme, 'https');
  assert.equal(plan.pools[0].backend_tls, undefined); // Never disables verification.
});

test('page policy context preserves execution order and identifies prefix overlap', () => {
  const { copy } = consoleHarness();
  copy.uxState.contextConfig = {
    engine_mode: 'On', sites: [{ name: 'shop', policy: 'strict' }],
    policies: [{ name: 'strict', paranoia_level: 2 }],
  };
  const pages = [{ path: '/', match: 'prefix', mode: 'DetectionOnly' }, { path: '/login', match: 'exact', mode: 'On' }];
  const context = copy.pageContext('shop', '/login', pages);
  assert.ok(context.indexOf('/ (prefix') < context.indexOf('/login (exact'));
  assert.match(context, /Last matching mode override: Block/);
  assert.match(context, /field rule exceptions use the selected methods/);
  assert.match(context, /Page-wide rule exceptions apply.*all methods/);
  assert.equal(copy.pageRecord(pages, '/login', 'prefix'), null);
  assert.equal(copy.pageRecord(pages, '/login', 'exact').mode, 'On');
});

test('independent requests keep cached results and persistent failure evidence', async () => {
  const fixtures = { '/api/example': [{ id: 1 }] };
  const { copy } = consoleHarness(fixtures);
  await copy.loadIndependent(['/api/example']);
  fixtures['/api/example'] = async () => { throw new Error('offline'); };
  const result = await copy.loadIndependent(['/api/example']);
  assert.equal(result[0][0].id, 1);
  assert.equal(copy.uxState.resources.get('/api/example').error, 'offline');
  assert.ok(copy.uxState.resources.get('/api/example').at);
});

test('duplicate mutations are blocked without clearing the first in-flight guard', async () => {
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const { copy } = consoleHarness({ '/api/example': async () => {
    await held;return { ok: true, status: 200, json: async () => ({ ok: true }) };
  } });
  const first = copy.api('/api/example', { method: 'POST', body: '{}' });
  await assert.rejects(copy.api('/api/example', { method: 'POST', body: '{}' }), /already in progress/);
  assert.ok(copy.uxState.pending.has('POST /api/example'));
  release();await first;
  assert.equal(copy.uxState.pending.has('POST /api/example'), false);
});

test('dashboard separates response samples from WAF blocks and flags unknown TLS expiry', () => {
  const { copy } = consoleHarness();
  const items = copy.attentionItems({ sites: [{ name: 'shop', tls: true }] }, [], [{}], [{ status: 403 }], []);
  const text = items.map(x => x.text).join(' ');
  assert.match(text, /not a WAF-block rate/);
  assert.match(text, /Certificate expiry unavailable/);
  assert.match(text, /not necessarily blocked/);
});

test('console no longer uses native password or chained prompt dialogs', () => {
  assert.doesNotMatch(script, /\bprompt\s*\(/);
  assert.ok(script.includes('beforeunload'));
  assert.ok(script.includes('e.key==="Tab"'));
  assert.ok(script.includes('e.key==="Escape"'));
  assert.ok(script.includes('getClientRects'));
});

test('failed mutations are not offered as blindly repeatable read retries', async () => {
  const path = '/api/sitemap/clear?site=shop';
  const { copy, element } = consoleHarness({ [path]: async () => { throw new Error('connection lost'); } });
  await assert.rejects(copy.api(path, { method: 'POST', body: '{}' }), /connection lost/);
  assert.equal(copy.uxState.resources.get(path).method, 'ACTION');
  assert.doesNotMatch(element('ux_errors').innerHTML, /data-resource-retry/);
  assert.match(element('ux_errors').innerHTML, /Check the current result/);
});

test('discovery profiles use operator labels without changing submitted values', () => {
  const { copy } = consoleHarness();
  assert.equal(copy.uiLabel('identifier'), 'Username or identifier');
  assert.equal(copy.uiLabel('password'), 'Password');
  assert.equal(copy.uiLabel('free_text'), 'Free text');
  assert.ok(copy.fieldPolicyRow({ name: 'user', source: 'ARGS_POST', profile: 'identifier' }, 0).includes('value="identifier" selected'));
});

test('saved draft disposal is explicitly separate from loading active settings', () => {
  assert.ok(html.includes('id="ux_resume_draft"'));
  assert.ok(html.includes('id="ux_discard_draft"'));
  assert.ok(script.includes('api("/api/config?draft=1",{method:"DELETE"})'));
  const loadActive = script.slice(script.indexOf('  async function reloadActive(){'), script.indexOf('  async function resumeSavedDraft(){'));
  assert.doesNotMatch(loadActive, /method:"(?:PUT|POST|DELETE)"/);
});


test('field length UI enforces the same inclusive limits and explains Unicode units',()=>{
  const {copy}=consoleHarness();
  const field={name:'v',source:'ARGS_POST',min_length:0,max_length:0};
  const errors=(min,max)=>copy.pageErrors({path:'/bound',methods:['POST'],fields:[{...field,min_length:min,max_length:max}]});
  for(const [a,b] of [[0,0],[1001,1048576],[1048576,0],[1048576,1048576]])assert.equal(errors(a,b).length,0);
  for(const [a,b] of [[1048577,0],[0,1048577],[-1,0],[0,-1],[2,1],[1.5,2],[NaN,0],[0,NaN]])assert.equal(errors(a,b).length,1);
  const row=copy.fieldPolicyRow(field,0);assert.match(row,/max="1048576" step="1" data-ff="min_length"/);assert.match(row,/max="1048576" step="1" data-ff="max_length"/);assert.match(row,/Unicode code points/);
});


test('L7 scope diagnostics render active counters safely and clear on unavailable status',()=>{
  const {copy,element}=consoleHarness();
  copy.renderL7ScopeStatus({enabled:true,unknown_scope_refused:3,scopes:[{kind:'http',scope:'<img src=x>',entries:8,entry_capacity:32768,per_shard_capacity:512,overflow_admitted:1,overflow_refused:2,last_overflow:'2026-12-08T00:00:00Z'},{kind:'tls',scope:':443',entries:0,entry_capacity:65536,per_shard_capacity:1024,overflow_admitted:0,overflow_refused:0}]});
  assert.match(element('l7_scope_status').textContent,/Active runtime, not draft/);
  assert.match(element('l7_scope_status').textContent,/3 unknown-scope refusals/);
  assert.match(element('l7_scope_rows').innerHTML,/&lt;img src=x&gt;/);
  assert.doesNotMatch(element('l7_scope_rows').innerHTML,/<img/);
  assert.match(element('l7_scope_rows').innerHTML,/8 \/ 32768/);
  assert.match(element('l7_scope_rows').innerHTML,/TLS listener :443/);
  copy.renderL7ScopeStatus(null);assert.equal(element('l7_scope_rows').innerHTML,'');assert.match(element('l7_scope_status').textContent,/unavailable/);
  copy.renderL7ScopeStatus({enabled:false});assert.match(element('l7_scope_status').textContent,/disabled/);
});


test('listener resource status reports effective deadlines, escapes rows and clears stale data',()=>{
 const {copy,element}=consoleHarness(); const slots={active:1,limit:2,refused:3};
 const state={scope:'node_local_data_plane',connections:slots,handlers:slots,listeners:[{listener:'<img src=x>',plane:'go_tls',connections:slots,handlers:slots,read_seconds:15,idle_seconds:60,write_seconds:40,timeout_config_mismatch:true}]};
 copy.renderListenerResources(state);
 assert.match(element('listener_resource_status').textContent,/1 \/ 2; 3 refused/);
 assert.match(element('listener_resource_rows').innerHTML,/&lt;img/);
 assert.match(element('listener_resource_rows').innerHTML,/15 \/ 60 \/ 40 · restart\/rebind required/);
 assert.doesNotMatch(element('listener_resource_rows').innerHTML,/<img/);
 copy.renderListenerResources(null);assert.equal(element('listener_resource_rows').innerHTML,'');assert.match(element('listener_resource_status').textContent,/unavailable/);
 const full={...state,connections:{active:2,limit:2,refused:1}};
 assert.match(copy.attentionItems({sites:[],listener_resources:full},[],[],[],[])[0].text,/currently full/);
});


test('HA status is advisory, displays drift and clears stale observations',()=>{
 const {copy,element}=consoleHarness();
 copy.renderHAStatus({ha_enabled:true,ha:{peer_state:'conflict',role:'uncertain',peer_role:'<img src=x>',peer_sync_enabled:true,peer_digest:'peer',local_digest:'local',ack_digest:'old',sync_state:'failed',last_error:'<script>'}});
 const status=element('ha_status').innerHTML;
 assert.match(status,/uncertain/);assert.match(status,/divergent digest/);assert.match(status,/older shared intent/);assert.match(status,/External fencing required/);assert.doesNotMatch(status,/<img|<script>/);
 copy.renderHAStatus(null);assert.match(element('ha_status').innerHTML,/unavailable/);assert.doesNotMatch(element('ha_status').innerHTML,/divergent digest/);
 copy.renderHAStatus({ha_enabled:false});assert.match(element('ha_status').innerHTML,/disabled/);
});


test('durable delivery health distinguishes pending, holds, outcomes and receipt',()=>{
 const {copy,element}=consoleHarness();
 const render=stats=>{const parent=element('delivery-fixture-'+Math.random());copy.renderWebhookHealth(parent,stats);return renderedText(parent);};
 const text=render({state:'last_send_succeeded',outbox:{state:'ready',durable_pending:2,capacity:256,held_policy_mismatch:1,transport_accepted:3,terminal_refused:4,expired:5,receiver_assertions:0}});
 assert.match(text,/Durable pending: 2 \/ 256/);assert.match(text,/Held \(policy mismatch\): 1/);assert.match(text,/Transport accepted: 3/);assert.match(text,/terminal refused: 4/);assert.match(text,/expired: 5/);assert.match(text,/Matching HTTPS receiver assertions: 0/);assert.match(text,/not independent confirmation of external index\/storage/);
 const receiptText=render({state:'last_send_succeeded',outbox:{state:'ready',receiver_assertions:2,receiver_reported_duplicates:1}});assert.match(receiptText,/Matching HTTPS receiver assertions: 2/);assert.match(receiptText,/Receiver-reported duplicates: 1/);assert.match(receiptText,/not independent confirmation of external index\/storage/);
 assert.match(render({state:'degraded',outbox:{state:'storage_error'}}),/No trustworthy current durable snapshot: Storage error/);
});

 test('OIDC gate reflects enabled and unavailable modes without implying local MFA',async()=>{
 const ready=consoleHarness({"/api/admin/oidc/status":{enabled:true,required:true,local_password:false}});await ready.copy.loadOIDCStatus();assert.equal(ready.element("g_oidc").hidden,false);assert.equal(ready.element("g_user").disabled,true);assert.match(ready.element("g_oidc_status").textContent,/IdP session/);
 const broken=consoleHarness({"/api/admin/oidc/status":{enabled:false,required:true,local_password:false}});await broken.copy.loadOIDCStatus();assert.equal(broken.element("g_oidc").hidden,true);assert.equal(broken.element("g_pass").disabled,true);assert.match(broken.element("g_oidc_status").textContent,/emergency token/);
 const off=consoleHarness({"/api/admin/oidc/status":{enabled:false,required:false,local_password:true}});await off.copy.loadOIDCStatus();assert.equal(off.element("g_oidc").hidden,true);assert.equal(off.element("g_user").disabled,false);
 });

 test('site-scoped console loads only assigned resources, not global configuration',async()=>{
  const calls=[];const response=(value,path)=>()=>{calls.push(path);return {ok:true,status:200,json:async()=>value}};
  const f=consoleHarness({"/api/whoami":response({user:"fixture",role:"admin",scope:"site",auth_method:"oidc_mfa",can_scoped_patch:true,can_edit_config:false,can_review:false,can_manage_users:false},"whoami"),"/api/scoped/sites":response([{name:"a"}],"sites"),"/api/scoped/pagepolicy?site=a":response([{path:"/a-only"}],"policies"),"/api/config":()=>{throw Error("global config loaded")}});
  f.element("scoped_site").value="a";await f.copy.startConsole();assert.deepEqual(calls,["whoami","sites","policies"]);assert.equal(f.element("wrap").style.display,"none");assert.equal(f.element("scoped_wrap").style.display,"");assert.match(f.element("scoped_policies").textContent,/a-only/);assert.equal(f.copy.hasCapability("edit"),false);assert.equal(f.copy.hasCapability("scoped_patch"),true);assert.equal(f.copy.requiredCapability("/api/scoped/virtual-patch","POST"),"scoped_patch");
 });

 test('R8 degraded incident recovery is visible even with webhook disabled',()=>{
  const {copy,element}=consoleHarness();const stats={state:'disabled',enabled:false,active_incident_recovery:'degraded_process_local',active_incident_refused_observations:2};
  const render=st=>{const parent=element('r8-fixture-'+Math.random());copy.renderWebhookHealth(parent,st);return renderedText(parent);};
  assert.match(render(stats),/fresh process-local tracking only/);
  const items=copy.attentionItems({sites:[],webhook_delivery:stats},[],[],[],[]);
  assert.equal(items.length,2);assert.match(items[0].text,/restart continuity is not assured/);assert.match(items[1].text,/refused 2 observations/);
  assert.match(render({state:'disabled',active_incident_recovery:'ready'}),/durable tracking ready/);
 });

 test('R13 actual Console identity and gate hooks prevent unauthorized governance loads',async()=>{
   let identity={user:'oidc:'+'a'.repeat(64),role:'reviewer',scope:'global',auth_method:'oidc_mfa',scope_policy_required:true,can_review:true};let loads=0;
   const f=consoleHarness({"/api/whoami":()=>({ok:true,status:200,json:async()=>identity}),"/api/audit/retention":()=>{loads++;return {ok:false,status:503,text:async()=>"unavailable"}}});
   await f.copy.loadWhoami();assert.equal(f.element('rg_panel').hidden,false);await f.copy.rgRefresh();assert.equal(loads,1);assert.equal(f.element('rg_submit').disabled,true);
   identity={...identity,scope:'site'};await f.copy.loadWhoami();assert.equal(f.element('rg_panel').hidden,true);await f.copy.rgRefresh();assert.equal(loads,1);
   identity={...identity,scope:'global',role:'admin'};await f.copy.loadWhoami();assert.equal(f.element('rg_panel').hidden,false);f.copy.showGate();assert.equal(f.element('rg_panel').hidden,true);assert.equal(f.element('rg_summary').textContent,'');await f.copy.rgRefresh();assert.equal(loads,1);
 });
