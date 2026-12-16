#!/usr/bin/env python3
"""Exact selected management code and shipping route registration; no full runtime."""
import pathlib, sys, tempfile, shutil, subprocess, os, re
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[2]).resolve()
def decl(file,name):
 s=(root/file).read_text();m=re.search(r'^type '+re.escape(name)+r' struct \{.*?^\}',s,re.M|re.S);assert m,(file,name);return m.group(0)
def func(file,name):
 s=(root/file).read_text();start=s.index('func '+name+'(');end=s.index('\n}',start)+2;return s[start:end]
with tempfile.TemporaryDirectory(prefix='waf-e053-') as td:
 d=pathlib.Path(td)
 (d/'go.mod').write_text('module waf-proxy\n\ngo 1.23.0\n')
 for f in ['policy_review_exception.go','enterprise_e053_exception_test.go','policy_review.go','policy_review_journal.go','policy_review_history.go','enterprise_e053_history_test.go','enterprise_e053_journal_test.go','admin_policy_review.go','core_policy_inventory.go','enterprise_e053_review_test.go','enterprise_e053_http_test.go','admin_oidc.go','admin_scope.go','admin_scope_resources.go','enterprise_e052_scope_test.go','enterprise_e051_oidc_test.go','graphql_envelope_json.go','admin_login_hardening.go','users.go','audit_archive.go','evidence_admission.go','delivery_evidence_admission.go','restore_activation.go','enterprise_e062_restore_guard_test.go','enterprise_e062_delivery_evidence_test.go','enterprise_e062_evidence_admission_test.go','audit_orphan.go','audit_reconciliation.go','enterprise_e062_audit_recovery_test.go','enterprise_e062_admin_archive_test.go','notify.go','notification_outbox.go','outbox_lock_linux.go','outbox_lock_other.go','delivery_health.go','attack_alerts.go','incident_recovery.go','enterprise_e062_incident_recovery_test.go','webhook_policy.go','audit_search.go','audit_retained.go','security_history.go','retention_rehearsal.go','enterprise_e062_retention_closure_test.go','enterprise_e062_metadata_retention_test.go','retention_governance.go','preservation_export.go','preservation_receipts.go','preservation_external.go','enterprise_e062_external_preservation_test.go','preservation_receipt_custody.go','preservation_receipt_archive.go','enterprise_e062_receipt_archive_test.go','enterprise_e062_receipts_test.go','enterprise_e062_receipt_custody_test.go','enterprise_e062_preservation_test.go','retention_custody.go','enterprise_e062_retention_custody_test.go','admin_retention.go','enterprise_e062_retention_governance_test.go','security_history_archive.go','security_history_transition.go','enterprise_e062_history_transition_test.go','enterprise_e062_history_archive_test.go','security_history_clock.go','enterprise_e062_history_test.go','enterprise_e062_history_clock_test.go','enterprise_e062_retained_test.go','enterprise_e062_audit_search_test.go','audit_correlation.go','enterprise_e062_correlation_test.go','metrics.go','siem_receipt.go','enterprise_e062_siem_test.go','enterprise_e062_r33_delivery_privacy_test.go','enterprise_e062_privacy_test.go','enterprise_e061_outbox_test.go','syslog.go']:
  shutil.copyfile(root/f,d/f)
 config=['package main\nimport ("sync";"sync/atomic";"encoding/json")']
 for name in ['NodeConfig','MemberConfig','MonitorConfig','BackendTransportConfig','PoolConfig','PolicyExclusion','PolicyConfig','PageExcludeTarget','FieldPolicy','PagePolicy','SiteConfig']:
  config.append(decl('main.go',name).replace('hsm.KeyConfig','scopeHSMAdapter'))
 config.append(decl('pki.go','BackendTLSConfig'))
 config.append(decl('internal/hsm/config.go','KeyConfig').replace('type KeyConfig','type scopeHSMAdapter'))
 config.append('type Config struct{EngineMode string; HA struct{Enabled,SyncConfig bool}; Notify NotifyConfig; Users []UserConfig; Sites []SiteConfig; Pools []PoolConfig; Policies []PolicyConfig; Nodes []NodeConfig}\ntype runtimeState struct{cfg Config;reviewExceptions *exceptionActivation;auditScopeEpoch *auditScopeEpoch}\ntype server struct{securityHistory *securityHistory;matches *matchRing;access *accessRing;notify *notifier;metrics *metrics;syslog *syslogEngine;rt atomic.Pointer[runtimeState];applyMu sync.Mutex;configPath string;reviewApplyErr error;reviewApplyCalls int;reviewApplyHook func(*exceptionActivation)}\ntype stagedUpdate struct{}')
 config.append('func(c Config)validate()error{return nil}\nfunc(c Config)reviewExceptionRuntimeAllowed()bool{return true}\nfunc(s *server) applyReviewedPersistedLocked(c Config,grants ...*exceptionActivation)error{s.reviewApplyCalls++;if old:=s.rt.Load();old!=nil{old.reviewExceptions.revoke()};if s.reviewApplyErr!=nil{return s.reviewApplyErr};var g *exceptionActivation;if len(grants)==1{g=grants[0]};s.rt.Store(&runtimeState{cfg:c,reviewExceptions:g});if s.reviewApplyHook!=nil{s.reviewApplyHook(g)};return nil}')
 config[0]=config[0].replace('"encoding/json"','"encoding/json";"fmt"')
 config.append(func('main.go','cloneConfig'))
 config.append('func(s *server) mutatePersisted(_ bool, mutate func(*Config)error)(Config,error){s.applyMu.Lock();defer s.applyMu.Unlock();b,_:=json.Marshal(s.rt.Load().cfg);var cfg Config;_ = json.Unmarshal(b,&cfg);if err:=mutate(&cfg);err!=nil{return Config{},err};panic("full runtime apply not available in component harness")}')
 (d/'config_adapter.go').write_text('\n\n'.join(config)+'\n')
 requestparts=['package main\nimport ("net";"net/http";"strings";"time")',decl('ai.go','statusRecorder'),func('ai.go','(s *statusRecorder) WriteHeader'),func('ai.go','(s *statusRecorder) Write'),func('main.go','clientIP'),func('main.go','(s *server) logWrap')]
 (d/'internal/hsm').mkdir(parents=True)
 (d/'internal/hsm/event.go').write_text('package hsm\n'+decl('internal/hsm/provider.go','AuditEvent')+'\n')
 (d/'syslog_error.go').write_text('package main\nimport "errors"\n'+re.search(r'^var errDeliveryConfigChanged.*$',(root/'console_workflow.go').read_text(),re.M).group(0)+'\n')
 (d/'request_extract.go').write_text('\n\n'.join(requestparts)+'\n')
 parts=['package main\nimport ("crypto";"crypto/rsa";"crypto/ecdsa";"crypto/ed25519";"crypto/elliptic";"crypto/sha256";"crypto/sha512";"encoding/base64";"encoding/json";"errors";"fmt";"io";"math/big";"strconv";"strings";"time")','const (apiIdentityMaxJWKSBytes=1<<20;apiIdentityMaxTokenBytes=32<<10)']
 parts.extend(decl('identity_api5.go',n) for n in ['jwksPublicKey','jwksKeySet','parsedJWT'])
 parts.extend(func('identity_api5.go',n) for n in ['parseJWKS','stringSliceContains','parseJWT','compatibleJWTKey','selectJWTKey','verifyJWTSignature','numericDate'])
 (d/'jwt_extract.go').write_text('\n\n'.join(parts)+'\n')
 parts=['package main\nimport ("context";"crypto/subtle";"encoding/json";"log/slog";"net";"net/http";"os";"strconv";"strings";"time";"sync")',decl('admin.go','adminServer'),decl('admin.go','identity'),'type identityCtxKey int\nconst identityKey identityCtxKey=1']
 admin_source=(root/'admin.go').read_text()
 parts.append(admin_source[admin_source.index('type matchRec struct'):admin_source.index('// ── admin server')])
 parts.extend(func('admin.go',n) for n in ['(a *adminServer) auth','(a *adminServer) authRole','(a *adminServer) authWithScope','who','setJSONSecurityHeaders','writeJSON','(a *adminServer) handleLogin','(a *adminServer) handleLogout','(a *adminServer) handleWhoami','(a *adminServer) handleAudit','(a *adminServer) haPeerAuth','(a *adminServer) handler'])
 parts.extend(func('update.go',n) for n in ['(a *adminServer) registerUpdateRoutes','(a *adminServer) guardedUpdate','loadPublisherKey','updateLocalhost','writeJSONCode'])
 parts.append('var adminHTML,adminThemeCSS []byte\nvar PublisherKeyPEM string')
 registry=func('admin.go','(a *adminServer) handler')+func('update.go','(a *adminServer) registerUpdateRoutes')
 handlers=set(re.findall(r'a\.(handle[A-Za-z0-9]+)',registry))
 actual=set(re.findall(r'func \(a \*adminServer\) (handle[A-Za-z0-9]+)', '\n'.join(parts)+(root/'admin_oidc.go').read_text()+(root/'admin_scope_resources.go').read_text()+(root/'admin_policy_review.go').read_text()+(root/'audit_search.go').read_text()+(root/'admin_retention.go').read_text()))
 for name in sorted(handlers-actual):
  parts.append('func(a *adminServer) '+name+'(http.ResponseWriter,*http.Request){panic("unapproved global handler invoked: '+name+'")}')
 (d/'admin_extract.go').write_text('\n\n'.join(parts)+'\n')
 # Reject unclassified registrations in the shipping admin/update mux.
 exceptions={
 'GET /{$}':'func(', 'GET /theme.css':'func(',
 'GET /api/admin/oidc/status':'a.handleOIDCStatus',
 'POST /auth/oidc/start':'a.handleOIDCStart', 'GET /auth/oidc/callback':'a.handleOIDCCallback',
 'POST /api/login':'a.handleLogin',
 'POST /api/logout':'a.authWithScope("", scopeSelf, a.handleLogout)',
 'GET /api/whoami':'a.authWithScope("", scopeSelf, a.handleWhoami)',
 'GET /api/scoped/audit/search':'a.authWithScope(roleReviewer, scopeSite, a.handleScopedAuditSearch)',
 'GET /api/scoped/sites':'a.authWithScope(roleViewer, scopeSite, a.handleScopedSites)',
 'GET /api/scoped/pagepolicy':'a.authWithScope(roleViewer, scopeSite, a.handleScopedPagePolicies)',
 'POST /api/scoped/virtual-patch':'a.authWithScope(roleReviewer, scopeSite, a.handleScopedDeny)',
 'DELETE /api/scoped/virtual-patch':'a.authWithScope(roleReviewer, scopeSite, a.handleScopedDeny)',
 'PUT /api/ha/peer-config':'a.haPeerAuth(a.handleHAPeerConfig)',
 'GET /api/ha/peer-status':'a.haPeerAuth(a.handleHAPeerStatus)',
 }
 registered=re.findall(r'mux\.HandleFunc\("([A-Z]+ /[^"]+)", ([^\n]+)',registry)
 assert len(registered)==registry.count('mux.HandleFunc('), 'unclassified registration syntax'
 seen=set()
 for pattern,handler in registered:
  assert pattern not in seen,pattern
  seen.add(pattern)
  if pattern in exceptions:
   assert handler.startswith(exceptions[pattern]), (pattern,handler)
  else:
   assert handler.startswith(('a.auth(','a.authRole(','a.guardedUpdate(')), (pattern,handler)
 assert set(exceptions)<=seen
 print(f'Route classification: {len(registered)} registered patterns, {len(exceptions)} explicit exceptions.',flush=True)
 # Keep the independent explicit E05.2 denial matrix exact; never silently
 # derive its expected cases from the routes being tested.
 routes=[re.sub(r'\{[^}]+\}','guessed-id',pattern) for pattern,handler in registered if pattern not in exceptions]
 matrix=(root/'enterprise_e052_scope_test.go').read_text().split('var e052GlobalRoutes = []string{',1)[1]
 expected=re.findall(r'"([A-Z]+ /[^"]+)"',matrix)
 assert len(expected)==len(set(expected)) and len(routes)==len(set(routes)) and set(routes)==set(expected), (sorted(set(routes)-set(expected)),sorted(set(expected)-set(routes)))
 print(f'Independent global denial matrix: {len(routes)} exact routes.',flush=True)
 # Route patterns are tested using the exact shipping mux and real auth/session/audit.
 print('Config validation and reviewed runtime transaction are adapters, not Coraza or durable config apply.',flush=True)
 env={**os.environ,'GOTOOLCHAIN':'local','GO111MODULE':'on','GOPROXY':'off','GOSUMDB':'off','CGO_ENABLED':'1','WAF_R27_ISSUER':str(root/'tools/issue_preservation_receipt.py'),'PYTHONDONTWRITEBYTECODE':'1'}
 for cmd in [['go','test','-tags=e053component','-race','-count=1','-v','-timeout=240s','-run',os.environ.get('WAF_COMPONENT_RUN','^TestE(053|062|061)')],['go','vet','-tags=e053component','./...']]:
  print('COMMAND',*cmd,flush=True);p=subprocess.run(cmd,cwd=d,env=env);print('exit=',p.returncode,flush=True)
  if p.returncode:sys.exit(p.returncode)
 if os.environ.get('WAF_R21_CHECKER'):
  (d/'evidence_check_adapter.go').write_text('package main\nimport ("encoding/json";"os";"time";"context";"path/filepath";"strings")\nfunc main(){if len(os.Args)==3 && os.Args[1]=="-probe-metadata-append"{h,e:=openSecurityHistory(filepath.Join(os.Args[2],"security-event-history"));if e!=nil{os.Exit(1)};n:=len(h.rows);now:=time.Now().UTC();h.append(securityHistoryBatch{Version:1,Binding:strings.Repeat("a",64),Epoch:strings.Repeat("b",32),Events:[]auditSearchEvent{{Kind:"access",OccurredAt:&now,Site:"shop",HTTPStatus:200,RequestID:strings.Repeat("f",32),CorrelationBasis:"server_request_context"}}});if len(h.rows)!=n+1{os.Exit(2)};if h.stop(context.Background())!=nil{os.Exit(3)};return};if len(os.Args)==3 && os.Args[1]=="-probe-restore-guard"{if _,e:=guardedRuntimeOutboxPath("/unused/config.json",os.Args[2]);e!=nil{os.Exit(17)};os.Exit(0)};if len(os.Args)==3 && os.Args[1]=="-plan-metadata-retention-dir"{v,e:=planMetadataRetention(os.Args[2]);if e!=nil{os.Exit(1)};if json.NewEncoder(os.Stdout).Encode(v)!=nil{os.Exit(1)};return};if len(os.Args)==3 && os.Args[1]=="-plan-evidence-retention-dir"{v,e:=planEvidenceRetention(os.Args[2]);if e!=nil{os.Exit(1)};if json.NewEncoder(os.Stdout).Encode(v)!=nil{os.Exit(1)};return};if len(os.Args)!=3 || (os.Args[1]!="-verify-evidence-dir" && os.Args[1]!="-verify-delivery-evidence-dir"){os.Exit(1)};v,e:=verifyEvidenceProfile(os.Args[2],os.Args[1]=="-verify-delivery-evidence-dir");if e!=nil{os.Exit(1)};if json.NewEncoder(os.Stdout).Encode(v)!=nil{os.Exit(1)}}\n')
  p=subprocess.run(['go','build','-tags=e053component','-o',os.environ['WAF_R21_CHECKER'],'.'],cwd=d,env=env);print('R21 fixture checker build exit=',p.returncode,flush=True)
  if p.returncode:sys.exit(p.returncode)
