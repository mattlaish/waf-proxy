#!/usr/bin/env python3
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import tempfile
import unittest
from unittest import mock
import fcntl
import subprocess
import sys

spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

# Exact bytes written by openNotificationOutbox for a fresh, empty, committed
# outbox; the target checker verifies the seal rather than trusting fixtures.
EMPTY_COMMITTED_OUTBOX=b'{"state":{"version":1,"records":null,"transport_accepted":0,"terminal_refused":0,"expired":0},"sha256":"e7749e42f7a3d1c03f327d2284bcd5b09d2c5e5f68b66efd51564cb732a56b25"}'
def _bootstrap():
    """Environment the tool genuinely requires, made explicit.

    The maintenance tool runs as root, executes the pinned *real* target
    binary as the non-root ``waf`` service user to verify captured state, and
    refuses inputs under group/world-writable directories such as /tmp. A
    missing prerequisite is a hard failure, never a silent skip.
    """
    import pwd
    if '--kill-upgrade' in sys.argv:
        # Child process of the real SIGKILL test: it is killed mid-upgrade and
        # needs no fixtures, temp base or build.
        return os.environ.get('WAF_E072_TARGET_BINARY','')
    if os.geteuid()!=0:
        raise SystemExit('test-e072-offline-maintenance: must run as root (the tool is root-only); e.g. sudo -E python3 -B ...')
    try:pwd.getpwnam('waf')
    except KeyError:
        raise SystemExit("test-e072-offline-maintenance: 'waf' service user required (useradd --system --no-create-home waf)")
    base=Path(tempfile.mkdtemp(prefix='waf-e072-',dir='/root'))
    os.chmod(base,0o700); tempfile.tempdir=str(base)
    import atexit; atexit.register(shutil.rmtree,base,True)
    binary=os.environ.get('WAF_E072_TARGET_BINARY')
    if not binary:
        binary=str(base/'waf-proxy-target')
        r=subprocess.run(['go','build','-trimpath','-o',binary,'.'],cwd=Path(__file__).resolve().parents[2],capture_output=True,text=True)
        if r.returncode!=0:
            raise SystemExit('test-e072-offline-maintenance: cannot build target waf-proxy: '+r.stderr[-2000:])
    os.environ['WAF_E072_TARGET_BINARY']=binary
    return binary

TARGET_BINARY=_bootstrap()

def apply_packaged_ownership(root):
    """Mirror packaging/deb/maintainer/postinst so the non-root target checker
    (run as the waf service user) can read state exactly as on a real node."""
    import pwd
    waf=pwd.getpwnam('waf'); uid,gid=waf.pw_uid,waf.pw_gid
    def own(rel,u,g,mode):
        p=root/rel
        if p.exists(): os.chown(p,u,g); p.chmod(mode)
    own('etc/waf',0,gid,0o770)
    for d in ('etc/waf/certs','etc/waf/crs','etc/waf/crs/rules'): own(d,0,gid,0o750)
    own('etc/waf/config.json',uid,gid,0o600)
    own('etc/waf/coraza.conf',0,gid,0o640)
    own('etc/waf/crs/rules/test.conf',0,gid,0o640)
    own('etc/waf/certs/site.key',0,gid,0o640)
    for d in ('var/lib/waf-proxy','var/log/waf'):
        p=root/d
        if not p.exists(): continue
        for q in [p,*p.rglob('*')]:
            # Top-level state directories are 0750; service-created stores are private.
            os.chown(q,uid,gid); q.chmod((0o750 if q==p else 0o700) if q.is_dir() else 0o600)

class Maintenance(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.base=Path(self.t.name); self.root=self.base/'live'; self.home=self.base/'backups'; self.home.mkdir(mode=0o700)
        self.backup=self.home/'before'; self.candidate=self.base/'candidate'; self.candidate.mkdir()
        for rel in m.REQUIRED: (self.root/rel).mkdir(parents=True)
        data={'etc/waf/config.json':b'{"sites":[]}', 'etc/waf/coraza.conf':b'SecRuleEngine DetectionOnly\n', 'etc/waf/waf-proxy.env':b'fixture-only-secret',
              'etc/waf/certs/site.key':b'fixture-key', 'etc/waf/crs/rules/test.conf':b'fixture-rule',
              'var/lib/waf-proxy/admin-audit.jsonl':b'{"event_id":"fixture-audit"}\n',
              'var/lib/waf-proxy/admin-audit.jsonl.1':b'legacy-audit\n',
              'var/lib/waf-proxy/admin-audit.jsonl.lock':b'',
              'var/lib/waf-proxy/notification-outbox/state.json':EMPTY_COMMITTED_OUTBOX,
              'var/lib/waf-proxy/notification-outbox/outbox.lock':b'',
              'var/lib/waf-proxy/api-policy.json':b'{"fixture":"policy"}',
              'var/log/waf/audit.log':b'fixture-log'}
        for rel,b in data.items():
            p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);p.chmod(0o600)
        apply_packaged_ownership(self.root)
        os.setxattr(self.root/'etc/waf/config.json','user.waf-fixture',b'preserve')
        for name,rel in m.SWAP.items():
            p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True)
            target=self.candidate/name
            if name.endswith('.service'):
                p.write_text('# old unit\n');target.write_text('# new unit\n')
            else:
                shutil.copyfile('/bin/true',p);shutil.copyfile(TARGET_BINARY if name=='waf-proxy' else '/bin/false',target);p.chmod(0o755);target.chmod(0o755)
        self.original=m.inventory(self.root)
    def prepare(self):
        m.backup_image(self.root,self.backup)
        return dict(schema=1,operation='upgrade',predecessor_version='fixture-N',target_version='fixture-N+1',compatibility_review='test only; no runtime migration',backup_manifest_sha256=m.digest(self.backup/'manifest.json'),
                    predecessor={n:self.original[r]['sha256'] for n,r in m.SWAP.items()}, target={n:m.digest(self.candidate/n) for n in m.SWAP})
    def run_upgrade(self,approval,replace=os.replace):
        m.upgrade(self.root,self.candidate,self.backup,approval,lambda:None,replace)
    def test_backup_restore_exact_bytes_and_metadata(self):
        self.prepare(); self.assertEqual(m.verify(self.backup)['entries'],self.original)
        dst=self.home/'recovery'
        # Restores of managed state require an independent manifest pin and a
        # pinned target checker (the real target binary).
        checker=self.candidate/'waf-proxy'
        m.stage_restore(self.backup,dst,manifest_pin=m.digest(self.backup/'manifest.json'),package_target=checker,package_target_pin=m.digest(checker))
        self.assertEqual(m.verify(dst,True)['entries'],self.original)
        with self.assertRaises(ValueError):m.verify(dst)
        with self.assertRaises(ValueError):m.restore_activation_check(dst/'image')
        self.assertEqual(m.inventory(self.root),self.original)
        self.assertEqual(os.getxattr(dst/'image/etc/waf/config.json','user.waf-fixture'),b'preserve')
    @unittest.skipUnless(os.geteuid()==0,'service-owned fixture requires root')
    def test_e063_soc_full_image_stage_hold(self):
        import pwd
        user=pwd.getpwnam('nobody'); d=self.root/m.SOC_ROOT; d.mkdir(mode=0o700)
        os.chown(d,user.pw_uid,user.pw_gid)
        for name,raw in [('workflow.lock',b''),('workflow.v1',b'fixture-checker-wiring-only')]:
            p=d/name;p.write_bytes(raw);p.chmod(0o600);os.chown(p,user.pw_uid,user.pw_gid)
        self.original=m.inventory(self.root); checker=self.candidate/'waf-proxy'; pin=m.digest(checker)
        with self.assertRaisesRegex(ValueError,'pinned checker'):m.backup_image(self.root,self.backup)
        with mock.patch.object(m,'check_soc_image') as semantic:
            m.backup_image(self.root,self.backup,soc_checker=checker,soc_checker_pin=pin)
            self.assertEqual(semantic.call_count,1)
            dst=self.home/'soc-stage'; manifest_pin=m.digest(self.backup/'manifest.json')
            with self.assertRaisesRegex(ValueError,'manifest SHA-256'):m.stage_restore(self.backup,dst,soc_checker=checker,soc_checker_pin=pin)
            m.stage_restore(self.backup,dst,manifest_pin=manifest_pin,soc_checker=checker,soc_checker_pin=pin,package_target=checker,package_target_pin=pin)
            self.assertEqual(semantic.call_count,2)
            self.assertEqual(m.verify(dst,True)['entries'],self.original)
            self.assertTrue((dst/'image'/m.SOC_ROOT/m.RESTORE_HOLD).is_file())
            with self.assertRaisesRegex(ValueError,'activation HOLD'):m.restore_activation_check(dst/'image')
            self.assertEqual(m.inventory(self.root),self.original)

    @unittest.skipUnless(os.geteuid()==0,'service-owned fixture requires root')
    def test_soc_restore_predecessor_preservation(self):
        import pwd
        user=pwd.getpwnam('nobody'); d=self.root/m.SOC_ROOT; d.mkdir(mode=0o700)
        os.chown(d,user.pw_uid,user.pw_gid)
        for name,raw in [('workflow.lock',b''),('workflow.v1',b'fixture-canonical-checker-not-executed')]:
            p=d/name;p.write_bytes(raw);p.chmod(0o600);os.chown(p,user.pw_uid,user.pw_gid)
        with m.locks(self.root,self.home):
            prior=m.current_soc_restore_evidence(self.root)
            m.require_soc_restore_preservation(prior,m.inventory(self.root))
            candidate=dict(m.inventory(self.root));candidate.pop(m.SOC_ROOT+'/workflow.v1')
            with self.assertRaisesRegex(ValueError,'current SOC or audit'):m.require_soc_restore_preservation(prior,candidate)
            candidate=dict(m.inventory(self.root));candidate.pop(m.EVIDENCE_ROOT+'/'+m.EVIDENCE_AUDIT)
            with self.assertRaisesRegex(ValueError,'current SOC or audit'):m.require_soc_restore_preservation(prior,candidate)
            residue=d/'.workflow-123';residue.write_bytes(b'partial evidence');residue.chmod(0o600);os.chown(residue,user.pw_uid,user.pw_gid)
            with self.assertRaises(ValueError):m.current_soc_restore_evidence(self.root)
            self.assertEqual(residue.read_bytes(),b'partial evidence')

    def soc_evidence_fixture(self):
        import pwd
        user=pwd.getpwnam('nobody'); d=self.root/m.SOC_ROOT; d.mkdir(mode=0o700)
        os.chown(d,user.pw_uid,user.pw_gid)
        for name,raw in [('workflow.lock',b''),('workflow.v1',b'broken journal'),('.workflow-123',b'partial'),('.workflow-456',b'')]:
            p=d/name; p.write_bytes(raw); p.chmod(0o600); os.chown(p,user.pw_uid,user.pw_gid)
        for name in (m.EVIDENCE_AUDIT,m.EVIDENCE_AUDIT+'.1',m.EVIDENCE_AUDIT+'.lock'):
            os.chown(self.root/m.EVIDENCE_ROOT/name,user.pw_uid,user.pw_gid)
        return user,d

    @unittest.skipUnless(os.geteuid()==0,'service-owned fixture requires root')
    def test_soc_evidence_only_capture_and_isolation(self):
        user,d=self.soc_evidence_fixture(); uid,gid=user.pw_uid,user.pw_gid
        before=m.inventory(self.root)
        result=m.backup_soc_evidence(self.root,self.backup,uid,gid,lambda:None)
        pin=m.digest(self.backup/'manifest.json')
        self.assertEqual(result,m.verify_soc_evidence(self.backup,uid,gid,pin))
        for flag in ('restore_admitted','activation_approved','result_inferred','fence_released','automatic_replay'):
            self.assertIs(result[flag],False)
        self.assertEqual((self.backup/'image'/m.SOC_ROOT/'workflow.v1').read_bytes(),b'broken journal')
        self.assertEqual((self.backup/'image'/m.SOC_ROOT/'.workflow-456').read_bytes(),b'')
        self.assertEqual(m.inventory(self.root),before)
        with self.assertRaises(ValueError): m.verify(self.backup)
        with self.assertRaises(ValueError): m.verify_evidence(self.backup,uid)
        with self.assertRaises(ValueError): m.stage_restore(self.backup,self.home/'stage',manifest_pin=pin)
        self.assertFalse((self.home/'stage').exists())
        with self.assertRaises(ValueError): m.verify_soc_evidence(self.backup,uid,gid,'0'*64)
        with self.assertRaises(ValueError): m.backup_soc_evidence(self.root,self.backup,uid,gid,lambda:None)
        (self.backup/'image'/m.SOC_ROOT/'.workflow-123').write_bytes(b'tampered')
        with self.assertRaises(ValueError): m.verify_soc_evidence(self.backup,uid,gid,pin)

    @unittest.skipUnless(os.geteuid()==0,'service-owned fixture requires root')
    def test_soc_evidence_only_missing_state_and_refusals(self):
        user,d=self.soc_evidence_fixture(); uid,gid=user.pw_uid,user.pw_gid
        (d/'workflow.v1').unlink()
        m.backup_soc_evidence(self.root,self.backup,uid,gid,lambda:None)
        self.assertFalse((self.backup/'image'/m.SOC_ROOT/'workflow.v1').exists())
        self.assertFalse((d/'workflow.v1').exists())
        dst=self.home/'refused'
        bad=d/'unknown'; bad.write_bytes(b'x')
        with self.assertRaises(ValueError): m.backup_soc_evidence(self.root,dst,uid,gid,lambda:None)
        bad.unlink(); bad=d/'.workflow-777'; bad.symlink_to(d/'.workflow-123')
        with self.assertRaises(ValueError): m.backup_soc_evidence(self.root,dst,uid,gid,lambda:None)
        bad.unlink(); lock=d/'workflow.lock'
        with lock.open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(OSError): m.backup_soc_evidence(self.root,dst,uid,gid,lambda:None)
        lock.unlink()
        with self.assertRaises(OSError): m.backup_soc_evidence(self.root,dst,uid,gid,lambda:None)
        self.assertFalse(dst.exists()); self.assertFalse(lock.exists())

    def test_core_review_journal_restore_requires_target_and_hold(self):
        journal=self.root/m.REVIEW_STATE_ROOT; journal.mkdir(mode=0o700)
        lock=journal/'journal.lock'; lock.write_bytes(b''); lock.chmod(0o600)
        self.original=m.inventory(self.root); self.prepare()
        dst=self.home/'review-stage'; manifest_pin=m.digest(self.backup/'manifest.json')
        with self.assertRaisesRegex(ValueError,'manifest SHA-256'):m.stage_restore(self.backup,dst)
        with self.assertRaisesRegex(ValueError,'target checker'):m.stage_restore(self.backup,dst,manifest_pin=manifest_pin)
        checker=self.candidate/'waf-proxy'
        with mock.patch.object(m,'package_check_review_state') as semantic:
            m.stage_restore(self.backup,dst,manifest_pin=manifest_pin,package_target=checker,package_target_pin=m.digest(checker))
            self.assertEqual(semantic.call_count,1)
        self.assertEqual(m.verify(dst,True)['entries'],self.original)
        self.assertTrue((dst/'image/etc/waf'/m.RESTORE_HOLD).is_file())
        with self.assertRaisesRegex(ValueError,'activation HOLD'):m.restore_activation_check(dst/'image')
        self.assertEqual(m.inventory(self.root),self.original)

    def test_manual_recovery_custody_preserves_unresolved_evidence(self):
        version='a'*32
        journal=self.root/m.REVIEW_STATE_ROOT
        journal.mkdir(mode=0o700)
        lock=journal/'journal.lock';lock.write_bytes(b'');lock.chmod(0o600)
        intent=journal/(version+'.intent.json');intent.write_bytes(b'partial fixture intent');intent.chmod(0o600)
        self.original=m.inventory(self.root);self.prepare()
        pin=m.digest(self.backup/'manifest.json');receipt=self.home/('review-custody-'+version+'.json')
        def record(p=pin):
            with m.locks(self.root,self.home):
                return m.record_manual_recovery_custody(self.root,self.home,self.backup,receipt,p,version,'fixture review',lambda:None)
        with self.assertRaisesRegex(ValueError,'pin mismatch'):record('b'*64)
        self.assertFalse(receipt.exists())
        with lock.open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):record()
        self.assertFalse(receipt.exists())
        result=record();self.assertEqual(m.read_json(receipt),result)
        self.assertEqual(result['status'],'MANUAL_RECOVERY_CUSTODY_ONLY')
        self.assertEqual(result['backup_manifest_sha256'],pin)
        for key in ('result_inferred','terminal_verified','restore_admitted','state_changed','fence_released','automatic_replay'):
            self.assertIs(result[key],False)
        self.assertEqual(m.inventory(self.root),self.original)
        self.assertFalse((journal/(version+'.outcome.json')).exists())
        before=receipt.read_bytes()
        with self.assertRaisesRegex(ValueError,'already exists'):record()
        self.assertEqual(receipt.read_bytes(),before)

    def test_manual_recovery_custody_rejects_stale_backup_and_keeps_absence(self):
        self.prepare();version='b'*32;pin=m.digest(self.backup/'manifest.json')
        receipt=self.home/('review-custody-'+version+'.json')
        def record():
            with m.locks(self.root,self.home):
                return m.record_manual_recovery_custody(self.root,self.home,self.backup,receipt,pin,version,'fixture orphan review',lambda:None)
        audit=self.root/'var/lib/waf-proxy/admin-audit.jsonl'
        before=audit.stat();raw=audit.read_bytes();audit.write_bytes(raw+b'changed')
        with self.assertRaisesRegex(ValueError,'not the exact current'):record()
        self.assertFalse(receipt.exists())
        audit.write_bytes(raw);os.utime(audit,ns=(before.st_atime_ns,before.st_mtime_ns))
        result=record();self.assertFalse(result['review_journal_present'])
        self.assertFalse((self.root/m.REVIEW_STATE_ROOT).exists())
        self.assertFalse(result['restore_admitted']);self.assertFalse(result['terminal_verified'])

    def test_core_rule_entry_custody(self):
        self.assertFalse(m.check_rule_entry_custody(self.root,self.original))
        conf=self.root/'etc/waf/config.json'
        conf.write_text(json.dumps({'policies':[{'rules_path':'/outside/coraza.conf'}],'sites':[]}))
        entries=m.inventory(self.root)
        with self.assertRaisesRegex(ValueError,'outside captured image or missing'):
            m.check_rule_entry_custody(self.root,entries)
        conf.write_text(json.dumps({'policies':[{'rules_path':'/etc/waf/coraza.conf'}],'sites':[]}))
        entries=m.inventory(self.root)
        (self.root/'etc/waf/coraza.conf').write_text('different')
        with self.assertRaisesRegex(ValueError,'rule entry image changed'):
            m.check_rule_entry_custody(self.root,entries)

    def test_core_outbox_maintenance_shared_target_admission(self):
        spool='var/lib/waf-proxy/notification-outbox'
        d=self.root/spool; d.chmod(0o700)
        entries=m.inventory(self.root); pin='a'*64; binary=self.candidate/'waf-proxy'
        service=mock.Mock(pw_uid=d.stat().st_uid,pw_gid=d.stat().st_gid)
        accepted=subprocess.CompletedProcess([],0,b'PACKAGE_OUTBOX_VERIFIED_NO_ACTIVATION\n',b'')
        with mock.patch.object(m.pwd,'getpwnam',return_value=service),mock.patch.object(m,'package_checker',return_value=accepted) as checker:
            m.package_check_outbox(self.root,entries,binary,pin)
            self.assertEqual(checker.call_args.args[:4],(binary,pin,service,'-verify-package-outbox'))
            checker.return_value=subprocess.CompletedProcess([],1,b'',b'refused')
            with self.assertRaisesRegex(ValueError,'target cannot verify'):m.package_check_outbox(self.root,entries,binary,pin)
            checker.return_value=accepted
            (d/'state.tmp').write_bytes(b'unresolved'); pending=m.inventory(self.root)
            with self.assertRaisesRegex(ValueError,'pending or unexpected'):m.package_check_outbox(self.root,pending,binary,pin)
            (d/'state.tmp').unlink()
            (d/'outbox.lock').unlink()
            missing=m.inventory(self.root)
            with self.assertRaisesRegex(ValueError,'incomplete'):m.package_check_outbox(self.root,missing,binary,pin)

    def test_core_standalone_outbox_stage_requires_shared_checker(self):
        self.prepare(); pin=m.digest(self.backup/'manifest.json'); dst=self.home/'outbox-stage'
        binary=self.candidate/'waf-proxy'
        with mock.patch.object(m,'check_evidence_binary'),mock.patch.object(m,'check_managed_rule_target'),mock.patch.object(m,'package_check_outbox',side_effect=ValueError('outbox HOLD')) as checker:
            with self.assertRaisesRegex(ValueError,'outbox HOLD'):
                m.stage_restore(self.backup,dst,manifest_pin=pin,package_target=binary,package_target_pin='a'*64)
            self.assertEqual(checker.call_count,1)
            self.assertFalse(dst.exists())
            self.assertEqual(m.inventory(self.root),self.original)

    def test_core_standalone_upgrade_outbox_refused_before_intent(self):
        approval=self.prepare()
        with mock.patch.object(m,'raw_guarded_source_target'),mock.patch.object(m,'check_managed_rule_target'),mock.patch.object(m,'package_check_outbox',side_effect=ValueError('outbox HOLD')) as checker:
            with self.assertRaisesRegex(ValueError,'outbox HOLD'):self.run_upgrade(approval)
            self.assertEqual(checker.call_count,1)
            self.assertFalse((self.home/'source-upgrade-incomplete.json').exists())
            self.assertEqual(m.inventory(self.root),self.original)

    def test_core_alternate_review_journal_refused(self):
        self.assertFalse(m.package_review_state_present({'etc/waf':{'kind':'dir'}}))
        with self.assertRaisesRegex(ValueError,'unsupported policy journal location'):
            m.package_review_state_present({'etc/waf/other.json.policy-review':{'kind':'dir'}})

    def test_package_state_projection_preserves_file_bytes_metadata(self):
        before={'etc/waf':{'kind':'dir','mtime_ns':1,'mode':0o770},'etc/waf/config.json':{'kind':'file','mtime_ns':1,'sha256':'a'*64},'usr/bin/waf-proxy':{'kind':'file','sha256':'b'*64}}
        after={k:dict(v) for k,v in before.items()};after['etc/waf']['mtime_ns']=2;after['usr/bin/waf-proxy']['sha256']='c'*64
        self.assertEqual(m.package_stable_rows(before,m.PACKAGE_STATE_ROOTS),m.package_stable_rows(after,m.PACKAGE_STATE_ROOTS))
        after['etc/waf/config.json']['mtime_ns']=2
        self.assertNotEqual(m.package_stable_rows(before,m.PACKAGE_STATE_ROOTS),m.package_stable_rows(after,m.PACKAGE_STATE_ROOTS))
        after['etc/waf/config.json']['mtime_ns']=1;after['etc/waf/config.json.rpmnew']={'kind':'file','sha256':'d'*64}
        self.assertNotEqual(m.package_stable_rows(before,m.PACKAGE_STATE_ROOTS),m.package_stable_rows(after,m.PACKAGE_STATE_ROOTS))
    def test_package_intent_blocks_managed_activation(self):
        m.write_json(self.home/m.PACKAGE_INTENT,{'schema':1,'activation':'NOT_RUN'})
        with self.assertRaisesRegex(ValueError,'incomplete replacement or schema migration; activation HOLD'):m.raw_activation_check(self.root,self.home)
        self.assertTrue((self.home/m.PACKAGE_INTENT).is_file())
    def test_no_overwrite_or_extra_image_paths(self):
        self.prepare()
        with self.assertRaises(ValueError): m.backup_image(self.root,self.backup)
        (self.backup/'image/extra').write_text('unexpected')
        with self.assertRaisesRegex(ValueError,'extra'):m.verify(self.backup)
    def test_corrupt_backup_refused_before_staging(self):
        self.prepare();(self.backup/'image/etc/waf/config.json').write_text('tamper')
        with self.assertRaisesRegex(ValueError,'manifest mismatch'):m.stage_restore(self.backup,self.home/'recovery')
        self.assertFalse((self.home/'recovery').exists())
    def test_unsafe_file_types(self):
        root=self.root/'etc/waf'
        for typ in ('symlink','hardlink','fifo'):
            with self.subTest(typ=typ):
                p=root/'unsafe'
                if typ=='symlink':p.symlink_to('/etc/passwd')
                elif typ=='hardlink':os.link(root/'config.json',p)
                else:os.mkfifo(p)
                try:
                    with self.assertRaisesRegex(ValueError,'unsafe'):m.backup_image(self.root,self.backup)
                finally:p.unlink()
    def test_unknown_schema_refused(self):
        self.prepare();f=self.backup/'manifest.json'; obj=json.loads(f.read_text());obj['schema']=99;f.write_text(json.dumps(obj))
        with self.assertRaisesRegex(ValueError,'schema'):m.verify(self.backup)
    def test_state_lock_contention(self):
        with (self.root/'var/lib/waf-proxy/notification-outbox/outbox.lock').open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                with m.locks(self.root,self.home):self.fail('lock accepted')
    def test_global_lock_contention(self):
        with m.locks(self.root,self.home):
            with self.assertRaises(BlockingIOError):
                with m.locks(self.root,self.home):self.fail('lock accepted')
    def test_offline_exact_inactive_only(self):
        for state,rc in [('inactive',0),('failed',0),('active',0),('activating',0),('deactivating',0),('',1),('inactive',1)]:
            with self.subTest(state=state,rc=rc),mock.patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],rc,state+'\n','')):
                if (state,rc)==('inactive',0):m.offline()
                else:
                    with self.assertRaises(ValueError):m.offline()
    def test_backup_rechecks_state(self):
        def change(): (self.root/'etc/waf/config.json').write_text('changed')
        with self.assertRaisesRegex(ValueError,'source changed'):m.backup_image(self.root,self.backup,change)
        self.assertFalse(self.backup.exists());self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)
    def test_complete_upgrade_preserves_state_and_metadata(self):
        a=self.prepare();self.run_upgrade(a)
        result=m.inventory(self.root)
        for name,rel in m.SWAP.items():self.assertEqual(result[rel]['sha256'],a['target'][name])
        for rel in self.original:
            if rel not in m.SWAP.values():self.assertEqual(result[rel],self.original[rel])
        self.assertFalse((self.home/'source-upgrade-incomplete.json').exists())
        self.assertEqual(json.loads((self.home/'source-upgrade-complete.json').read_text())['activation'],'NOT_RUN')
        self.assertEqual(m.verify(self.backup)['entries'],self.original)
    def test_approval_mismatch_before_write(self):
        a=self.prepare()
        for key,val in [('predecessor_version',''),('target_version',a['predecessor_version']),('compatibility_review',''),('backup_manifest_sha256','0'*64),('operation','automatic')]:
            with self.subTest(key=key):
                b=dict(a,**{key:val})
                with self.assertRaises(ValueError):self.run_upgrade(b)
                self.assertEqual(m.inventory(self.root),self.original)
        a['predecessor']['waf-proxy']='0'*64
        with self.assertRaisesRegex(ValueError,'predecessor'):self.run_upgrade(a)
        self.assertFalse((self.home/'source-upgrade-incomplete.json').exists())
    def test_target_modified_or_non_elf_refused(self):
        a=self.prepare();p=self.candidate/'waf-proxy';p.write_text('not ELF')
        with self.assertRaisesRegex(ValueError,'target mismatch'):self.run_upgrade(a)
        a['target']['waf-proxy']=m.digest(p)
        with self.assertRaisesRegex(ValueError,'architecture'):self.run_upgrade(a)
        self.assertEqual(m.inventory(self.root),self.original)
    def test_live_drift_refuses(self):
        a=self.prepare();(self.root/'var/lib/waf-proxy/admin-audit.jsonl').write_text('new event')
        with self.assertRaisesRegex(ValueError,'live tree differs'):self.run_upgrade(a)
        self.assertFalse((self.home/'source-upgrade-incomplete.json').exists())
    def test_mixed_install_refused(self):
        p=self.root/'usr/bin/waf-proxy';p.parent.mkdir(parents=True);shutil.copyfile('/bin/true',p)
        self.original=m.inventory(self.root);a=self.prepare()
        with self.assertRaisesRegex(ValueError,'mixed'):self.run_upgrade(a)
    def test_offline_failure_before_journal(self):
        a=self.prepare()
        def no():raise ValueError('not inactive')
        with self.assertRaisesRegex(ValueError,'not inactive'):m.upgrade(self.root,self.candidate,self.backup,a,no)
        self.assertEqual(m.inventory(self.root),self.original)
    def test_interrupted_rename_recovery(self):
        a=self.prepare(); n=0
        def fail(src,dst):
            nonlocal n
            n+=1
            if n==3:raise OSError('injected rename failure')
            os.replace(src,dst)
        with self.assertRaises(OSError):self.run_upgrade(a,fail)
        self.assertTrue((self.home/'source-upgrade-incomplete.json').exists())
        with self.assertRaises(ValueError):self.run_upgrade(a)
        m.recover_source(self.root,self.backup,lambda:None)
        self.assertEqual(m.inventory(self.root),self.original)
        self.assertTrue((self.home/'source-upgrade-recovered.json').exists())
    def test_real_sigkill_during_replacement(self):
        a=self.prepare();ap=self.base/'approval.json';ap.write_text(json.dumps(a))
        proc=subprocess.run([sys.executable,'-B',__file__,'--kill-upgrade',str(self.root),str(self.candidate),str(self.backup),str(ap)],timeout=10)
        self.assertEqual(proc.returncode,-signal.SIGKILL)
        self.assertTrue((self.home/'source-upgrade-incomplete.json').exists())
        m.recover_source(self.root,self.backup,lambda:None);self.assertEqual(m.inventory(self.root),self.original)
    def test_disk_headroom_refusal(self):
        with mock.patch.object(m.shutil,'disk_usage',return_value=shutil._ntuple_diskusage(1024,1024,0)):
            with self.assertRaisesRegex(ValueError,'free-space'):m.backup_image(self.root,self.backup)
        self.assertFalse(self.backup.exists());self.assertFalse(list(self.home.glob('.waf-incomplete-*')))
    def test_duplicate_manifest_field_refused(self):
        self.prepare();f=self.backup/'manifest.json';f.write_text(f.read_text().replace('"schema": 1','"schema": 1, "schema": 1'))
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):m.verify(self.backup)
    def test_all_replacement_boundaries(self):
        # Exercise independent transactions for every point before a rename.
        for n in range(1,len(m.SWAP)+1):
            with self.subTest(boundary=n):
                self.setUp();a=self.prepare();calls=0
                def fail(src,dst):
                    nonlocal calls
                    calls+=1
                    if calls==n:raise OSError('boundary')
                    os.replace(src,dst)
                with self.assertRaises(OSError):self.run_upgrade(a,fail)
                m.recover_source(self.root,self.backup,lambda:None)
                self.assertEqual(m.inventory(self.root),self.original)
    def test_recovery_refuses_changed_state(self):
        a=self.prepare()
        def fail(src,dst):raise OSError('injected')
        with self.assertRaises(OSError):self.run_upgrade(a,fail)
        p=self.root/'var/lib/waf-proxy/notification-outbox/state.json';p.write_text('new accepted event')
        with self.assertRaisesRegex(ValueError,'state changed'):m.recover_source(self.root,self.backup,lambda:None)
        self.assertEqual(p.read_text(),'new accepted event')
    def test_recovery_refuses_unknown_binary(self):
        a=self.prepare()
        def fail(src,dst):raise OSError('injected')
        with self.assertRaises(OSError):self.run_upgrade(a,fail)
        p=self.root/m.SWAP['waf-proxy'];p.write_text('unknown')
        with self.assertRaisesRegex(ValueError,'unknown'):m.recover_source(self.root,self.backup,lambda:None)
        self.assertEqual(p.read_text(),'unknown')
    def test_completed_upgrade_not_automatic_rollback(self):
        a=self.prepare();self.run_upgrade(a)
        with self.assertRaisesRegex(ValueError,'completed'):m.recover_source(self.root,self.backup,lambda:None)
    def test_failed_backup_retains_private_incomplete_stage(self):
        with mock.patch.object(m,'copy_image',side_effect=OSError('injected write failure')):
            with self.assertRaises(OSError):m.backup_image(self.root,self.backup)
        self.assertFalse(self.backup.exists());self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)
    def test_core_lineage_refuses_retired_identity_revival(self):
        config=self.root/'etc/waf/config.json'
        config.write_text(json.dumps({'site_lifecycle_version':1,'retired_site_names':['retired'],'sites':[{'name':'active'}]}))
        current=m.lifecycle_image_state(self.root)
        config.write_text(json.dumps({'site_lifecycle_version':1,'retired_site_names':[],'sites':[{'name':'retired'},{'name':'active'}]}))
        with self.assertRaisesRegex(ValueError,'revives or loses'):m.require_lineage_successor(current,m.lifecycle_image_state(self.root))
        config.write_text(json.dumps({'site_lifecycle_version':1,'retired_site_names':['retired','active'],'sites':[{'name':'new'}]}))
        m.require_lineage_successor(current,m.lifecycle_image_state(self.root))

    def test_core_current_recovery_inventory_refuses_unresolved_state(self):
        pending=self.root/'etc/waf/api-schema.json'
        pending.write_text('{"version":3,"pending":{"phase":"reserved"}}')
        before=m.inventory(self.root,roots=('etc/waf',))
        with self.assertRaises(ValueError):m.current_recovery_inventory(self.root,None,None)
        # The approved target checker is the authority; no new parser trusts
        # a clean backup over a refused live predecessor.
        with mock.patch.object(m,'check_evidence_binary'), mock.patch.object(m,'package_check_api_state',side_effect=ValueError('pending current state')) as check:
            with self.assertRaisesRegex(ValueError,'pending current state'):
                m.current_recovery_inventory(self.root,Path('/fixture/checker'),'a'*64)
            check.assert_called_once()
        self.assertEqual(m.inventory(self.root,roots=('etc/waf',)),before)

    def test_unsafe_backup_parent(self):
        self.home.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'private'):m.backup_image(self.root,self.backup)

if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--kill-upgrade':
        root,candidate,backup,ap=map(Path,sys.argv[2:])
        def killed(src,dst):
            os.replace(src,dst);m.syncdir(Path(dst).parent);os.kill(os.getpid(),signal.SIGKILL)
        m.upgrade(root,candidate,backup,json.loads(ap.read_text()),lambda:None,killed)
        raise SystemExit(99)
    unittest.main(verbosity=2)
