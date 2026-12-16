#!/usr/bin/env python3
"""R28 real private stage + non-root Go guard probe; no actual service activation."""
import contextlib, copy, importlib.util, io, json, os, pathlib, pwd, shutil, subprocess, sys, tempfile, unittest
from unittest import mock
sys.dont_write_bytecode=True
P=pathlib.Path
ROOT=P(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('maintenance',ROOT/'tools/waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIX=P(os.environ['WAF_R22_FIXTURE_DIR']); CHECKER=P(os.environ['WAF_R21_CHECKER']); CHECKER_PIN=m.digest(CHECKER)

class RestoreGuard(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.base=P(t.name); self.base.chmod(0o755)
        self.root=self.base/'source'; self.home=self.base/'backups'; self.home.mkdir(mode=0o700)
        self.src=self.root/m.EVIDENCE_ROOT; self.src.parent.mkdir(parents=True); shutil.copytree(FIX,self.src)
        for p in (self.root,self.root/"var",self.src.parent):p.chmod(0o755)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        for p in [self.src,*self.src.rglob('*')]:os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.backup=self.home/'backup';self.stage=self.home/'admitted'
        # Copy only the locally built test checker into a traversable scratch dir.
        self.checker=self.base/'checker';shutil.copyfile(CHECKER,self.checker);self.checker.chmod(0o755)
        self.assertEqual(m.digest(self.checker),CHECKER_PIN)
        self.trust=mock.patch.object(m,'trusted_path',side_effect=lambda p:self.assertEqual(p,self.checker))
    def capture_stage(self,delivery=True):
        before=m.evidence_inventory(self.root,self.uid,delivery)
        m.backup_evidence(self.root,self.backup,self.uid,lambda:None,delivery)
        pin=m.digest(self.backup/'manifest.json')
        with self.trust: self.assertEqual(m.stage_evidence(self.backup,self.stage,self.uid,self.gid,pin,self.checker,CHECKER_PIN)['entries'],before)
        self.assertEqual(m.evidence_inventory(self.root,self.uid,delivery),before)
        self.assertEqual(m.verify_evidence(self.backup,self.uid,pin)['entries'],before)
        self.assertEqual(m.verify_evidence(self.stage,self.uid,pin,True)['entries'],before)
        return pin
    def probe(self,path):
        r=subprocess.run([str(self.checker),'-probe-restore-guard',str(path)],user=self.uid,group=self.gid,extra_groups=[],env={'PATH':'/usr/bin:/bin','LANG':'C'},capture_output=True,timeout=10)
        self.assertFalse(r.stdout or r.stderr);return r.returncode
    def test_guarded_stage_copied_to_readable_scratch_runtime(self):
        pin=self.capture_stage(); mfest=m.read_json(self.stage/'manifest.json'); image=self.stage/'image'; markers=m.restore_marker_paths(mfest)
        self.assertEqual(len(markers),3);self.assertEqual(m.digest(self.stage/'manifest.json'),pin)
        for rel in markers:
            self.assertEqual(m.private_json(image/rel,4096),m.restore_marker_body(mfest,pin))
        live=self.base/'scratch-runtime';live.mkdir(mode=0o755);copied=live/m.EVIDENCE_ROOT;copied.parent.mkdir(parents=True)
        # Exact file and directory metadata copy of original data plus guard overlay.
        entries=m.inventory(image,roots=(m.EVIDENCE_ROOT,));m.copy_image(image,live,entries)
        copied.chmod(0o750);os.chown(copied,0,self.gid)
        for p in (live,live/"var",copied.parent):p.chmod(0o755)
        # Positive control verifies the probe is not only rejecting inaccessible parents.
        self.assertEqual(self.probe(self.src/'notification-outbox'),0)
        before=m.inventory(live,roots=(m.EVIDENCE_ROOT,))
        self.assertEqual(self.probe(copied/'notification-outbox'),17)
        self.assertEqual(subprocess.run(["/usr/bin/stat",str(copied/m.RESTORE_HOLD)],user=self.uid,group=self.gid,extra_groups=[],capture_output=True).returncode,0)
        with self.assertRaisesRegex(ValueError,'activation HOLD'):m.raw_activation_check(live,self.home)
        self.assertEqual(m.inventory(live,roots=(m.EVIDENCE_ROOT,)),before)
        if os.environ.get('WAF_R28_PROOF_DIR'):
            proof=P(os.environ['WAF_R28_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=False)
            for n in ('manifest.json','admission.json'):shutil.copyfile(self.stage/n,proof/n)
            for rel in markers:
                dst=proof/'markers'/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(image/rel,dst)
            for name in ('notification-outbox/state.json','active-incidents/active.v1'):
                dst=proof/'payload'/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(image/m.EVIDENCE_ROOT/name,dst)
            (proof/'summary.json').write_text(json.dumps({'manifest_sha256':pin,'checker_sha256':CHECKER_PIN,'checker_uid':self.uid,'checker_gid':self.gid,'fixture_trust_adapter':True,'nonroot_clear_probe_rc':0,'nonroot_held_probe_rc':17,'staged_payload_manifest_parity':'PASS','marker_count':3,'managed_preflight':'HOLD','activation':'not_approved','delivery_replay':'prohibited'},indent=2)+'\n')
    def test_each_store_marker_survives_directory_only_copy(self):
        self.capture_stage(); image=self.stage/'image'/m.EVIDENCE_ROOT
        for name in m.RESTORE_DIRS:
            with self.subTest(name=name):
                root=self.base/('partial-'+name);root.mkdir(mode=0o755);root.chmod(0o755);target=root/name
                shutil.copytree(image/name,target);os.chown(target,self.uid,self.gid);target.chmod(0o700)
                self.assertEqual(self.probe(root/'notification-outbox'),17)
                self.assertEqual(subprocess.run(["/usr/bin/stat",str(target/m.RESTORE_HOLD)],user=self.uid,group=self.gid,extra_groups=[],capture_output=True).returncode,0)
    def test_tampered_or_missing_overlay_refuses_verify(self):
        pin=self.capture_stage();mark=self.stage/'image'/m.EVIDENCE_ROOT/m.RESTORE_HOLD;raw=mark.read_bytes()
        mark.write_bytes(b'{}');self.assertRaises(ValueError,m.verify_evidence,self.stage,self.uid,pin,True)
        self.assertRaises(ValueError,m.restore_activation_check,self.stage/'image')
        mark.unlink();self.assertRaises((ValueError,OSError),m.verify_evidence,self.stage,self.uid,pin,True)
        mark.write_bytes(raw);mark.chmod(0o600);self.assertEqual(m.verify_evidence(self.stage,self.uid,pin,True)['schema'],3)
    def test_stage_not_ordinary_backup_or_new_stage(self):
        pin=self.capture_stage()
        self.assertRaises(ValueError,m.verify_evidence,self.stage,self.uid,pin)
        with self.trust,self.assertRaises(ValueError):m.stage_evidence(self.stage,self.home/'again',self.uid,self.gid,pin,self.checker,CHECKER_PIN)
        with self.assertRaises(ValueError):m.evidence_inventory(self.stage/'image',self.uid,True)
        self.assertFalse((self.home/'again').exists())
    def test_schema2_base_marker(self):
        pin=self.capture_stage(False); image=self.stage/'image';manifest=m.read_json(self.stage/'manifest.json')
        self.assertEqual(len(m.restore_marker_paths(manifest)),1)
        self.assertTrue((image/m.EVIDENCE_ROOT/m.RESTORE_HOLD).exists());self.assertEqual(m.verify_evidence(self.stage,self.uid,pin,True)['schema'],2)
        with self.assertRaisesRegex(ValueError,'activation HOLD'):m.raw_activation_check(image,self.home)
    def test_unsafe_or_unreadable_marker_denies(self):
        mark=self.src/m.RESTORE_HOLD
        mark.symlink_to('missing');self.assertRaises(ValueError,m.restore_activation_check,self.root);self.assertEqual(self.probe(self.src/'notification-outbox'),17);mark.unlink()
        mark.mkdir();self.assertRaises(ValueError,m.restore_activation_check,self.root);mark.rmdir()
        # Real non-root permission denial, with positive control above.
        self.src.chmod(0o000);self.assertEqual(self.probe(self.src/'notification-outbox'),17)
        self.src.chmod(0o700);self.assertEqual(self.probe(self.src/'notification-outbox'),0)
        with mock.patch.object(m,'raw_exists',side_effect=PermissionError('denied')):
            self.assertRaises(PermissionError,m.raw_activation_check,self.root,self.home)
    def test_source_replacement_refuses_before_mutation(self):
        pin=self.capture_stage(); image=self.stage/'image'; before=m.inventory(image,roots=(m.EVIDENCE_ROOT,))
        with self.assertRaisesRegex(ValueError,'activation HOLD'):m.upgrade(image,self.base/'candidate',self.backup,{},lambda:None)
        with self.assertRaisesRegex(ValueError,'activation HOLD'):m.recover_source(image,self.backup,lambda:None)
        self.assertEqual(m.inventory(image,roots=(m.EVIDENCE_ROOT,)),before)
    def test_three_audit_references_per_registry_record(self):
        # Exact real R27 receipt writer + R21 checker fixture, not just counts.
        triple=P(os.environ['WAF_R28_TRIPLE_DIR']);shutil.rmtree(self.src);shutil.copytree(triple,self.src)
        for p in [self.src,*self.src.rglob('*')]:os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.capture_stage(False); r=m.read_json(self.stage/'admission.json')['result']
        self.assertEqual((r['receipt_records'],r['registry_references'],r['exact_references']),(1,3,3))
        r['registry_references']=r['exact_references']=4;r['audit_rows']=max(r['audit_rows'],4+r['unindexed_rows'])
        self.assertRaises(ValueError,m.validate_checker_result,r,False)
    def test_cli_stage_verification_and_startup_order(self):
        pin=self.capture_stage();out=io.StringIO()
        with mock.patch.object(m,'HOME',self.home),mock.patch.object(m.pwd,'getpwnam',return_value=pwd.getpwnam('nobody')),mock.patch.object(sys,'argv',['waf-offline-maintenance','evidence-verify',str(self.stage),'--manifest-sha256',pin,'--staged']),contextlib.redirect_stdout(out):m.main()
        self.assertIn('EVIDENCE_STAGE_HOLD_VERIFIED_NO_ACTIVATION',out.getvalue())
        go=(ROOT/'main.go').read_text().split('func main() {',1)[1]
        self.assertLess(go.index('guardedRuntimeOutboxPath('),go.index('loadConfig('));self.assertLess(go.index('guardedRuntimeOutboxPath('),go.index('newPersistentNotifier('));self.assertLess(go.index('guardedRuntimeOutboxPath('),go.index('startIncidentRecovery('))
        for n in ('waf-proxy.service','waf-tls-frontend.service'):self.assertIn('ExecStartPre=+/usr/sbin/waf-offline-maintenance raw-activation-check',(ROOT/n).read_text())

if __name__=='__main__':unittest.main(verbosity=2)
