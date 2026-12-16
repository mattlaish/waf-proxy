#!/usr/bin/env python3
"""R22 scratch filesystem integration, real selected Go checker, no delivery."""
import importlib.util, json, os, pathlib, shutil, sys, tempfile, unittest, pwd, fcntl
from unittest import mock
sys.dont_write_bytecode=True
P=pathlib.Path
spec=importlib.util.spec_from_file_location('maintenance',P(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIX=P(os.environ['WAF_R22_FIXTURE_DIR']);CHECKER=P(os.environ['WAF_R21_CHECKER']);PIN=m.digest(CHECKER)

class DeliveryEvidenceBackup(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.base=P(self.t.name);self.root=self.base/'source';self.home=self.base/'backups';self.home.mkdir(mode=0o700)
        self.backup=self.home/'backup';self.dest=self.home/'admitted';self.source=self.root/m.EVIDENCE_ROOT
        self.source.parent.mkdir(parents=True);shutil.copytree(FIX,self.source)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        for p in [self.source,*self.source.rglob('*')]:os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.inc=self.source/'active-incidents';self.out=self.source/'notification-outbox'
        self.trust=mock.patch.object(m,'trusted_path',side_effect=lambda p:self.assertEqual(p,CHECKER))
    def put(self,p,raw):
        p.write_bytes(raw);os.chown(p,self.uid,self.gid);p.chmod(0o600)
    def capture(self):
        m.backup_evidence(self.root,self.backup,self.uid,lambda:None,True)
        return m.digest(self.backup/'manifest.json')
    def stage(self,pin):
        with self.trust:return m.stage_evidence(self.backup,self.dest,self.uid,self.gid,pin,CHECKER,PIN)
    def test_exact_backup_stage_no_replay(self):
        os.setxattr(self.out/'state.json','user.waf-r22-test',b'synthetic delivery data')
        before=m.evidence_inventory(self.root,self.uid,True);pin=self.capture()
        self.assertEqual(m.verify_evidence(self.backup,self.uid,pin)['entries'],before)
        self.assertEqual(self.stage(pin)['entries'],before)
        self.assertEqual(m.evidence_inventory(self.root,self.uid,True),before)
        self.assertEqual(m.verify_evidence(self.dest,self.uid,pin,True)['entries'],before)
        a=json.loads((self.dest/'admission.json').read_text());d=a['result']['delivery']
        self.assertEqual(a['activation'],'not_approved');self.assertEqual(d['replay'],'prohibited');self.assertEqual(d['pending_uncertain'],2);self.assertEqual(d['pending_retried'],1);self.assertEqual(d['pending_expired_at_check'],1);self.assertEqual(d['active_incidents'],1);self.assertEqual(d['retained_receiver_assertions'],1);self.assertEqual(d['receiver_persistence'],'not_independently_verified')
        self.assertEqual(os.getxattr(self.dest/'image'/m.EVIDENCE_ROOT/'notification-outbox/state.json','user.waf-r22-test'),b'synthetic delivery data')
        self.assertEqual(m.digest(self.dest/'manifest.json'),pin)
        if os.environ.get('WAF_R22_PROOF_DIR'):
            proof=P(os.environ['WAF_R22_PROOF_DIR']);proof.mkdir(exist_ok=False,parents=True)
            for n in ('manifest.json','admission.json'):shutil.copyfile(self.dest/n,proof/n)
            shutil.copytree(self.dest/'image',proof/'image')
            (proof/'summary.json').write_text(json.dumps({'manifest_sha256':pin,'checker_sha256':PIN,'source_backup_stage_byte_metadata_parity':'PASS','checker_uid':self.uid,'checker_gid':self.gid,'fixture_trust_adapter':True,'activation':'not_approved','replay':'prohibited'},indent=2)+'\n')
    def test_pending_tmp_capture_but_refuse_stage(self):
        self.put(self.out/'state.tmp',b'uncertain synthetic pending write');pin=self.capture()
        self.assertEqual((self.backup/'image'/m.EVIDENCE_ROOT/'notification-outbox/state.tmp').read_bytes(),b'uncertain synthetic pending write')
        with self.assertRaises(ValueError):self.stage(pin)
        self.assertFalse(self.dest.exists());self.assertTrue((self.out/'state.tmp').exists())
    def test_corrupt_capture_but_refuse_stage(self):
        self.put(self.out/'state.json',b'invalid');pin=self.capture()
        with self.assertRaises(ValueError):self.stage(pin)
        self.assertFalse(self.dest.exists())
    def test_real_delivery_lock_contention(self):
        for path in (self.inc/'incident.lock',self.out/'outbox.lock'):
            with self.subTest(path=path.name),path.open('rb') as f:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(OSError):self.capture()
                self.assertFalse(self.backup.exists())
    def test_missing_delivery_lock_never_created(self):
        p=self.inc/'incident.lock';p.unlink()
        with self.assertRaises((ValueError,OSError)):self.capture()
        self.assertFalse(p.exists())
    def test_unknown_incident_residue_refused(self):
        self.put(self.inc/'.incident-123',b'unknown write')
        with self.assertRaises(ValueError):self.capture()
    def test_unsafe_delivery_file(self):
        p=self.out/'state.json';p.rename(self.out/'state.original');p.symlink_to(self.out/'state.original')
        with self.assertRaises(ValueError):self.capture()
    def test_oversize_delivery_file(self):
        with (self.out/'state.json').open('r+b') as f:f.truncate((5<<20)+1)
        with self.assertRaises(ValueError):self.capture()
    def test_legacy_and_profile_isolation(self):
        pin=self.capture()
        with self.assertRaises(ValueError):m.verify(self.backup)
        with self.assertRaises(ValueError):m.stage_restore(self.backup,self.home/'full-restore')
        legacy=self.home/'legacy';m.backup_evidence(self.root,legacy,self.uid,lambda:None)
        self.assertEqual(m.verify_evidence(legacy,self.uid,m.digest(legacy/'manifest.json'))['schema'],2)
        self.assertFalse((legacy/'image'/m.EVIDENCE_ROOT/'notification-outbox').exists())
        with self.assertRaises(ValueError):m.verify_evidence(self.backup,self.uid,'0'*64)
        self.assertEqual(m.verify_evidence(self.backup,self.uid,pin)['schema'],3)
    def test_output_replay_cannot_be_authorized(self):
        pin=self.capture();self.stage(pin);a=json.loads((self.dest/'admission.json').read_text());a['result']['delivery']['replay']='allowed'
        (self.dest/'admission.json').write_text(json.dumps(a))
        with self.assertRaises(ValueError):m.verify_evidence(self.dest,self.uid,pin,True)
    def test_schema3_cannot_use_schema2_result(self):
        pin=self.capture();self.stage(pin);a=json.loads((self.dest/'admission.json').read_text());a['result'].pop('delivery');a['result']['schema']='waf-evidence-admission-v1'
        (self.dest/'admission.json').write_text(json.dumps(a))
        with self.assertRaises(ValueError):m.verify_evidence(self.dest,self.uid,pin,True)

if __name__=='__main__':unittest.main(verbosity=2)
