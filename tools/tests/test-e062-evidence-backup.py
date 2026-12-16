#!/usr/bin/env python3
"""R21 real filesystem backup/staging and actual Go decoder subprocess.
The checker is built from the selected component harness, not the full WAF.
Only its fixture location trust check is adapted; privilege drop and pin are real.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import fcntl
import pwd

sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIX=Path(os.environ['WAF_R21_FIXTURE_DIR']);CHECKER=Path(os.environ['WAF_R21_CHECKER'])
PIN=m.digest(CHECKER)

class EvidenceBackup(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0,'root-only scratch integration required')
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.base=Path(self.t.name);self.root=self.base/'source';self.home=self.base/'backups';self.home.mkdir(mode=0o700)
        self.backup=self.home/'backup';self.dest=self.home/'admitted';self.source=self.root/m.EVIDENCE_ROOT
        self.source.parent.mkdir(parents=True);shutil.copytree(FIX,self.source)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        for p in [self.source,*self.source.rglob('*')]:
            os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.hist=self.source/m.EVIDENCE_HISTORY
        (self.source/'notification-outbox').mkdir();(self.source/'notification-outbox/secret').write_text('excluded synthetic outbox')
        (self.source/'active-incidents').mkdir();(self.source/'active-incidents/checkpoint').write_text('excluded synthetic incident')
        (self.source/'secret.key').write_text('excluded synthetic secret')
        self.original=m.evidence_inventory(self.root,self.uid)
        # The shared harness directory is not a production trusted binary path.
        # In integration only, pin this exact locally built fixture path.
        self.trust=mock.patch.object(m,'trusted_path',side_effect=lambda p:self.assertEqual(p,CHECKER))
    def capture(self):
        self.assertEqual(m.backup_evidence(self.root,self.backup,self.uid,lambda:None),m.evidence_manifest(m.evidence_inventory(self.root,self.uid)))
        return m.digest(self.backup/'manifest.json')
    def stage(self,pin):
        with self.trust:
            return m.stage_evidence(self.backup,self.dest,self.uid,self.gid,pin,CHECKER,PIN)
    def test_real_copy_and_nonroot_checker_admission(self):
        pin=self.capture();self.assertEqual(m.verify_evidence(self.backup,self.uid,pin)['entries'],self.original)
        self.assertEqual(m.evidence_inventory(self.root,self.uid),self.original)
        self.assertEqual({p.name for p in (self.backup/'image'/m.EVIDENCE_ROOT).iterdir()},{p.name for p in FIX.iterdir()})
        self.assertEqual(self.stage(pin)['entries'],self.original)
        self.assertEqual(m.digest(self.dest/'manifest.json'),pin)
        a=json.loads((self.dest/'admission.json').read_text());r=a['result']
        self.assertEqual((r['history_rows'],r['history_segments'],r['receipt_records'],r['exact_references'],r['audit_segments']),(3,2,1,2,2))
        self.assertEqual(a['checker_sha256'],PIN);self.assertEqual(a['activation'],'not_approved')
        self.assertEqual(m.verify_evidence(self.dest,self.uid,pin,True)['entries'],self.original)
        self.assertEqual(m.verify_evidence(self.backup,self.uid,pin)['entries'],self.original)
        self.assertEqual(m.evidence_inventory(self.root,self.uid),self.original)
        self.assertEqual((self.dest/'image'/m.EVIDENCE_ROOT).stat().st_mode&0o777,0o700)
        # Preserve exact test-generated proof for independent review.
        if os.environ.get('WAF_R21_ADMISSION_RESULT'):
            Path(os.environ['WAF_R21_ADMISSION_RESULT']).write_text(json.dumps(a,indent=2)+'\n')
    def test_pin_required_and_no_stage_on_mismatch(self):
        pin=self.capture()
        for bad in (None,'0'*64,'INVALID'):
            with self.subTest(pin=bad),self.assertRaises(ValueError):self.stage(bad)
            self.assertFalse(self.dest.exists())
        # Self-consistent modified backup is not admitted under original pin.
        p=self.backup/'image'/m.EVIDENCE_ROOT/m.EVIDENCE_HISTORY/'events.0001.jsonl'
        p.write_bytes(p.read_bytes()+b'\n')
        entries=m.evidence_inventory(self.backup/'image',self.uid)
        (self.backup/'manifest.json').write_text(json.dumps(m.evidence_manifest(entries),sort_keys=True,indent=2)+'\n')
        self.assertNotEqual(m.digest(self.backup/'manifest.json'),pin)
        with self.assertRaisesRegex(ValueError,'independent manifest'):self.stage(pin)
        self.assertFalse(self.dest.exists())
    def test_byte_capture_of_pending_is_not_admission(self):
        p=self.hist/'preservation-receipts.pending';p.write_bytes((self.hist/'preservation-receipts.v1').read_bytes());os.chown(p,self.uid,self.gid);p.chmod(0o600)
        pin=self.capture();before=m.verify_evidence(self.backup,self.uid,pin)
        with self.assertRaisesRegex(ValueError,'checker refused'):self.stage(pin)
        self.assertFalse(self.dest.exists());self.assertEqual(m.verify_evidence(self.backup,self.uid,pin),before)
        self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)
    def test_missing_or_conflicting_indexed_audit_refuses_staging(self):
        (self.source/'admin-audit.jsonl.segment.0001').write_bytes(b'')
        pin=self.capture()
        with self.assertRaisesRegex(ValueError,'checker refused'):self.stage(pin)
        self.assertFalse(self.dest.exists())
    def test_tamper_detected_before_staging(self):
        pin=self.capture();(self.backup/'image'/m.EVIDENCE_ROOT/m.EVIDENCE_HISTORY/'events.jsonl').write_bytes(b'tamper')
        with self.assertRaisesRegex(ValueError,'manifest mismatch'):self.stage(pin)
        self.assertFalse(self.dest.exists())
    def test_both_live_lock_contention_and_missing_lock(self):
        for lock in (self.hist/'history.lock',self.source/'admin-audit.jsonl.lock'):
            with self.subTest(lock=lock.name),lock.open('rb') as f:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):self.capture()
            self.assertFalse(self.backup.exists())
        (self.hist/'history.lock').unlink()
        with self.assertRaises(FileNotFoundError):self.capture()
        self.assertFalse((self.hist/'history.lock').exists())
    def test_extra_unsafe_and_oversized_evidence_refused(self):
        for typ in ('unknown','symlink','hardlink','fifo','oversize','mode'):
            with self.subTest(typ=typ):
                p=self.hist/'preservation-receipts.pending'
                if typ=='unknown':p=self.hist/'unknown';p.touch()
                elif typ=='symlink':p.symlink_to('/etc/passwd')
                elif typ=='hardlink':os.link(self.hist/'events.jsonl',p)
                elif typ=='fifo':os.mkfifo(p,0o600)
                else:
                    p.touch()
                    if typ=='oversize':p.write_bytes(b'x'*(8*(1<<20)+1))
                    os.chown(p,self.uid,self.gid);p.chmod(0o644 if typ=='mode' else 0o600)
                try:
                    with self.assertRaises(ValueError):self.capture()
                finally:p.unlink()
                self.assertFalse(self.backup.exists())
        p=self.source/'admin-audit.jsonl.2';p.touch()
        with self.assertRaisesRegex(ValueError,'unexpected audit'):self.capture()
    def test_source_drift_preserves_incomplete(self):
        n=0
        def drift():
            nonlocal n;n+=1
            if n==3:(self.hist/'events.0001.jsonl').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'source changed'):m.backup_evidence(self.root,self.backup,self.uid,drift)
        self.assertFalse(self.backup.exists());self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)
    def test_no_clobber_publication(self):
        pin=self.capture();self.dest.mkdir();(self.dest/'sentinel').write_text('keep')
        with self.assertRaisesRegex(ValueError,'destination exists'):self.stage(pin)
        self.assertEqual((self.dest/'sentinel').read_text(),'keep')
        s=self.home/'scratch';s.mkdir();d=self.home/'new-empty';d.mkdir()
        with self.assertRaises(FileExistsError):m.publish_evidence(s,d)
        self.assertTrue(s.is_dir() and d.is_dir())
    def test_checker_pin_and_identity_policy(self):
        pin=self.capture()
        # Production trust check is not bypassed here.
        with self.assertRaises(ValueError):m.check_evidence_binary(CHECKER,PIN)
        with self.trust,self.assertRaisesRegex(ValueError,'checker SHA-256 mismatch'):
            m.stage_evidence(self.backup,self.dest,self.uid,self.gid,pin,CHECKER,'0'*64)
        self.assertFalse(self.dest.exists())
        with self.assertRaises(ValueError):m.verify_evidence(self.backup,self.uid+1,pin)
    def test_no_full_restore_from_evidence_schema(self):
        pin=self.capture();self.stage(pin)
        with self.assertRaises(ValueError):m.verify(self.backup)
        with self.assertRaises(ValueError):m.verify_evidence(self.dest,self.uid,pin)
        with self.assertRaises(ValueError):m.stage_restore(self.backup,self.home/'full')
        self.assertFalse((self.home/'full').exists())
    def test_space_preflight(self):
        with mock.patch.object(m.shutil,'disk_usage',return_value=shutil._ntuple_diskusage(1,1,0)):
            with self.assertRaisesRegex(ValueError,'free-space'):self.capture()
        self.assertFalse(self.backup.exists())

if __name__=='__main__':unittest.main(verbosity=2)
