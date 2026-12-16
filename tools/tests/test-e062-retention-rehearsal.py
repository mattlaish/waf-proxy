#!/usr/bin/env python3
"""R30: exact scratch-only retention rehearsal using real nonroot Go checker.
No live mutation, no product deployment. Trust path adapted for harness only.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import tempfile
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIX=Path(os.environ['WAF_R30_FIXTURE_DIR']);CHECKER=Path(os.environ['WAF_R21_CHECKER']);PIN=m.digest(CHECKER)

class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.base=Path(tmp.name)
        self.root=self.base/'source';self.home=self.base/'backups';self.home.mkdir(mode=0o700)
        self.backup=self.home/'original';self.dest=self.home/'derived';self.source=self.root/m.EVIDENCE_ROOT
        self.source.parent.mkdir(parents=True);shutil.copytree(Path(os.environ['WAF_R30_WIDE_FIXTURE_DIR']) if self._testMethodName=='test_wide_compaction_preserves_every_retained_byte' else FIX,self.source)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        for p in [self.source,*self.source.rglob('*')]:os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.rel=m.EVIDENCE_ROOT+'/'+m.EVIDENCE_HISTORY+'/events.jsonl'
        self.original=m.evidence_inventory(self.root,self.uid,True)
        self.raw=(self.root/self.rel).read_bytes()
        m.backup_evidence(self.root,self.backup,self.uid,lambda:None,True);self.pin=m.digest(self.backup/'manifest.json')
        self.trust=mock.patch.object(m,'trusted_path',side_effect=lambda p:self.assertEqual(p,CHECKER))
    def plan(self):
        with self.trust:return m.evidence_retention_plan(self.backup,self.uid,self.gid,self.pin,CHECKER,PIN)[0]
    def run_rehearsal(self,p,**kw):
        args=dict(backup=self.backup,dest=self.dest,uid=self.uid,gid=self.gid,pin=self.pin,binary=CHECKER,checker_pin=PIN,head=p['policy_head'],source=p['source_sha256'],selection=p['selection_sha256'],ticket='CASE-R30',reason='isolated synthetic retention rehearsal')
        args.update(kw)
        with self.trust:return m.evidence_retention_rehearse(**args)
    def unchanged(self):
        self.assertEqual(m.evidence_inventory(self.root,self.uid,True),self.original)
        self.assertEqual(m.verify_evidence(self.backup,self.uid,self.pin)['entries'],self.original)
        self.assertEqual((self.root/self.rel).read_bytes(),self.raw)
    def test_real_selective_truncate_preserves_held_fresh_and_correlated_batches(self):
        p=self.plan();self.assertTrue(p['eligible']);self.assertEqual((p['rows'],p['held_rows'],p['nonexpired_rows'],p['protected_rows'],p['removed_rows']),(4,1,1,1,1))
        kept=b''.join(self.raw.splitlines(keepends=True)[1:]);self.assertEqual(hashlib.sha256(kept).hexdigest(),p['derived_sha256'])
        self.assertEqual(base64.b64decode(p['remove_bitmap']),b'\x01')
        original_ftruncate=os.ftruncate;calls=[]
        def observed_truncate(fd,length):
            before=os.fstat(fd);calls.append((before.st_ino,before.st_size,length));self.assertEqual(before.st_size,len(self.raw));self.assertEqual(length,len(kept));self.assertNotIn(before.st_ino,[(self.root/self.rel).stat().st_ino,(self.backup/'image'/self.rel).stat().st_ino]);return original_ftruncate(fd,length)
        with mock.patch.object(m.os,'ftruncate',side_effect=observed_truncate):r=self.run_rehearsal(p)
        self.assertEqual(len(calls),1);self.assertEqual((self.dest/'derived-events.jsonl').read_bytes(),kept);self.assertEqual(r['removed_rows'],1);self.assertEqual(r['retained_rows'],3);self.assertEqual(r['removed_logical_bytes'],len(self.raw)-len(kept));self.assertEqual(r['intent_sha256'],m.digest(self.dest/'intent.json'));self.assertEqual(r['activation'],'not_approved');self.unchanged()
        with self.assertRaises(ValueError):m.verify_evidence(self.dest,self.uid,self.pin)
        if os.environ.get('WAF_R30_PROOF_DIR'):
            proof=Path(os.environ['WAF_R30_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=True);shutil.copytree(self.dest,proof/'derivative');(proof/'original-events.jsonl').write_bytes(self.raw);shutil.copy2(self.backup/'manifest.json',proof/'original-manifest.json');(proof/'inode-observation.json').write_text(json.dumps({'source_inode':(self.root/self.rel).stat().st_ino,'backup_inode':(self.backup/'image'/self.rel).stat().st_ino,'scratch_inode':calls[0][0],'before_bytes':calls[0][1],'after_bytes':calls[0][2]},indent=2)+'\n')
    def test_wide_compaction_preserves_every_retained_byte(self):
        p=self.plan();self.assertTrue(p['eligible']);self.assertEqual((p['rows'],p['removed_rows'],p['nonexpired_rows']),(160,80,80));self.assertGreater(len(self.raw),32768)
        bits=base64.b64decode(p['remove_bitmap']);lines=self.raw.splitlines(keepends=True);kept=b''.join(x for i,x in enumerate(lines) if not bits[i//8]&(1<<(i%8)))
        self.assertEqual(len(kept.splitlines()),80);r=self.run_rehearsal(p);self.assertEqual((self.dest/'derived-events.jsonl').read_bytes(),kept);self.assertEqual(r['derived_sha256'],hashlib.sha256(kept).hexdigest());self.unchanged()
    def test_exact_authorization_and_independent_pin(self):
        p=self.plan()
        for key in ('pin','head','source','selection','checker_pin'):
            with self.subTest(key=key),self.assertRaises(ValueError):self.run_rehearsal(p,**{key:'f'*64})
            self.assertFalse(self.dest.exists())
        self.unchanged()
    def test_destination_existing_and_publication_race(self):
        p=self.plan();self.dest.mkdir()
        with self.assertRaises(ValueError):self.run_rehearsal(p)
        self.dest.rmdir();original=m.publish_evidence
        def collide(stage,dest):dest.mkdir();(dest/'sentinel').write_bytes(b'keep');return original(stage,dest)
        with mock.patch.object(m,'publish_evidence',side_effect=collide),self.assertRaises(OSError):self.run_rehearsal(p)
        self.assertEqual((self.dest/'sentinel').read_bytes(),b'keep');self.assertEqual(len(list(self.home.glob('.waf-retention-incomplete-*'))),1);self.unchanged()
    def test_interrupt_before_truncate_preserves_prepared_intent_and_source(self):
        p=self.plan()
        with mock.patch.object(m.os,'ftruncate',side_effect=OSError('injected scratch truncation failure')),self.assertRaises(OSError):self.run_rehearsal(p)
        self.assertFalse(self.dest.exists());stages=list(self.home.glob('.waf-retention-incomplete-*'));self.assertEqual(len(stages),1);self.assertTrue((stages[0]/'intent.json').is_file());self.assertFalse((stages[0]/'result.json').exists());self.assertEqual((stages[0]/'derived-events.jsonl').stat().st_size,len(self.raw));self.unchanged()
    def test_reject_tampered_and_noncanonical_selection(self):
        p=self.plan()
        for key,val in [('eligible',False),('removed_rows',0),('remove_bitmap','gA=='),('selection_sha256','a'*64),('derived_sha256','not-digest'),('activation','approved')]:
            q=copy.deepcopy(p);q[key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):m.validate_retention_plan(q)
        self.unchanged()
    def test_go_admission_rejects_pending_evidence(self):
        q=self.backup/'image'/m.EVIDENCE_ROOT/'notification-outbox/state.tmp';state=q.with_name('state.json');shutil.copy2(state,q);os.chown(q,self.uid,self.gid);q.chmod(0o600)
        # Simulate a separately pinned captured pending image. Byte verification
        # may succeed, but the actual semantic planner must refuse.
        entries=m.evidence_inventory(self.backup/'image',self.uid,True);(self.backup/'manifest.json').write_text(json.dumps(m.evidence_manifest(entries,True),sort_keys=True,indent=2)+'\n');self.pin=m.digest(self.backup/'manifest.json')
        with self.assertRaisesRegex(ValueError,'checker refused'):self.plan()
        self.assertFalse(self.dest.exists());self.assertTrue(q.is_file());self.assertEqual((self.root/self.rel).read_bytes(),self.raw)
    def test_cli_required_ack_and_exact_pins(self):
        import subprocess,sys
        cmd=[sys.executable,str(Path(m.__file__)),'evidence-retention-rehearse',str(self.backup),str(self.dest)]
        r=subprocess.run(cmd,capture_output=True,text=True);self.assertNotEqual(r.returncode,0);self.assertIn('--ack',r.stderr);self.assertIn('--selection-sha256',r.stderr)
        self.unchanged()

if __name__=='__main__':unittest.main(verbosity=2)
