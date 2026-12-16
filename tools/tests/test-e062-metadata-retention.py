#!/usr/bin/env python3
"""R31 actual offline reclaim only in isolated synthetic trees; no host state."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
CHECKER=Path(os.environ['WAF_R21_CHECKER']);PIN=m.digest(CHECKER)
MIXED=Path(os.environ['WAF_R31_FIXTURE_DIR']);FULL=Path(os.environ['WAF_R31_FULL_FIXTURE_DIR'])

class Reclaim(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.base=Path(tmp.name);self.base.chmod(0o755)
        self.root=self.base/'synthetic-host';self.home=self.base/'private-maintenance';self.home.mkdir(mode=0o700)
        self.source=self.root/m.EVIDENCE_ROOT;self.source.parent.mkdir(parents=True)
        full=self._testMethodName=='test_last_full_slot_reopens_and_accepts_new_event'
        shutil.copytree(FULL if full else MIXED,self.source)
        self.source.chmod(0o755)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        for p in self.source.rglob('*'):os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
        self.hist=self.source/m.EVIDENCE_HISTORY
        self.active=self.hist/('events.0003.jsonl' if full else 'events.jsonl')
        self.rel=self.active.relative_to(self.root).as_posix();self.backup=self.home/'capture'
        self.original=m.evidence_inventory(self.root,self.uid,True);self.raw=self.active.read_bytes();self.old_inode=self.active.stat().st_ino
        self.seals={p.name:p.read_bytes() for p in self.hist.iterdir() if p.name.startswith('events.') and p!=self.active}
        m.backup_evidence(self.root,self.backup,self.uid,lambda:None,True);self.pin=m.digest(self.backup/'manifest.json')
        self.receipt=self.home/(m.METADATA_PREFIX+self.pin);self.approval=self.home/m.METADATA_APPROVAL
        self.hold=self.hist/m.METADATA_HOLD;self.pending=self.hist/m.METADATA_PENDING
        self.trust=mock.patch.object(m,'trusted_path',side_effect=lambda p:self.assertEqual(p,CHECKER))
        self.guard=lambda uid,paths:None # production /proc scan not asserted by this callback
        self.args=(self.root,self.backup,self.uid,self.gid,self.pin,CHECKER,PIN,lambda:None)
    def plan(self):
        with self.trust:return m.metadata_plan(*self.args,self.guard)
    def approve(self):
        view=self.plan();a=dict(view['approval_template'],ticket='CASE-R31',reason='isolated synthetic fixture only');m.write_json(self.approval,a);return view['plan']
    def apply(self,**kw):
        with self.trust:return m.metadata_reclaim(*self.args,**dict({'guard':self.guard},**kw))
    def gate(self):return m.raw_activation_check(self.root,self.home)
    def gate_denied(self):
        with self.assertRaises((ValueError,OSError,KeyError,TypeError)):self.gate()
    def backup_unchanged(self):
        self.assertEqual(m.verify_evidence(self.backup,self.uid,self.pin)['entries'],self.original)
        self.assertEqual((self.backup/'image'/self.rel).read_bytes(),self.raw)
    def unchanged(self):
        self.assertEqual(m.evidence_inventory(self.root,self.uid,True),self.original);self.backup_unchanged();self.assertEqual(self.active.stat().st_ino,self.old_inode)
    def retained(self,p):
        bits=base64.b64decode(p['remove_bitmap']);return b''.join(x for i,x in enumerate(self.raw.splitlines(keepends=True)) if not bits[i//8]&(1<<(i%8)))
    def verify_success(self,p,r):
        self.assertEqual(self.active.read_bytes(),self.retained(p));self.assertNotEqual(self.active.stat().st_ino,self.old_inode)
        self.assertEqual(m.digest(self.active),p['derived_sha256']);self.assertFalse(self.hold.exists());self.assertFalse(self.pending.exists())
        self.assertEqual(r['removed_rows'],p['removed_rows']);self.assertEqual(r['removed_logical_bytes'],p['removed_bytes']);self.assertTrue(r['retired_inode_unlinked']);self.assertEqual(r['activation'],'not_approved')
        for name,raw in self.seals.items():self.assertEqual((self.hist/name).read_bytes(),raw)
        self.assertEqual(m.metadata_read_receipt(self.receipt)[3],r);self.assertEqual(self.gate()['status'],'RAW_ROTATION_GUARD_CLEAR');self.backup_unchanged()
        entries=m.evidence_inventory(self.root,self.uid,True);expected={k:dict(v) for k,v in self.original.items()};expected[self.rel].update(size=len(self.retained(p)),sha256=p['derived_sha256']);hist=self.hist.relative_to(self.root).as_posix();expected[hist]['mtime_ns']=entries[hist]['mtime_ns'];self.assertEqual(entries,expected)
    def probe(self,flag):
        return subprocess.run([str(CHECKER),flag,str(self.source/'notification-outbox' if flag=='-probe-restore-guard' else self.source)],user=self.uid,group=self.gid,extra_groups=[],capture_output=True,timeout=60)
    def test_disabled_by_default_and_plan_read_only(self):
        p=self.plan();self.assertTrue(p['plan']['eligible']);self.assertEqual(p['default'],'disabled_without_exact_approval')
        with self.assertRaisesRegex(ValueError,'disabled'):self.apply()
        self.assertFalse(self.receipt.exists());self.assertFalse(self.hold.exists());self.unchanged()
    def test_wrong_approval_and_stale_source(self):
        p=self.approve();a=m.raw_receipt_json(self.approval)
        for key,value in [('enabled',False),('policy_head','f'*64),('source_sha256','f'*64),('selection_sha256','f'*64),('derived_sha256','f'*64),('checker_sha256','f'*64),('active_segment',1)]:
            self.approval.write_text(json.dumps(dict(a,**{key:value}),sort_keys=True,indent=2)+'\n')
            with self.subTest(key=key),self.assertRaises(ValueError):self.apply()
            self.assertFalse(self.receipt.exists())
        self.approval.write_text(json.dumps(a,sort_keys=True,indent=2)+'\n');self.unchanged()
        self.active.write_bytes(self.raw+b'changed\n')
        with self.assertRaisesRegex(ValueError,'differs'):self.apply()
        self.assertFalse(self.receipt.exists());self.assertEqual(self.active.read_bytes(),self.raw+b'changed\n');self.backup_unchanged()
    def test_actual_exchange_retire_and_exact_retention(self):
        p=self.approve();self.assertEqual((p['rows'],p['removed_rows'],p['held_rows'],p['nonexpired_rows'],p['protected_rows']),(4,1,1,1,1))
        self.assertEqual(self.probe('-probe-restore-guard').returncode,0)
        unlink=Path.unlink;seen=[]
        def observed(path,*a,**kw):
            if path==self.pending:
                seen.append(path.stat().st_ino);self.assertEqual(path.read_bytes(),self.raw);self.assertTrue((self.receipt/'published.json').is_file());self.assertEqual(self.probe('-probe-restore-guard').returncode,17)
            return unlink(path,*a,**kw)
        with mock.patch.object(Path,'unlink',observed):r=self.apply()
        self.assertEqual(seen,[self.old_inode]);self.verify_success(p,r);self.assertEqual(self.probe('-probe-restore-guard').returncode,0)
        with self.assertRaises(ValueError):self.apply()
        self.assertEqual(self.apply(recover=True),r)
        if os.environ.get('WAF_R31_PROOF_DIR'):
            proof=Path(os.environ['WAF_R31_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=True);shutil.copytree(self.receipt,proof/'mixed-receipt');shutil.copy2(self.backup/'manifest.json',proof/'mixed-backup-manifest.json');(proof/'mixed-original.jsonl').write_bytes(self.raw);shutil.copy2(self.active,proof/'mixed-active.jsonl');(proof/'mixed-inodes.json').write_text(json.dumps({'original':self.old_inode,'retired_unlinked':seen[0],'active':self.active.stat().st_ino,'before':len(self.raw),'after':self.active.stat().st_size},indent=2)+'\n')
    def test_last_full_slot_reopens_and_accepts_new_event(self):
        p=self.approve();self.assertEqual((p['active_segment'],p['rows'],p['removed_rows'],p['nonexpired_rows']),(3,50000,49999,1))
        r=self.apply();self.verify_success(p,r);after=self.active.read_bytes();self.assertEqual(len(after.splitlines()),1)
        # Real existing non-root history opener and append, not an adapter for storage.
        probe=self.probe('-probe-metadata-append');self.assertEqual(probe.returncode,0,probe.stderr);self.assertEqual(len(self.active.read_bytes().splitlines()),2);self.assertTrue(self.active.read_bytes().startswith(after))
        for name,raw in self.seals.items():self.assertEqual((self.hist/name).read_bytes(),raw)
        post=self.home/'post';m.backup_evidence(self.root,post,self.uid,lambda:None,True);postpin=m.digest(post/'manifest.json')
        with self.trust:admission=m.run_evidence_checker(post,CHECKER,PIN,self.uid,self.gid,True)
        self.assertEqual((admission['history_segments'],admission['history_rows']),(4,5));self.backup_unchanged()
        if os.environ.get('WAF_R31_PROOF_DIR'):
            proof=Path(os.environ['WAF_R31_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=True);shutil.copytree(self.receipt,proof/'full-receipt');shutil.copy2(self.backup/'manifest.json',proof/'full-backup-manifest.json');shutil.copy2(post/'manifest.json',proof/'full-post-manifest.json');(proof/'full-post-admission.json').write_text(json.dumps(admission,sort_keys=True,indent=2)+'\n');(proof/'full-original-active.jsonl').write_bytes(self.raw);(proof/'full-reclaimed-active.jsonl').write_bytes(after);shutil.copy2(self.active,proof/'full-after-append.jsonl');(proof/'full-inodes.json').write_text(json.dumps({'original':self.old_inode,'active':self.active.stat().st_ino,'before':len(self.raw),'reclaimed_size':len(after),'after_append':self.active.stat().st_size},indent=2)+'\n')
    def test_writer_and_existing_lock_refusal(self):
        self.approve()
        def deny(*a):raise ValueError('writer still visible')
        with self.assertRaisesRegex(ValueError,'writer'):self.apply(guard=deny)
        with m.evidence_locks(self.root,self.home,self.uid,True):
            with self.assertRaises(BlockingIOError):self.apply()
        self.assertFalse(self.receipt.exists());self.unchanged()
    def test_missing_or_tampered_backup_refuses(self):
        self.approve();p=self.backup/'image'/self.rel;p.write_bytes(self.raw+b'changed')
        with self.assertRaises(ValueError):self.apply()
        self.assertFalse(self.receipt.exists());self.assertEqual(self.active.read_bytes(),self.raw)
    def test_prepared_exchange_failure_and_recovery(self):
        p=self.approve()
        with mock.patch.object(m,'raw_exchange',side_effect=OSError('injected before exchange')),self.assertRaises(OSError):self.apply()
        self.assertEqual(self.active.stat().st_ino,self.old_inode);self.assertTrue(self.pending.is_file());self.gate_denied();self.verify_success(p,self.apply(recover=True))
    def test_exchanged_failure_and_recovery(self):
        p=self.approve();exchange=m.raw_exchange
        def interrupted(a,b):exchange(a,b);raise OSError('injected after exchange')
        with mock.patch.object(m,'raw_exchange',interrupted),self.assertRaises(OSError):self.apply()
        self.assertEqual(self.pending.stat().st_ino,self.old_inode);self.assertEqual(self.pending.read_bytes(),self.raw);self.gate_denied();self.verify_success(p,self.apply(recover=True))
    def test_after_retirement_before_result_recovery(self):
        p=self.approve();write=m.raw_write_receipt
        def stop(path,obj):
            if path.name=='result.json':raise OSError('injected before result')
            write(path,obj)
        with mock.patch.object(m,'raw_write_receipt',stop),self.assertRaises(OSError):self.apply()
        self.assertFalse(self.pending.exists());self.assertTrue((self.receipt/'published.json').is_file());self.gate_denied();self.verify_success(p,self.apply(recover=True))
    def test_after_result_before_hold_release(self):
        p=self.approve();unlink=Path.unlink
        def stop(path,*a,**kw):
            if path==self.hold:raise OSError('injected before HOLD release')
            return unlink(path,*a,**kw)
        with mock.patch.object(Path,'unlink',stop),self.assertRaises(OSError):self.apply()
        self.assertTrue((self.receipt/'result.json').exists());self.gate_denied();self.verify_success(p,self.apply(recover=True))
    def test_changed_pending_refuses_recovery(self):
        self.approve()
        with mock.patch.object(m,'raw_exchange',side_effect=OSError('prepared')),self.assertRaises(OSError):self.apply()
        self.pending.write_bytes(b'changed');self.gate_denied()
        with self.assertRaises(ValueError):self.apply(recover=True)
        self.assertEqual(self.pending.read_bytes(),b'changed');self.assertEqual(self.active.read_bytes(),self.raw);self.backup_unchanged()
    def test_unbound_intent_refusal(self):
        self.approve()
        with mock.patch.object(m,'metadata_create_successor',side_effect=OSError('before prepared')),self.assertRaises(OSError):self.apply()
        self.assertTrue(self.hold.exists());self.gate_denied()
        with self.assertRaises(ValueError):self.apply(recover=True)
        self.assertEqual(self.active.read_bytes(),self.raw);self.backup_unchanged()
    def test_durable_cross_operation_hold_even_without_marker(self):
        self.approve();self.receipt.mkdir(mode=0o700);self.gate_denied()
        with self.assertRaises(ValueError):self.plan()
        with self.assertRaises(ValueError):self.apply()
        self.assertFalse(self.hold.exists());self.unchanged()
    def test_corrupt_completed_receipt_keeps_global_hold(self):
        p=self.approve();r=self.apply();self.verify_success(p,r)
        (self.receipt/'result.json').write_text('{}\n');self.gate_denied()
        with self.assertRaises(ValueError):self.apply(recover=True)
        self.assertEqual(self.active.read_bytes(),self.retained(p));self.backup_unchanged()
    def test_approval_permission_and_symlink_refusal(self):
        self.approve();self.approval.chmod(0o644)
        with self.assertRaises(ValueError):self.apply()
        self.approval.chmod(0o600);other=self.home/'other-approval.json';self.approval.rename(other);self.approval.symlink_to(other)
        with self.assertRaises(ValueError):self.apply()
        self.assertFalse(self.receipt.exists());self.unchanged()
    def test_actual_sigkill_after_exchange(self):
        p=self.approve()
        code="""import importlib.util,os,signal,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('maintenance',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.trusted_path=lambda p:None # isolated harness path only
exchange=m.raw_exchange
def stop(a,b):
 exchange(a,b);os.kill(os.getpid(),signal.SIGKILL)
m.raw_exchange=stop
m.metadata_reclaim(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),sys.argv[6],Path(sys.argv[7]),sys.argv[8],lambda:None,lambda u,p:None)
"""
        r=subprocess.run([sys.executable,'-c',code,str(Path(m.__file__)),str(self.root),str(self.backup),str(self.uid),str(self.gid),self.pin,str(CHECKER),PIN],capture_output=True,timeout=60)
        self.assertEqual(r.returncode,-9,r.stderr);self.assertEqual(self.pending.stat().st_ino,self.old_inode);self.assertEqual(self.pending.read_bytes(),self.raw);self.gate_denied()
        self.verify_success(p,self.apply(recover=True))
        if os.environ.get('WAF_R31_PROOF_DIR'):
            proof=Path(os.environ['WAF_R31_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=True);shutil.copytree(self.receipt,proof/'sigkill-receipt');(proof/'sigkill.json').write_text(json.dumps({'child_returncode':r.returncode,'retired_original_inode':self.old_inode,'active_inode':self.active.stat().st_ino,'original_digest':p['source_sha256'],'derived_digest':m.digest(self.active)},indent=2)+'\n')
    def test_cli_requires_explicit_ack(self):
        r=subprocess.run([sys.executable,str(Path(m.__file__)),'metadata-retention-apply',str(self.backup)],capture_output=True,text=True);self.assertNotEqual(r.returncode,0);self.assertIn('--ack',r.stderr);self.assertIn('--checker-sha256',r.stderr);self.unchanged()

if __name__=='__main__':unittest.main(verbosity=2)
