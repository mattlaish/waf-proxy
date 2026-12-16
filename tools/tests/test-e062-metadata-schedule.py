#!/usr/bin/env python3
"""R32: actual R31 transaction and selected shipping Go planner on synthetic data.
No real host systemd, installed checker, or /proc writer-fence qualification.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('legacy_r31',Path(__file__).with_name('test-e062-metadata-retention.py'))
legacy=importlib.util.module_from_spec(spec);spec.loader.exec_module(legacy)
m=legacy.m;CHECKER=legacy.CHECKER;PIN=legacy.PIN

class Scheduled(unittest.TestCase):
    plan=legacy.Reclaim.plan
    unchanged=legacy.Reclaim.unchanged
    retained=legacy.Reclaim.retained
    verify_success=legacy.Reclaim.verify_success
    backup_unchanged=legacy.Reclaim.backup_unchanged
    gate=legacy.Reclaim.gate
    gate_denied=legacy.Reclaim.gate_denied
    probe=legacy.Reclaim.probe
    apply=legacy.Reclaim.apply

    def setUp(self):
        name=self._testMethodName
        if name.startswith('test_full_'):self._testMethodName='test_last_full_slot_reopens_and_accepts_new_event'
        try:legacy.Reclaim.setUp(self)
        finally:self._testMethodName=name
        self.now=m.schedule_now();self.policy_path=self.home/m.SCHEDULE_APPROVAL;self.audit=self.home/m.SCHEDULE_AUDIT

    def policy(self,**overrides):
        p=self.plan()['plan']
        return dict({'schema':m.SCHEDULE_SCHEMA,'enabled':True,'scope':m.METADATA_SCOPE,'policy_head':p['policy_head'],'checker_sha256':PIN,
            'starts_at':self.now-60,'expires_at':self.now+86400,'interval_seconds':3600,'max_runs':3,'max_rows_per_run':50000,'max_bytes_per_run':32<<20,
            'reserve_bytes':256<<20,'ticket':'CASE-R32','reason':'synthetic recurring scope only','activation':'not_approved'},**overrides)

    def approve(self,**overrides):
        p=self.policy(**overrides);m.write_json(self.policy_path,p);self.sp=m.metadata_json_sha(p);return p

    def run_tick(self,when=None,**kw):
        with self.trust,mock.patch.object(m,'schedule_now',return_value=self.now if when is None else when):
            return m.metadata_scheduled_run(*self.args,self.sp,**dict({'guard':self.guard},**kw))

    def run_path(self,n=1):return self.audit/self.sp/f'run-{n:04d}'
    def decision(self,n=1):return m.raw_receipt_json(self.run_path(n)/'decision.json')
    def audit_result(self,n=1):return m.raw_receipt_json(self.run_path(n)/'result.json')
    def next_backup(self,name):
        self.backup=self.home/name;m.backup_evidence(self.root,self.backup,self.uid,lambda:None,True);self.pin=m.digest(self.backup/'manifest.json')
        self.args=(self.root,self.backup,self.uid,self.gid,self.pin,CHECKER,PIN,lambda:None);self.receipt=self.home/(m.METADATA_PREFIX+self.pin)
    def evidence(self,name,extra=None):
        dest=os.environ.get('WAF_R32_PROOF_DIR')
        if not dest:return
        dest=Path(dest)/name;dest.mkdir(parents=True,exist_ok=True)
        shutil.copytree(self.audit,dest/'audit')
        for p in self.home.glob(m.METADATA_PREFIX+'*'):
            if p.is_dir():shutil.copytree(p,dest/p.name)
        if extra is not None:(dest/'observed.json').write_text(json.dumps(extra,sort_keys=True,indent=2)+'\n')
        shutil.copy2(self.active,dest/'active.jsonl');shutil.copy2(self.backup/'manifest.json',dest/'backup-manifest.json')

    def test_default_disabled(self):
        self.sp='a'*64
        with self.assertRaisesRegex(ValueError,'disabled'):self.run_tick()
        self.assertEqual(m.metadata_schedule_tick(self.root,self.home,self.uid,self.gid,lambda:None)['status'],'DISABLED_OR_NO_INPUT')
        self.assertFalse(self.audit.exists());self.unchanged()

    def test_invalid_policy_bounds_and_strict_types(self):
        p=self.policy()
        for k,v in [('enabled',False),('max_runs',True),('max_runs',91),('interval_seconds',3599),('reserve_bytes',0),('max_rows_per_run',50001),('max_bytes_per_run',(32<<20)+1),('expires_at',self.now+91*86400),('policy_head','0'*64),('scope','all'),('activation','approved')]:
            with self.subTest(k=k),self.assertRaises(ValueError):m.schedule_validate(dict(p,**{k:v}))
        with self.assertRaises(ValueError):m.schedule_validate(dict(p,unknown='x'))
        self.unchanged()

    def test_pin_permissions_and_symlink(self):
        self.approve();pin=self.sp;self.sp='f'*64
        with self.assertRaises(ValueError):self.run_tick()
        self.sp=pin;self.policy_path.chmod(0o644)
        with self.assertRaises(ValueError):self.run_tick()
        self.policy_path.chmod(0o600);other=self.home/'other';self.policy_path.rename(other);self.policy_path.symlink_to(other)
        with self.assertRaises(ValueError):self.run_tick()
        self.assertFalse(self.audit.exists());self.unchanged()

    def test_one_shot_never_becomes_recurring(self):
        self.approve();p=self.plan()['approval_template'];m.write_json(self.approval,dict(p,ticket='ONE',reason='one shot'))
        with self.assertRaisesRegex(ValueError,'one-shot'):self.run_tick()
        self.assertFalse(self.audit.exists());self.unchanged()

    def test_expired_future_and_quota(self):
        p=self.approve(max_runs=1)
        for when in (p['starts_at']-1,p['expires_at']):self.assertEqual(self.run_tick(when)['status'],'OUTSIDE_APPROVED_WINDOW')
        self.assertFalse(self.audit.exists());r=self.run_tick();self.assertEqual(r['status'],'RECLAIMED')
        self.assertEqual(self.run_tick(self.now+3600)['status'],'RUN_QUOTA_EXHAUSTED')
        self.assertEqual(m.schedule_history(self.home)[1],1)

    def test_actual_mixed_and_bound_audit(self):
        self.approve();r=self.run_tick();d=self.decision();p=d['plan']
        self.assertEqual(r['status'],'RECLAIMED');self.assertEqual((p['rows'],p['removed_rows'],p['held_rows'],p['nonexpired_rows'],p['protected_rows']),(4,1,1,1,1))
        self.verify_success(p,r['transaction']);self.assertFalse(self.approval.exists());self.assertEqual(self.audit_result()['transaction_result_sha256'],m.metadata_json_sha(r['transaction']))
        self.assertEqual(m.schedule_history(self.home)[1:],(1,{self.pin},[]));self.evidence('mixed',{'removed_rows':1,'held_rows':1,'retained_rows':3})

    def test_actual_recurring_with_new_pin_and_no_catchup(self):
        self.approve(max_runs=2);r=self.run_tick();self.assertEqual(r['status'],'RECLAIMED');p=self.decision()['plan'];kept=self.retained(p);self.assertEqual(self.active.read_bytes(),kept)
        self.assertEqual(self.run_tick(self.now+1)['status'],'NOT_DUE')
        self.assertEqual(self.run_tick(self.now-1)['status'],'CLOCK_ROLLBACK')
        with self.assertRaisesRegex(ValueError,'fresh'):self.run_tick(self.now+3600)
        # A fresh synthetic expired complete access batch, not a production append.
        # R31 checker verifies the actual bytes and unique request identity.
        x=json.loads(self.raw.splitlines()[0]);x['events'][0]['request_id']='f'*32
        with self.active.open('ab') as f:f.write((json.dumps(x,separators=(',',':'))+'\n').encode())
        self.next_backup('second');r=self.run_tick(self.now+3*3600)
        self.assertEqual(r['status'],'RECLAIMED');self.assertEqual(r['transaction']['removed_rows'],1);self.assertEqual(self.active.read_bytes(),kept)
        a=m.raw_receipt_json(self.run_path(2)/'attempt.json');self.assertEqual(a['previous_result_sha256'],m.metadata_json_sha(self.audit_result(1)))
        self.assertEqual(m.schedule_history(self.home)[1],2);self.assertEqual(self.run_tick(self.now+4*3600)['status'],'RUN_QUOTA_EXHAUSTED');self.evidence('recurring',{'completed_runs':2,'missed_slots_replayed':0})

    def test_no_eligible_after_prior_run(self):
        self.approve();self.assertEqual(self.run_tick()['status'],'RECLAIMED');kept=self.active.read_bytes();self.next_backup('second')
        r=self.run_tick(self.now+3600);self.assertEqual(r['status'],'NO_ELIGIBLE');self.assertEqual(r['capacity']['held_rows'],1);self.assertIn('protected_or_uncertain_rows',r['capacity']['reasons']);self.assertEqual(self.active.read_bytes(),kept);self.assertFalse(self.receipt.exists());self.evidence('no-eligible')

    def test_policy_head_drift(self):
        self.approve(policy_head='f'*64);r=self.run_tick();self.assertEqual(r['status'],'POLICY_BLOCKED');self.assertFalse(self.receipt.exists());self.unchanged()

    def test_bytes_bound_refuses_whole_selection(self):
        self.approve(max_bytes_per_run=1);r=self.run_tick();self.assertEqual(r['status'],'POLICY_BLOCKED');self.assertGreater(r['capacity']['eligible_removed_logical_bytes'],1);self.assertFalse(self.receipt.exists());self.unchanged()

    def test_full_rows_bound_preserves_all_seals(self):
        self.approve(max_rows_per_run=1);r=self.run_tick();self.assertEqual(r['status'],'POLICY_BLOCKED');self.assertTrue(r['capacity']['last_slot_at_limit']);self.assertEqual(r['capacity']['eligible_removed_rows'],49999);self.assertFalse(self.receipt.exists());self.unchanged();self.evidence('full-bound')

    def test_full_protected_capacity_exhaustion_never_evicts(self):
        # Modify only the isolated synthetic active slot to remove positive
        # Coraza observation from all 50,000 rows; keep sealed bytes untouched.
        original=self.active.read_bytes();changed=original.replace(b'"coraza_observed":true',b'"coraza_observed":false')
        self.assertNotEqual(original,changed);self.active.write_bytes(changed);self.next_backup('protected')
        self.approve();r=self.run_tick();self.assertEqual(r['status'],'CAPACITY_BLOCKED');v=r['capacity']
        self.assertTrue(v['last_slot_at_limit']);self.assertEqual(v['protected_rows'],50000);self.assertEqual(v['eligible_removed_rows'],0);self.assertIn('protected_or_uncertain_rows',v['reasons'])
        self.assertEqual(self.active.read_bytes(),changed);self.assertFalse(self.receipt.exists())
        for name,raw in self.seals.items():self.assertEqual((self.hist/name).read_bytes(),raw)
        self.assertEqual((self.backup/'image'/self.rel).read_bytes(),changed);self.evidence('full-protected-blocked')

    def test_full_actual_reclaim_and_append(self):
        self.approve();r=self.run_tick();self.assertEqual(r['status'],'RECLAIMED');p=self.decision()['plan'];self.assertEqual((p['active_segment'],p['rows'],p['removed_rows']),(3,50000,49999));self.verify_success(p,r['transaction']);self.assertEqual(self.probe('-probe-metadata-append').returncode,0);self.assertEqual(len(self.active.read_bytes().splitlines()),2);self.evidence('full-actual',{'removed_rows':49999,'remaining_rows_after_append':2,'sealed_entries':len(self.seals)})

    def test_capacity_headroom_refusal_and_read_only_diagnostic(self):
        self.approve();with_free=shutil._ntuple_diskusage(1000,999,1)
        with self.trust,mock.patch.object(shutil,'disk_usage',return_value=with_free):v=m.metadata_capacity(*self.args,self.guard)
        self.assertEqual(v['status'],'CAPACITY_BLOCKED');self.assertFalse(self.audit.exists())
        with mock.patch.object(shutil,'disk_usage',return_value=with_free):r=self.run_tick()
        self.assertEqual(r['status'],'CAPACITY_BLOCKED');self.assertEqual(r['capacity']['observed_free_bytes'],1);self.assertEqual(r['capacity']['net_space_recovery'],'not_established');self.assertFalse(self.receipt.exists());self.unchanged();self.evidence('capacity-blocked')

    def test_stale_backup_and_no_raw_error_text(self):
        self.approve();self.active.write_bytes(self.raw+b'changed\n');r=self.run_tick();self.assertEqual(r['status'],'REFUSED_FENCE');self.assertFalse(self.receipt.exists());self.assertEqual(self.active.read_bytes(),self.raw+b'changed\n');self.backup_unchanged()

    def test_offline_refusal_is_audited(self):
        self.approve();self.args=self.args[:-1]+(lambda: (_ for _ in ()).throw(ValueError('synthetic private token')),)
        r=self.run_tick();self.assertEqual(r['status'],'REFUSED_OFFLINE');self.assertNotIn('synthetic private token',json.dumps(r));self.assertEqual(self.audit_result()['status'],'REFUSED_OFFLINE');self.unchanged()

    def test_writer_and_lock_refuse(self):
        self.approve()
        with m.evidence_locks(self.root,self.home,self.uid,True):
            with self.assertRaises(BlockingIOError):self.run_tick()
        self.assertFalse(self.audit.exists())
        def deny(*args):raise ValueError('writer visible')
        self.assertEqual(self.run_tick(guard=deny)['status'],'REFUSED_FENCE');self.assertFalse(self.receipt.exists());self.unchanged()

    def test_audit_corruption_blocks_new_policy(self):
        self.approve();self.assertEqual(self.run_tick()['status'],'RECLAIMED');self.run_path().joinpath('result.json').write_text('{}\n');kept=self.active.read_bytes();self.next_backup('second')
        with self.assertRaises(ValueError):self.run_tick(self.now+3600)
        self.assertEqual(self.active.read_bytes(),kept);self.assertFalse(self.receipt.exists())

    def test_r33_refusal_cannot_conceal_completed_transaction(self):
        self.approve();self.assertEqual(self.run_tick()['status'],'RECLAIMED')
        run=self.run_path();a=m.raw_receipt_json(run/'attempt.json');d=self.decision()
        (run/'result.json').unlink();m.raw_write_receipt(run/'result.json',m.schedule_result(a,d,'REFUSED_TRANSACTION'))
        kept=self.active.read_bytes();self.next_backup('second')
        with self.assertRaisesRegex(ValueError,'conflicts with transaction'):
            self.run_tick(self.now+3600)
        self.assertEqual(self.active.read_bytes(),kept);self.assertFalse(self.receipt.exists())

    def test_r33_refusal_cannot_conceal_incomplete_transaction(self):
        self.approve();self.args=self.args[:-1]+(lambda: (_ for _ in ()).throw(ValueError('offline')),)
        self.assertEqual(self.run_tick()['status'],'REFUSED_OFFLINE');self.receipt.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'conflicts with transaction'):
            m.schedule_history(self.home)
        self.unchanged()

    def test_r33_capacity_record_must_match_plan_and_policy(self):
        self.approve();self.assertEqual(self.run_tick()['status'],'RECLAIMED');run=self.run_path()
        a=m.raw_receipt_json(run/'attempt.json');d=self.decision();tx=m.metadata_read_receipt(self.receipt)[3]
        for field,value in [('required_free_bytes',0),('active_rows',True),('protected_policy','evict'),('observed_free_bytes',False)]:
            with self.subTest(field=field):
                changed=dict(d,capacity=dict(d['capacity'],**{field:value}))
                for n in ('decision.json','result.json'):(run/n).unlink()
                m.raw_write_receipt(run/'decision.json',changed);m.raw_write_receipt(run/'result.json',m.schedule_result(a,changed,'RECLAIMED',tx))
                with self.assertRaisesRegex(ValueError,'capacity'):m.schedule_history(self.home)
        self.verify_success(d['plan'],tx)

    def test_r33_semantic_refusal_requires_matching_decision(self):
        self.approve(max_rows_per_run=1,max_bytes_per_run=1)
        self.assertEqual(self.run_tick()['status'],'POLICY_BLOCKED');run=self.run_path()
        a=m.raw_receipt_json(run/'attempt.json');d=self.decision()
        (run/'result.json').unlink();m.raw_write_receipt(run/'result.json',m.schedule_result(a,d,'NO_ELIGIBLE'))
        with self.assertRaisesRegex(ValueError,'contradicts decision'):m.schedule_history(self.home)
        self.unchanged()

    def recover_scheduled(self):
        # Separate, explicit R31 exact one-shot authority from the durable intent.
        intent=m.metadata_read_receipt(self.receipt)[0];m.write_json(self.approval,intent['approval']);tx=self.apply(recover=True);self.verify_success(intent['plan'],tx)
        with self.trust:r=m.metadata_schedule_reconcile(*self.args,self.sp,1)
        self.assertEqual(r['status'],'RECOVERED');self.assertEqual(r['transaction_result_sha256'],m.metadata_json_sha(tx));self.assertEqual(m.schedule_history(self.home)[3],[])
        with self.trust,self.assertRaises(ValueError):m.metadata_schedule_reconcile(*self.args,self.sp,1)
        return r

    def test_revoked_before_exchange_requires_explicit_recovery(self):
        self.approve();create=m.metadata_create_successor
        def revoke(*args):create(*args);self.policy_path.unlink()
        with mock.patch.object(m,'metadata_create_successor',revoke):r=self.run_tick()
        self.assertEqual(r['status'],'HOLD');self.assertEqual(self.active.stat().st_ino,self.old_inode);self.gate_denied();self.assertFalse((self.run_path()/'result.json').exists());self.recover_scheduled();self.evidence('revoked-recovered')

    def test_sigkill_after_exchange_and_explicit_audit_reconcile(self):
        self.approve()
        code='''import importlib.util,os,signal,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('maintenance',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.trusted_path=lambda p:None
exchange=m.raw_exchange
def stop(a,b):
 exchange(a,b);os.kill(os.getpid(),signal.SIGKILL)
m.raw_exchange=stop
m.metadata_scheduled_run(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),sys.argv[6],Path(sys.argv[7]),sys.argv[8],lambda:None,sys.argv[9],lambda u,p:None)
'''
        r=subprocess.run([sys.executable,'-c',code,str(Path(m.__file__)),str(self.root),str(self.backup),str(self.uid),str(self.gid),self.pin,str(CHECKER),PIN,self.sp],capture_output=True,timeout=60)
        self.assertEqual(r.returncode,-9,r.stderr);self.assertEqual(self.pending.stat().st_ino,self.old_inode);self.gate_denied();self.assertFalse((self.run_path()/'result.json').exists())
        with self.assertRaisesRegex(ValueError,'unresolved'):self.run_tick(self.now+3600)
        with self.trust,self.assertRaises(ValueError):m.metadata_schedule_reconcile(*self.args,self.sp,1)
        self.recover_scheduled();self.evidence('sigkill-recovered',{'child_returncode':r.returncode,'original_inode':self.old_inode,'active_inode':self.active.stat().st_ino})

    def test_interrupted_before_plan_is_never_replayed(self):
        self.approve()
        with mock.patch.object(m,'evidence_retention_plan',side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):self.run_tick()
        self.assertTrue((self.run_path()/'attempt.json').is_file());self.assertFalse(self.receipt.exists())
        with self.assertRaisesRegex(ValueError,'unresolved'):self.run_tick(self.now+3600)
        self.unchanged()

    def test_fixed_tick_validates_input_and_dispatches(self):
        self.approve();inp=self.home/m.SCHEDULE_INPUT
        self.assertEqual(m.metadata_schedule_tick(self.root,self.home,self.uid,self.gid,lambda:None)['status'],'DISABLED_OR_NO_INPUT')
        obj={'schema':'waf.metadata.schedule.input.v1','backup':self.backup.name,'manifest_sha256':self.pin,'checker_sha256':PIN,'schedule_sha256':self.sp,'ack':m.METADATA_ACK}
        m.write_json(inp,dict(obj,backup='../escape'))
        with self.assertRaises(ValueError):m.metadata_schedule_tick(self.root,self.home,self.uid,self.gid,lambda:None)
        inp.unlink();m.write_json(inp,obj)
        # Only dispatch is mocked; no /usr/bin checker or host state is touched.
        with mock.patch.object(m,'metadata_scheduled_run',return_value={'status':'NOT_DUE'}) as dispatch:
            self.assertEqual(m.metadata_schedule_tick(self.root,self.home,self.uid,self.gid,lambda:None)['status'],'NOT_DUE')
            self.assertEqual(dispatch.call_args.args[1],self.backup);self.assertEqual(dispatch.call_args.args[5],Path('/usr/bin/waf-proxy'));self.assertEqual(dispatch.call_args.args[8],self.sp)
        self.unchanged()

    # Implementation-first checkpoint: authored cases; deliberately NOT RUN.
    def test_capture_and_independent_input_publication(self):
        self.approve()
        with self.trust,mock.patch.object(m,'schedule_now',return_value=self.now):
            args=(self.root,self.home,self.uid,self.gid,CHECKER,PIN,lambda:None,self.sp,self.guard)
            captured=m.metadata_schedule_capture(*args)
            self.assertEqual(captured['status'],'CAPTURED_NOT_APPROVED')
            self.assertEqual(m.metadata_schedule_capture(*args),captured)
            self.assertFalse((self.home/m.SCHEDULE_INPUT).exists());self.assertFalse(self.audit.exists())
            backup=self.home/captured['backup'];pin=captured['manifest_sha256']
            with self.assertRaises(ValueError):
                m.metadata_schedule_publish_input(self.root,backup,self.uid,self.gid,'f'*64,CHECKER,PIN,lambda:None,self.sp,'absent',self.guard)
            published=m.metadata_schedule_publish_input(self.root,backup,self.uid,self.gid,pin,CHECKER,PIN,lambda:None,self.sp,'absent',self.guard)
            self.assertEqual(published['status'],'INPUT_PUBLISHED_NOT_EXECUTED')
            with self.assertRaises(ValueError):
                m.metadata_schedule_publish_input(self.root,backup,self.uid,self.gid,pin,CHECKER,PIN,lambda:None,self.sp,'absent',self.guard)
            self.assertEqual(m.metadata_json_sha(m.raw_receipt_json(self.home/m.SCHEDULE_INPUT)),published['input_sha256'])
            self.assertFalse(self.audit.exists());self.assertFalse((self.home/(m.METADATA_PREFIX+pin)).exists())
            with self.assertRaisesRegex(ValueError,'input changed'):
                m.metadata_scheduled_run(self.root,backup,self.uid,self.gid,pin,CHECKER,PIN,lambda:None,self.sp,self.guard,expected_input='f'*64)
            self.assertFalse(self.audit.exists())
        self.unchanged();self.backup_unchanged()

    def test_capture_refuses_stale_slot_without_overwrite(self):
        self.approve()
        with self.trust,mock.patch.object(m,'schedule_now',return_value=self.now):
            args=(self.root,self.home,self.uid,self.gid,CHECKER,PIN,lambda:None,self.sp,self.guard)
            captured=m.metadata_schedule_capture(*args);backup=self.home/captured['backup']
            self.active.write_bytes(self.raw+b'changed\n')
            with self.assertRaisesRegex(ValueError,'capture stale'):m.metadata_schedule_capture(*args)
            self.assertEqual(m.digest(backup/'manifest.json'),captured['manifest_sha256'])
            self.assertFalse((self.home/m.SCHEDULE_INPUT).exists());self.assertFalse(self.audit.exists())

    def test_cli_and_example_default_disabled(self):
        result=subprocess.run([sys.executable,str(Path(m.__file__)),'metadata-retention-scheduled-run',str(self.backup)],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0);self.assertIn('--schedule-sha256',result.stderr);self.assertIn('--ack',result.stderr)
        root=Path(__file__).resolve().parents[2];timer=(root/'tools/examples/waf-metadata-retention.timer').read_text();self.assertIn('Persistent=false',timer);self.assertIn('OnCalendar=hourly',timer)
        for path in (root/'install.sh',root/'packaging/deb/maintainer/postinst',root/'packaging/rpm/waf-proxy.spec'):
            self.assertNotIn('waf-metadata-retention.timer',path.read_text())
        self.unchanged()

if __name__=='__main__':unittest.main(verbosity=2)
