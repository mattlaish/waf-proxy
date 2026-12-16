#!/usr/bin/env python3
"""R25 scratch-only recovery and managed-unit startup preflight tests."""
import importlib.util
import os
import json
import sys
import tempfile
from pathlib import Path
import pwd
import unittest
from unittest import mock
import contextlib
import io
import signal
import subprocess
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Recovery(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'source';self.home=Path(self.tmp.name)/'maintenance';self.home.mkdir(mode=0o700)
        self.log=self.root/m.RAW_ROOT;self.log.mkdir(parents=True)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        os.chown(self.log,self.uid,self.gid);self.log.chmod(0o750)
        self.base=self.put('audit.log',b'original raw\x00\n');self.old=self.put('audit.log.1.gz',b'prior raw archive');os.setxattr(self.base,'user.proof',b'original')
        self.original=self.base.stat().st_ino;self.original_bytes=self.base.read_bytes();self.backup=self.home/'capture';self.pending=self.log/m.RAW_PENDING;self.archive=self.log/'audit.log.2'
        m.backup_raw(self.root,self.backup,self.uid,self.gid,lambda:None)
        self.pin=m.digest(self.backup/'manifest.json');self.receipt=self.home/('raw-rotation-'+self.pin)
    def put(self,name,data):
        p=self.log/name;p.write_bytes(data);os.chown(p,self.uid,self.gid);p.chmod(0o640);return p
    def rotate(self):return m.raw_rotate(self.root,self.backup,self.uid,self.gid,self.pin,'CASE-1','Preserve',lambda:None,lambda u,p:None)
    def inspect(self):return m.raw_rotation_inspect(self.root,self.backup,self.uid,self.gid,self.pin,lambda:None)
    def recover(self,ticket='CASE-2',reason='Reviewed recovery',check=lambda:None,guard=lambda u,p:None):
        return m.raw_rotation_recover(self.root,self.backup,self.uid,self.gid,self.pin,ticket,reason,check,guard)
    def gate(self):return m.raw_activation_check(self.root,self.home)
    def hold(self):
        with self.assertRaises((ValueError,OSError)):self.gate()
    def interrupt(self,phase):
        if phase=='prepared':target='raw_exchange';patch=mock.patch.object(m,target,side_effect=OSError('before exchange'))
        elif phase=='exchanged':target='publish_evidence';patch=mock.patch.object(m,target,side_effect=OSError('after exchange'))
        else:
            write=m.write_json
            def fail_result(p,obj):
                if p.name=='result.json':raise OSError('after publication')
                return write(p,obj)
            patch=mock.patch.object(m,'write_json',side_effect=fail_result)
        with patch:
            with self.assertRaises(OSError):self.rotate()
        self.hold();self.assertEqual(self.inspect()['phase'],phase)
    def assert_completed(self):
        self.assertEqual(self.archive.stat().st_ino,self.original);self.assertEqual(self.archive.read_bytes(),self.original_bytes)
        self.assertEqual(os.getxattr(self.archive,'user.proof'),b'original');self.assertEqual(self.base.read_bytes(),b'');self.assertEqual(self.old.read_bytes(),b'prior raw archive')
        self.assertFalse(self.pending.exists());self.assertEqual(self.gate()['status'],'RAW_ROTATION_GUARD_CLEAR');self.assertEqual(self.inspect()['phase'],'committed')
        self.assertEqual(m.verify_raw(self.backup,self.uid,self.gid,self.pin)['entries'][m.RAW_ROOT+'/audit.log']['size'],len(self.original_bytes))
    def test_prepared_forward_recovery(self):
        self.interrupt('prepared');self.assertTrue(self.inspect()['recoverable']);self.recover();self.assert_completed()
    def test_exchanged_forward_recovery(self):
        self.interrupt('exchanged');self.recover();self.assert_completed()
    def test_published_missing_result_global_hold(self):
        self.interrupt('published');self.assertFalse(self.pending.exists());self.assertTrue(m.raw_inventory(self.root,self.uid,self.gid));self.hold();self.recover();self.assert_completed()
    def test_legacy_exchanged_recovery(self):
        self.interrupt('exchanged');(self.receipt/'successor.json').unlink() # emulate exact R24 receipt shape
        self.assertEqual(self.inspect()['successor_binding'],'legacy_observed_only');self.recover();self.assert_completed()
    def test_legacy_prepared_refused(self):
        self.interrupt('prepared');(self.receipt/'successor.json').unlink()
        self.assertFalse(self.inspect()['recoverable'])
        with self.assertRaises(ValueError):self.recover()
        self.hold();self.assertEqual(self.base.stat().st_ino,self.original)
    def test_legacy_published_recovery(self):
        self.interrupt('published');(self.receipt/'successor.json').unlink();self.recover();self.assert_completed()
    def test_intent_only_no_auto_creation(self):
        original_write=m.write_json
        def fail_after_intent(p,obj):
            original_write(p,obj)
            if p.name=='intent.json':raise OSError('after intent')
        with mock.patch.object(m,'write_json',side_effect=fail_after_intent):
            with self.assertRaises(OSError):self.rotate()
        self.assertEqual(self.inspect()['phase'],'intent_only');self.hold()
        with self.assertRaises(ValueError):self.recover()
        self.assertFalse(self.pending.exists());self.assertEqual(self.base.stat().st_ino,self.original)
    def test_old_inode_substitution_refused(self):
        self.interrupt('exchanged');oldstat=self.pending.stat();self.pending.rename(self.log/'save-old')
        # Remove alias from managed directory without discarding original inode.
        (self.log/'save-old').rename(self.root/'save-old');p=self.put(m.RAW_PENDING,self.original_bytes);os.setxattr(p,'user.proof',b'original');os.utime(p,ns=(oldstat.st_mtime_ns,oldstat.st_mtime_ns))
        with self.assertRaises(ValueError):self.recover()
        self.hold();self.assertFalse(self.archive.exists())
    def test_successor_inode_substitution_refused(self):
        self.interrupt('prepared');st=self.pending.stat();self.pending.rename(self.root/'saved-successor');p=self.put(m.RAW_PENDING,b'');os.setxattr(p,'user.proof',b'original');os.utime(p,ns=(st.st_mtime_ns,st.st_mtime_ns))
        with self.assertRaises(ValueError):self.recover()
        self.assertEqual(self.base.stat().st_ino,self.original);self.hold()
    def test_prior_archive_or_extra_path_refused(self):
        self.interrupt('exchanged');self.old.write_bytes(b'changed')
        with self.assertRaises(ValueError):self.recover()
        self.hold()
    def test_recovery_explicit_retry_after_publication_failure(self):
        self.interrupt('exchanged');original=m.write_json
        def fail(p,obj):
            if p.name=='result.json':raise OSError('second interruption')
            original(p,obj)
        with mock.patch.object(m,'write_json',side_effect=fail):
            with self.assertRaises(OSError):self.recover()
        self.hold();self.assertEqual(self.inspect()['phase'],'published')
        with self.assertRaises(ValueError):self.recover(ticket='DIFFERENT')
        self.recover();self.assert_completed()
        with self.assertRaises(ValueError):self.recover()
    def test_active_append_after_publication_refused(self):
        self.interrupt('published');self.base.write_bytes(b'new writer data')
        with self.assertRaises(ValueError):self.recover()
        self.hold();self.assertEqual(self.base.read_bytes(),b'new writer data')
    def test_cross_pin_rotation_blocked(self):
        self.interrupt('published');self.base.write_bytes(b'new data');other=self.home/'second'
        m.backup_raw(self.root,other,self.uid,self.gid,lambda:None);pin=m.digest(other/'manifest.json')
        with self.assertRaisesRegex(ValueError,'prior incomplete'):m.raw_rotate(self.root,other,self.uid,self.gid,pin,'CASE','Preserve',lambda:None,lambda u,p:None)
        self.hold();self.assertFalse((self.home/('raw-rotation-'+pin)).exists())
    def test_guard_empty_corrupt_and_complete_receipts(self):
        self.assertEqual(self.gate()['status'],'RAW_ROTATION_GUARD_CLEAR');self.receipt.mkdir(mode=0o700);self.hold();self.receipt.rmdir();self.rotate();self.assert_completed()
        (self.receipt/'result.json').write_text('{}\n');self.hold()
    def test_guard_absent_home_and_hidden_pending(self):
        other=self.home/'absent';self.assertEqual(m.raw_activation_check(self.root,other)['status'],'RAW_ROTATION_GUARD_CLEAR');self.put(m.RAW_PENDING,b'')
        with self.assertRaises(ValueError):m.raw_activation_check(self.root,other)
        self.assertFalse(other.exists())
    def test_guard_lock_refusal_and_bad_receipt_symlink(self):
        with m.locks(self.root,self.home,include_state=False):self.hold()
        self.receipt.symlink_to(self.backup,target_is_directory=True);self.hold()
    def test_guard_denied_inspection_is_not_absence(self):
        original=Path.lstat
        for denied_path in (self.home,self.pending):
            def denied(p):
                if p==denied_path:raise PermissionError('denied')
                return original(p)
            with self.subTest(path=denied_path),mock.patch.object(Path,'lstat',denied):
                with self.assertRaises(PermissionError):self.gate()
    def test_guarded_source_target_requires_exact_installed_helper(self):
        candidate=self.root/'candidate';candidate.mkdir()
        for name in ('waf-proxy.service','waf-tls-frontend.service'):(candidate/name).write_text(m.RAW_GUARD_LINE+'\n')
        helper=candidate/'tools/waf_offline_maintenance.py';helper.parent.mkdir();helper.write_bytes(b'candidate exact helper')
        with self.assertRaisesRegex(ValueError,'requires independently provisioned'):m.raw_guarded_source_target(self.root,candidate,{})
        # In-memory inventory fixture: actual installed helper is inspected by
        # the existing upgrade inventory prior to this admission function.
        row={'kind':'file','uid':0,'gid':0,'mode':0o755,'sha256':m.digest(helper)}
        m.raw_guarded_source_target(self.root,candidate,{'usr/sbin/waf-offline-maintenance':row})
        helper.write_bytes(b'changed')
        with self.assertRaises(ValueError):m.raw_guarded_source_target(self.root,candidate,{'usr/sbin/waf-offline-maintenance':row})
    def test_wrong_pin_and_guard_refusal(self):
        self.interrupt('exchanged')
        with self.assertRaises(ValueError):m.raw_rotation_recover(self.root,self.backup,self.uid,self.gid,'0'*64,'CASE','Reason',lambda:None,lambda u,p:None)
        def denied(u,p):raise ValueError('visible FD')
        with self.assertRaisesRegex(ValueError,'visible FD'):self.recover(guard=denied)
        self.assertFalse((self.receipt/'recovery.json').exists());self.hold()
    def test_recovery_collision_preserves_original(self):
        self.interrupt('exchanged');publish=m.publish_evidence
        def race(a,b):
            self.put(b.name,b'competing evidence');publish(a,b)
        with mock.patch.object(m,'publish_evidence',side_effect=race):
            with self.assertRaises(FileExistsError):self.recover()
        self.assertEqual(self.archive.read_bytes(),b'competing evidence');self.assertEqual(self.pending.stat().st_ino,self.original);self.assertEqual(self.pending.read_bytes(),self.original_bytes);self.hold()
    def test_other_hold_remains_after_selected_recovery(self):
        self.interrupt('published');other=self.home/('raw-rotation-'+'a'*64);other.mkdir(mode=0o700)
        self.recover();self.assertTrue((self.receipt/'result.json').exists());self.hold()
    def test_source_recovery_blocked_before_mutation(self):
        self.interrupt('published')
        with self.assertRaisesRegex(ValueError,'raw rotation HOLD blocks source recovery'):m.recover_source(self.root,self.backup,lambda:None)
        self.hold()
    def test_actual_process_kill_after_exchange(self):
        # Child executes real R25 rotate, is SIGKILLed at the publication boundary.
        code="""import importlib.util,os,sys,signal
from pathlib import Path
spec=importlib.util.spec_from_file_location('maintenance',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.publish_evidence=lambda a,b:os.kill(os.getpid(),signal.SIGKILL)
m.raw_rotate(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),sys.argv[6],'CASE-1','Preserve',lambda:None,lambda u,p:None)
"""
        child=subprocess.run([sys.executable,'-B','-c',code,str(Path(m.__file__).resolve()),str(self.root),str(self.backup),str(self.uid),str(self.gid),self.pin],timeout=10)
        self.assertEqual(child.returncode,-signal.SIGKILL)
        self.hold();self.assertEqual(self.inspect()['phase'],'exchanged');self.recover();self.assert_completed()
        if os.environ.get('WAF_R25_PROOF_DIR'):
            proof=Path(os.environ['WAF_R25_PROOF_DIR']);proof.mkdir()
            for f in self.receipt.iterdir():(proof/f.name).write_bytes(f.read_bytes())
            (proof/'manifest.json').write_bytes((self.backup/'manifest.json').read_bytes());(proof/'archived.raw').write_bytes(self.archive.read_bytes())
            (proof/'summary.json').write_text(json.dumps({'killed_signal':signal.SIGKILL,'old_inode':self.original,'archive_inode':self.archive.stat().st_ino,'guard_clear':self.gate(),'fixture_only':True},indent=2)+'\n')
    def test_cli_and_managed_unit_contract(self):
        source=Path(__file__).resolve().parents[2]
        for name in ('waf-proxy.service','waf-tls-frontend.service'):
            unit=(source/name).read_text();self.assertEqual(unit.count('ExecStartPre=+/usr/sbin/waf-offline-maintenance raw-activation-check\n'),1);self.assertLess(unit.index('ExecStartPre='),unit.index('ExecStart='))
        self.assertIn('"$SRC/tools/waf_offline_maintenance.py" /usr/sbin/waf-offline-maintenance',(source/'install.sh').read_text())
        for path in ('packaging/deb/build-deb.sh','packaging/rpm/build-rpm.sh'):
            self.assertIn('tools/waf_offline_maintenance.py',(source/path).read_text())
        out=io.StringIO();original_gate=m.raw_activation_check
        with mock.patch.object(m,'HOME',self.home),mock.patch.object(m,'raw_activation_check',side_effect=lambda root,home:original_gate(self.root,home)),mock.patch.object(sys,'argv',['waf-offline-maintenance','raw-activation-check']),contextlib.redirect_stdout(out):m.main()
        self.assertEqual(json.loads(out.getvalue())['status'],'RAW_ROTATION_GUARD_CLEAR')
        self.interrupt('published');out=io.StringIO();user=pwd.getpwnam('nobody')
        args=['waf-offline-maintenance','raw-rotation-recover',str(self.backup),'--ack',m.RAW_ACK,'--manifest-sha256',self.pin,'--ticket','CASE-2','--reason','Reviewed recovery']
        with mock.patch.object(m,'HOME',self.home),mock.patch.object(m.pwd,'getpwnam',return_value=user),mock.patch.object(m,'raw_rotation_recover',side_effect=lambda *a:self.recover_impl(*a)),mock.patch.object(sys,'argv',args),contextlib.redirect_stdout(out):m.main()
        # Actual recovery function verified independently above; routing fixture checks arguments.
        self.assertEqual(json.loads(out.getvalue())['routed'],True)
    def recover_impl(self,root,backup,uid,gid,pin,ticket,reason,check):
        self.assertEqual((root,backup,uid,gid,pin,ticket,reason),(Path('/'),self.backup,self.uid,self.gid,self.pin,'CASE-2','Reviewed recovery'))
        return {'routed':True}

if __name__=='__main__':unittest.main(verbosity=2)
