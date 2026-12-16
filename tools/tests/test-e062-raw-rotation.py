#!/usr/bin/env python3
"""R24 scratch-only offline rotation, actual Linux exchange and open-FD checks."""
import importlib.util
import hashlib
import contextlib
import io
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class Rotation(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'source';self.home=Path(self.tmp.name)/'backups';self.home.mkdir(mode=0o700)
        self.log=self.root/m.RAW_ROOT;self.log.mkdir(parents=True)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        os.chown(self.log,self.uid,self.gid);self.log.chmod(0o750)
        self.base=self.put('audit.log',b'opaque\x00raw\n'); self.backup=self.home/'capture'
    def put(self,name,data):
        p=self.log/name;p.write_bytes(data);os.chown(p,self.uid,self.gid);p.chmod(0o640);return p
    def inv(self):return m.raw_inventory(self.root,self.uid,self.gid)
    def capture(self):
        m.backup_raw(self.root,self.backup,self.uid,self.gid,lambda:None);return m.digest(self.backup/'manifest.json')
    def rotate(self,pin,check=lambda:None,guard=lambda uid,paths:None):
        return m.raw_rotate(self.root,self.backup,self.uid,self.gid,pin,'CASE-1','Preserve raw evidence',check,guard)
    def test_actual_exchange_preserves_inode_and_backup(self):
        old=self.put('audit.log.1.gz',b'opaque gzip slot');os.setxattr(self.base,'user.raw-test',b'value')
        st=self.base.stat();original=self.base.read_bytes();before=self.inv();pin=self.capture();result=self.rotate(pin)
        archive=self.log/'audit.log.2';self.assertEqual(archive.stat().st_ino,st.st_ino);self.assertEqual(archive.read_bytes(),original)
        self.assertEqual(self.base.read_bytes(),b'');self.assertNotEqual(self.base.stat().st_ino,st.st_ino)
        self.assertEqual(os.getxattr(self.base,'user.raw-test'),b'value');self.assertEqual(os.getxattr(archive,'user.raw-test'),b'value')
        self.assertEqual(old.read_bytes(),b'opaque gzip slot');self.assertEqual(self.inv()[m.RAW_ROOT+'/audit.log.2'],before[m.RAW_ROOT+'/audit.log'])
        self.assertEqual(m.verify_raw(self.backup,self.uid,self.gid,pin)['entries'],before)
        receipt=self.home/('raw-rotation-'+pin);self.assertEqual(json.loads((receipt/'result.json').read_text()),result)
        self.assertEqual(result['status'],'RAW_ROTATED_OFFLINE_NO_ACTIVATION');self.assertEqual(result['activation'],'not_approved');self.assertFalse((self.log/m.RAW_PENDING).exists())
        if os.environ.get('WAF_R24_PROOF_DIR'):
            proof=Path(os.environ['WAF_R24_PROOF_DIR']);proof.mkdir();
            for src in (receipt/'intent.json',receipt/'result.json',self.backup/'manifest.json'):(proof/src.name).write_bytes(src.read_bytes())
            (proof/'archived.raw').write_bytes(archive.read_bytes());(proof/'new-active.raw').write_bytes(self.base.read_bytes());(proof/'prior-archive.raw').write_bytes(old.read_bytes())
            (proof/'summary.json').write_text(json.dumps({'original_inode':st.st_ino,'archive_inode':archive.stat().st_ino,'new_inode':self.base.stat().st_ino,'backup_pin':pin,'manifest_verified':True,'archive_metadata_match':True,'fixture_only':True},indent=2)+'\n')
    def test_stale_and_wrong_pin_no_mutation(self):
        pin=self.capture();before=self.inv()
        with self.assertRaises(ValueError):self.rotate('0'*64)
        self.assertEqual(self.inv(),before);self.base.write_bytes(b'changed');after=self.inv()
        with self.assertRaises(ValueError):self.rotate(pin)
        self.assertEqual(self.inv(),after);self.assertFalse((self.home/('raw-rotation-'+pin)).exists())
    def test_high_water_slots_no_reuse(self):
        self.put('audit.log.3.gz',b'old');before=self.inv();pin=self.capture()
        self.assertEqual(m.raw_rotation_plan(before)['reason'],'slots_exhausted')
        with self.assertRaises(ValueError):self.rotate(pin)
        self.assertEqual(self.inv(),before)
    def test_empty_active_refused(self):
        self.base.write_bytes(b'');pin=self.capture();before=self.inv()
        self.assertEqual(m.raw_rotation_plan(before)['reason'],'empty_active')
        with self.assertRaises(ValueError):self.rotate(pin)
        self.assertEqual(self.inv(),before)
    def test_lock_and_fence_refusal(self):
        pin=self.capture();before=self.inv()
        with m.locks(self.root,self.home,include_state=False):
            with self.assertRaises(BlockingIOError):self.rotate(pin)
        def refuse():raise ValueError('not inactive')
        with self.assertRaises(ValueError):self.rotate(pin,check=refuse)
        self.assertEqual(self.inv(),before)
    def test_visible_process_open_fd_actual_child(self):
        procroot=Path(self.tmp.name)/'proc-visible';procroot.mkdir()
        child=subprocess.Popen([sys.executable,'-u','-c','import sys,time; f=open(sys.argv[1],"rb"); print("ready",flush=True); time.sleep(30)',str(self.base)],stdout=subprocess.PIPE,text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(),'ready');(procroot/str(child.pid)).symlink_to(Path('/proc')/str(child.pid),target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'raw log open'):m.raw_visible_process_guard(self.uid,[self.base],procroot)
            pin=self.capture();before=self.inv()
            with self.assertRaisesRegex(ValueError,'raw log open'):self.rotate(pin,guard=lambda uid,paths:m.raw_visible_process_guard(uid,paths,procroot))
            self.assertEqual(self.inv(),before)
        finally:child.terminate();child.wait(timeout=5);child.stdout.close()
    def test_visible_service_identity_refused(self):
        procroot=Path(self.tmp.name)/'proc-fixture';p=procroot/'123';p.mkdir(parents=True);(p/'fd').mkdir();(p/'status').write_text(f'Uid:\t{self.uid}\t{self.uid}\t{self.uid}\t{self.uid}\n')
        with self.assertRaisesRegex(ValueError,'service UID process'):m.raw_visible_process_guard(self.uid,[self.base],procroot)
        (p/'status').write_text('Uid:\t0\t0\t0\t0\n');self.assertEqual(m.raw_visible_process_guard(self.uid,[self.base],procroot),'visible_process_scan_clear_not_a_fence')
    def test_interrupted_before_exchange_preserves_old(self):
        pin=self.capture();original=self.base.read_bytes()
        with mock.patch.object(m,'raw_exchange',side_effect=OSError('injected before exchange')):
            with self.assertRaises(OSError):self.rotate(pin)
        self.assertEqual(self.base.read_bytes(),original);self.assertEqual((self.log/m.RAW_PENDING).read_bytes(),b'')
        self.assertTrue((self.home/('raw-rotation-'+pin)/'intent.json').exists());self.assertFalse((self.home/('raw-rotation-'+pin)/'result.json').exists())
        with self.assertRaises(ValueError):self.inv()
        with self.assertRaises(ValueError):self.rotate(pin)
    def test_interrupted_after_exchange_preserves_old(self):
        pin=self.capture();original=self.base.read_bytes();inode=self.base.stat().st_ino
        with mock.patch.object(m,'publish_evidence',side_effect=OSError('injected after exchange')):
            with self.assertRaises(OSError):self.rotate(pin)
        self.assertEqual(self.base.read_bytes(),b'');p=self.log/m.RAW_PENDING;self.assertEqual(p.read_bytes(),original);self.assertEqual(p.stat().st_ino,inode)
        with self.assertRaises(ValueError):self.inv()
        self.assertEqual(m.verify_raw(self.backup,self.uid,self.gid,pin)['entries'][m.RAW_ROOT+'/audit.log']['sha256'],hashlib.sha256(original).hexdigest())
    def test_archive_race_no_clobber(self):
        pin=self.capture();original=self.base.read_bytes();publish=m.publish_evidence
        def race(a,b):b.write_bytes(b'other evidence');publish(a,b)
        with mock.patch.object(m,'publish_evidence',side_effect=race):
            with self.assertRaises(FileExistsError):self.rotate(pin)
        self.assertEqual((self.log/'audit.log.1').read_bytes(),b'other evidence');self.assertEqual((self.log/m.RAW_PENDING).read_bytes(),original)
    def test_guard_recheck_blocks_before_exchange(self):
        pin=self.capture();original=self.base.read_bytes();calls=0
        def guard(uid,paths):
            nonlocal calls;calls+=1
            if calls==3:raise ValueError('new visible writer')
        with self.assertRaisesRegex(ValueError,'new visible writer'):self.rotate(pin,guard=guard)
        self.assertEqual(self.base.read_bytes(),original);self.assertEqual((self.log/m.RAW_PENDING).read_bytes(),b'')
    def test_receipt_collision_and_invalid_ticket(self):
        pin=self.capture();before=self.inv()
        with self.assertRaises(ValueError):m.raw_rotate(self.root,self.backup,self.uid,self.gid,pin,'\n','reason',lambda:None,lambda u,p:None)
        (self.home/('raw-rotation-'+pin)).mkdir()
        with self.assertRaises(FileExistsError):self.rotate(pin)
        self.assertEqual(self.inv(),before)
    def test_rotation_plan_uses_append_slot(self):
        self.put('audit.log.2.gz',b'old');p=m.raw_rotation_plan(self.inv());self.assertEqual(p['next_archive'],'audit.log.3');self.assertEqual(p['occupied_slots'],[2]);self.assertTrue(p['rotation_candidate'])
    def test_cli_rotation_routes_required_pin_and_ack(self):
        pin=self.capture();user=pwd.getpwnam('nobody');out=io.StringIO()
        args=['waf-offline-maintenance','raw-rotate',str(self.backup),'--ack',m.RAW_ACK,'--manifest-sha256',pin,'--ticket','CASE-1','--reason','Preserve evidence']
        # CLI fixed live root remains unchanged; delegate only in this fixture.
        original=m.raw_rotate
        def scratch(root,backup,uid,gid,expected,ticket,reason,check):
            self.assertEqual(root,Path('/'));return original(self.root,backup,uid,gid,expected,ticket,reason,lambda:None,lambda u,p:None)
        with mock.patch.object(m,'HOME',self.home),mock.patch.object(m.pwd,'getpwnam',return_value=user),mock.patch.object(m,'raw_rotate',side_effect=scratch),mock.patch.object(sys,'argv',args),contextlib.redirect_stdout(out):m.main()
        self.assertEqual(json.loads(out.getvalue())['status'],'RAW_ROTATED_OFFLINE_NO_ACTIVATION');self.assertEqual(self.base.read_bytes(),b'')
    def test_guard_denied_inspection_fails_closed(self):
        procroot=Path(self.tmp.name)/'proc-fixture';p=procroot/'123';p.mkdir(parents=True);(p/'status').write_text('Uid:\t0\t0\t0\t0\n');(p/'fd').mkdir()
        orig=Path.iterdir
        def denied(q):
            if q==p/'fd':raise PermissionError('denied')
            return orig(q)
        with mock.patch.object(Path,'iterdir',denied):
            with self.assertRaises(PermissionError):m.raw_visible_process_guard(self.uid,[self.base],procroot)

if __name__=='__main__':unittest.main(verbosity=2)
