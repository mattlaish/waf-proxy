#!/usr/bin/env python3
"""R23 real scratch filesystem raw-only capture/verification, no live writer."""
import importlib.util
import gzip
import contextlib
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import tempfile
import unittest
from unittest import mock
import sys
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class RawEvidence(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'source'; self.home=Path(self.tmp.name)/'backups'; self.home.mkdir(mode=0o700)
        self.log=self.root/m.RAW_ROOT; self.log.mkdir(parents=True,mode=0o750)
        u=pwd.getpwnam('nobody'); self.uid,self.gid=u.pw_uid,u.pw_gid
        os.chown(self.log,self.uid,self.gid); self.log.chmod(0o750)
        self.put('audit.log',b'{"synthetic":"opaque Coraza log"}\n')
        self.dest=self.home/'capture'
    def put(self,name,data,mode=0o640):
        p=self.log/name; p.write_bytes(data); os.chown(p,self.uid,self.gid); p.chmod(mode); return p
    def inv(self): return m.raw_inventory(self.root,self.uid,self.gid)
    def capture(self,dest=None,check=lambda:None):
        dest=dest or self.dest; m.backup_raw(self.root,dest,self.uid,self.gid,check); return m.digest(dest/'manifest.json')
    def verify(self,pin,dest=None): return m.verify_raw(dest or self.dest,self.uid,self.gid,pin)
    def test_exact_capture_and_independent_verify(self):
        p=self.put('audit.log.1',b'\x00\xffold\n',0o600)
        self.put('audit.log.2.gz',gzip.compress(b'old log',mtime=0)); os.setxattr(p,'user.raw-evidence',b'synthetic')
        before=self.inv(); pin=self.capture(); verified=self.verify(pin)
        self.assertEqual(before,self.inv()); self.assertEqual(verified,m.raw_manifest(before))
        self.assertEqual(os.getxattr(self.dest/'image'/m.RAW_ROOT/'audit.log.1','user.raw-evidence'),b'synthetic')
        self.assertEqual(verified['coverage']['activation'],'not_approved')
        self.assertEqual(verified['coverage']['format_and_completeness'],'not_verified')
        view=m.raw_inventory_view(before);self.assertEqual(view['file_count'],3);self.assertEqual(view['total_bytes'],sum(f['bytes'] for f in view['files']))
        self.assertIn('not_captured',view['coverage']['access']);self.assertNotIn('synthetic',json.dumps(view))
        if os.environ.get('WAF_R23_PROOF_DIR'):
            proof=Path(os.environ['WAF_R23_PROOF_DIR']);proof.mkdir(parents=True,exist_ok=False)
            shutil.copy2(self.dest/'manifest.json',proof/'manifest.json');shutil.copytree(self.dest/'image',proof/'image')
            (proof/'summary.json').write_text(json.dumps({'manifest_sha256':pin,'source_backup_parity':'PASS','inventory':view,'activation':'not_approved','fixture_uid':self.uid,'fixture_gid':self.gid},indent=2)+'\n')
    def test_repeated_capture_does_not_overwrite(self):
        first=self.capture(); old=(self.dest/'manifest.json').read_bytes(); original=(self.log/'audit.log').read_bytes()
        # Simulate separately controlled external rotation; not product rotation.
        (self.log/'audit.log').rename(self.log/'audit.log.1'); self.put('audit.log',b'new data\n')
        second=self.home/'second'; pin=self.capture(second)
        self.assertNotEqual(first,pin);self.assertEqual((self.dest/'manifest.json').read_bytes(),old)
        self.assertEqual((self.dest/'image'/m.RAW_ROOT/'audit.log').read_bytes(),original)
        self.assertEqual((self.log/'audit.log.1').read_bytes(),original)
        self.verify(first);self.verify(pin,second)
        with self.assertRaises(ValueError): self.capture()
        self.verify(first)
    def test_independent_pin_and_tampered_content(self):
        pin=self.capture()
        with self.assertRaises(ValueError):self.verify('0'*64)
        p=self.dest/'image'/m.RAW_ROOT/'audit.log';p.write_bytes(b'tamper')
        with self.assertRaises(ValueError):self.verify(pin)
        manifest=self.dest/'manifest.json';manifest.write_text(json.dumps(m.raw_manifest(m.raw_inventory(self.dest/'image',self.uid,self.gid)),sort_keys=True,indent=2)+'\n')
        with self.assertRaises(ValueError):self.verify(pin)
        self.verify(m.digest(manifest)) # independently supplied new digest is a different image, not authenticity
    def test_extra_backup_or_image_scope_refused(self):
        pin=self.capture();p=self.dest/'unexpected';p.touch()
        with self.assertRaises(ValueError):self.verify(pin)
        p.unlink();p=self.dest/'image'/'var'/'extra';p.touch()
        with self.assertRaises(ValueError):self.verify(pin)
        p.unlink();self.verify(pin)
    def test_unsupported_scope_and_duplicate_slot(self):
        p=self.put('access.log',b'unconfigured');
        with self.assertRaises(ValueError):self.inv()
        p.unlink(); self.put('audit.log.1',b'one'); p=self.put('audit.log.1.gz',b'two')
        with self.assertRaises(ValueError):self.inv()
        p.unlink();p=self.put('audit.log.4',b'four')
        with self.assertRaises(ValueError):self.inv()
        p.unlink();(self.log/'audit.log').unlink()
        with self.assertRaises(ValueError):self.inv()
    def test_unsafe_file_and_directory_modes(self):
        p=self.log/'audit.log'; p.chmod(0o644)
        with self.assertRaises(ValueError):self.inv()
        p.chmod(0o640);os.chown(p,0,0)
        with self.assertRaises(ValueError):self.inv()
        os.chown(p,self.uid,self.gid);self.log.chmod(0o770)
        with self.assertRaises(ValueError):self.inv()
    def test_symlink_hardlink_fifo(self):
        p=self.log/'audit.log.1';p.symlink_to(self.log/'audit.log')
        with self.assertRaises(ValueError):self.inv()
        p.unlink();os.link(self.log/'audit.log',p)
        with self.assertRaises(ValueError):self.inv()
        p.unlink();os.mkfifo(p,0o600);os.chown(p,self.uid,self.gid)
        with self.assertRaises(ValueError):self.inv()
    def test_oversized_sparse_file_refused_before_hash(self):
        p=self.log/'audit.log';os.truncate(p,m.RAW_FILE_LIMIT+1)
        with mock.patch.object(m,'observed_file_bytes',side_effect=AssertionError('oversized file hashed')):
            with self.assertRaises(ValueError):self.inv()
    def test_actual_capacity_boundary(self):
        for n in ('audit.log','audit.log.1','audit.log.2','audit.log.3'):
            p=self.put(n,b'');os.truncate(p,m.RAW_FILE_LIMIT)
        result=m.raw_inventory_view(self.inv());self.assertEqual(result['file_count'],4);self.assertEqual(result['total_bytes'],128<<20)
        os.truncate(self.log/'audit.log.3',m.RAW_FILE_LIMIT+1)
        with self.assertRaises(ValueError):self.inv()
    def test_source_mutation_refuses_publication_retains_stage(self):
        before=self.inv();count=0
        def fence():
            nonlocal count
            count+=1
            if count==3:
                with (self.log/'audit.log').open('ab') as f:f.write(b'late')
        with self.assertRaises(ValueError):self.capture(check=fence)
        self.assertFalse(self.dest.exists());self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)
        self.assertNotEqual(before,self.inv())
    def test_fence_and_maintenance_lock(self):
        def refusal(): raise ValueError('writers not fenced')
        with self.assertRaises(ValueError):self.capture(check=refusal)
        self.assertFalse(self.dest.exists())
        with m.locks(self.root,self.home,include_state=False):
            with self.assertRaises(BlockingIOError):self.capture()
        self.assertFalse(self.dest.exists())
    def test_schema_isolation_and_no_stage(self):
        pin=self.capture()
        with self.assertRaises(ValueError):m.verify(self.dest)
        with self.assertRaises(ValueError):m.verify_evidence(self.dest,self.uid,pin)
        with self.assertRaises(ValueError):m.stage_restore(self.dest,self.home/'restored')
        self.assertFalse((self.home/'restored').exists())
    def test_canonical_manifest_required(self):
        self.capture(); mp=self.dest/'manifest.json';data=json.loads(mp.read_text());data['schema']=4.0
        mp.write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
        with self.assertRaises(ValueError):self.verify(m.digest(mp))
        data['schema']=4;mp.write_text(json.dumps(data,separators=(',',':')))
        with self.assertRaises(ValueError):self.verify(m.digest(mp))
    def test_raw_verify_cli_real_backup(self):
        pin=self.capture(); out=io.StringIO(); user=pwd.getpwnam('nobody')
        with mock.patch.object(m,'HOME',self.home), mock.patch.object(m.pwd,'getpwnam',return_value=user), mock.patch.object(sys,'argv',['waf-offline-maintenance','raw-verify',str(self.dest),'--manifest-sha256',pin]), contextlib.redirect_stdout(out):
            m.main()
        self.assertEqual(out.getvalue().strip(),'RAW_EVIDENCE_BYTES_VERIFIED_NOT_ADMITTED')
        self.verify(pin)
    def test_atomic_no_clobber_race(self):
        original=m.publish_evidence
        def race(stage,dest):
            dest.mkdir(mode=0o700); (dest/'existing').write_bytes(b'untouched'); original(stage,dest)
        with mock.patch.object(m,'publish_evidence',side_effect=race):
            with self.assertRaises(FileExistsError):self.capture()
        self.assertEqual((self.dest/'existing').read_bytes(),b'untouched')
        self.assertEqual(len(list(self.home.glob('.waf-incomplete-*'))),1)

if __name__=='__main__': unittest.main(verbosity=2)
