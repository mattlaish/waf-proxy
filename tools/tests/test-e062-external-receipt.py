#!/usr/bin/env python3
"""Real scratch Ed25519 receiver signing and sender custody. No remote host."""
import importlib.util,json,os,pwd,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest import mock
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ExternalReceipt(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.sender=self.base/'sender';self.receiver=self.base/'receiver';self.keys=self.base/'keys'
        for p in (self.sender,self.receiver,self.keys):p.mkdir(mode=0o700)
        u=pwd.getpwnam('nobody');self.uid,self.gid=u.pw_uid,u.pw_gid
        self.key=self.keys/'private.der';self.pub=self.keys/'public.der'
        subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-outform','DER','-out',str(self.key)],check=True,capture_output=True);self.key.chmod(0o600)
        subprocess.run(['/usr/bin/openssl','pkey','-inform','DER','-in',str(self.key),'-pubout','-outform','DER','-out',str(self.pub)],check=True,capture_output=True);self.pub.chmod(0o600)
        self.keypin=m.digest(self.pub);self.root=self.base/'source';self.log=self.root/m.RAW_ROOT;self.log.mkdir(parents=True);os.chown(self.log,self.uid,self.gid);self.log.chmod(0o750)
        f=self.log/'audit.log';f.write_bytes(b'synthetic external raw evidence\x00\n');os.chown(f,self.uid,self.gid);f.chmod(0o640);os.setxattr(f,'user.proof',b'exact')
        self.backup=self.sender/'backup';self.remote=self.receiver/'copy';self.receipt=self.receiver/'receipt.json'
        self.challenge='1'*64;self.capture_raw()
    def request(self,schema=4,**changes):
        args=dict(pin=m.digest(self.backup/'manifest.json'),schema=schema,uid=self.uid,gid=self.gid,receiver='archive-lab',key_pin=self.keypin,challenge=self.challenge);args.update(changes)
        return m.external_request(**args)
    def copy(self):
        # Use shipping copier to preserve numeric ownership and xattrs on an independent directory.
        manifest=m.private_json(self.backup/'manifest.json',1<<20)
        self.remote.mkdir(mode=0o700);(self.remote/'image').mkdir(mode=0o700)
        m.copy_image(self.backup/'image',self.remote/'image',manifest['entries']);m.write_json(self.remote/'manifest.json',manifest)
    def capture_raw(self):
        m.backup_raw(self.root,self.backup,self.uid,self.gid,lambda:None);self.copy();self.req=self.request()
    def issue(self,req=None,key=None):return m.external_issue(self.remote,req or self.req,key or self.key,self.receipt)
    def check(self,req=None):return m.external_check(self.backup,req or self.req,self.receipt,self.pub)[1]
    def admit(self,req=None):return m.external_import(self.sender,self.backup,req or self.req,self.receipt,self.pub)
    def mutate(self,fn):
        obj=json.loads(self.receipt.read_bytes());fn(obj);self.receipt.write_bytes(m.external_canonical(obj))
    def proof(self,p,r):
        p.mkdir(parents=True,exist_ok=False)
        stored=self.sender/'external-receipts'/(r['challenge']+'.json')
        for name,src in [('receipt.json',self.receipt),('stored-receipt.json',stored),('public.der',self.pub),('manifest.json',self.backup/'manifest.json')]:shutil.copyfile(src,p/name)
        obj=json.loads(stored.read_bytes());(p/'result.json').write_text(json.dumps(r,indent=2)+'\n');(p/'body.json').write_bytes(m.external_canonical(obj['body']));(p/'signature.bin').write_bytes(bytes.fromhex(obj['signature']))
        # Synthetic payload proof only; no receiver private key included.
        shutil.copytree(self.remote/'image',p/'receiver-image')
        shutil.copytree(self.backup/'image',p/'sender-image')
    def test_real_independent_copy_issue_import_lookup(self):
        before=m.verify_raw(self.backup,self.uid,self.gid,self.req['manifest_sha256']);self.assertNotEqual((self.backup/'image'/m.RAW_ROOT/'audit.log').stat().st_ino,(self.remote/'image'/m.RAW_ROOT/'audit.log').stat().st_ino)
        self.assertEqual(self.issue()['status'],'EXTERNAL_RECEIVER_ASSERTION_ISSUED');self.assertEqual(self.check()['status'],'EXTERNAL_RECEIVER_SIGNATURE_VERIFIED')
        self.assertFalse((self.sender/'external-receipts').exists());r=self.admit();self.assertEqual(r['custody'],'recorded');self.assertEqual(r['retention_persistence'],'not_established');self.assertEqual(r['activation'],'not_approved')
        stored=self.sender/'external-receipts'/(self.challenge+'.json');original=stored.read_bytes();self.assertEqual(original,self.receipt.read_bytes());self.assertEqual(self.admit()['custody'],'already_recorded');self.assertEqual(stored.read_bytes(),original)
        self.assertEqual(m.external_lookup(self.sender,self.backup,self.req,self.pub)['custody'],'recorded_reverified');self.assertEqual(m.verify_raw(self.backup,self.uid,self.gid,self.req['manifest_sha256']),before)
        if os.environ.get('WAF_R26_PROOF_DIR'):
            self.proof(Path(os.environ['WAF_R26_PROOF_DIR'])/'schema4',r)
    def test_schema2_and_3_actual_backups(self):
        for schema in (2,3):
            with self.subTest(schema=schema):
                shutil.rmtree(self.backup);shutil.rmtree(self.remote)
                if self.receipt.exists():self.receipt.unlink()
                src=self.root/m.EVIDENCE_ROOT;src.parent.mkdir(parents=True,exist_ok=True)
                if src.exists():shutil.rmtree(src)
                env='WAF_R21_FIXTURE_DIR' if schema==2 else 'WAF_R22_FIXTURE_DIR'
                shutil.copytree(Path(os.environ[env]),src)
                for p in [src,*src.rglob('*')]:os.chown(p,self.uid,self.gid);p.chmod(0o700 if p.is_dir() else 0o600)
                m.backup_evidence(self.root,self.backup,self.uid,lambda:None,schema==3);self.copy();self.req=self.request(schema,challenge=str(schema)*64);self.issue();r=self.admit();self.assertEqual(r['evidence_schema'],schema);self.assertEqual(r['restore_admission'],'not_established')
                if os.environ.get('WAF_R26_PROOF_DIR'):self.proof(Path(os.environ['WAF_R26_PROOF_DIR'])/('schema'+str(schema)),r)
    def test_wrong_independent_pins(self):
        self.issue()
        for req in (self.request(pin='2'*64),self.request(key_pin='2'*64),self.request(challenge='2'*64),self.request(receiver='different'),self.request(schema=2),self.request(uid=self.uid+1),self.request(gid=self.gid+1)):
            with self.subTest(req=req),self.assertRaises((ValueError,OSError)):self.check(req)
    def test_tampered_signature_and_claims(self):
        self.issue();original=self.receipt.read_bytes()
        for fn in (lambda o:o.update(signature='0'*128),lambda o:o['body'].update(retention_persistence='verified'),lambda o:o['body'].update(payload_bytes=999),lambda o:o['body'].update(issued_at='2026-01-01T00:00:00Z')):
            self.receipt.write_bytes(original);self.mutate(fn)
            with self.assertRaises(ValueError):self.check()
    def test_receiver_wrong_key_pin_no_publication(self):
        with self.assertRaises(ValueError):self.issue(self.request(key_pin='3'*64))
        self.assertFalse(self.receipt.exists())
    def test_receiver_corrupt_copy_no_signature(self):
        (self.remote/'image'/m.RAW_ROOT/'audit.log').write_bytes(b'wrong')
        with self.assertRaises(ValueError):self.issue()
        self.assertFalse(self.receipt.exists())
    def test_sender_corrupt_copy_refuses_valid_signature(self):
        self.issue();(self.backup/'image'/m.RAW_ROOT/'audit.log').write_bytes(b'wrong')
        with self.assertRaises(ValueError):self.admit()
        self.assertFalse((self.sender/'external-receipts').exists())
    def test_changed_receiver_during_sign_refused(self):
        sign=m.external_sign
        def change(*args):
            result=sign(*args);(self.remote/'image'/m.RAW_ROOT/'audit.log').write_bytes(b'changed');return result
        with mock.patch.object(m,'external_sign',side_effect=change),self.assertRaises(ValueError):self.issue()
        self.assertFalse(self.receipt.exists())
    def test_key_permissions_and_symlink(self):
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):self.issue()
        self.key.chmod(0o600);alias=self.keys/'alias';alias.symlink_to(self.key)
        with self.assertRaises(ValueError):self.issue(key=alias)
    def test_public_key_wrong_type_or_unsafe(self):
        self.issue();original=self.pub.read_bytes()
        self.pub.write_bytes(b'X'*44)
        with self.assertRaises(ValueError):self.check()
        self.pub.write_bytes(original);self.pub.chmod(0o644)
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_noncanonical_oversize_refused(self):
        self.issue();orig=self.receipt.read_bytes()
        for raw in (b' '+orig,b'{"body":{},"body":{},"signature":"x"}\n',b'x'*(m.EXTERNAL_LIMIT+1)):
            self.receipt.write_bytes(raw)
            with self.assertRaises(ValueError):self.check()
    def test_valid_signed_overclaim_refused(self):
        self.issue();obj=json.loads(self.receipt.read_bytes());obj['body']['activation']='approved';obj['signature']=m.external_sign(obj['body'],self.key,self.keypin).hex();self.receipt.write_bytes(m.external_canonical(obj))
        with self.assertRaises(ValueError):self.admit()
    def test_existing_receipt_no_overwrite(self):
        self.issue();orig=self.receipt.read_bytes()
        with self.assertRaises(ValueError):self.issue()
        self.assertEqual(self.receipt.read_bytes(),orig)
    def test_conflicting_valid_receipt_same_challenge(self):
        self.issue();self.admit();orig=self.receipt.read_bytes();obj=json.loads(orig);obj['body']['issued_at']='2020-01-01T00:00:00Z';obj['signature']=m.external_sign(obj['body'],self.key,self.keypin).hex();self.receipt.write_bytes(m.external_canonical(obj));self.assertEqual(self.check()['status'],'EXTERNAL_RECEIVER_SIGNATURE_VERIFIED')
        with self.assertRaises(ValueError):self.admit()
        self.assertEqual((self.sender/'external-receipts'/(self.challenge+'.json')).read_bytes(),orig)
    def test_capacity_and_incomplete_custody(self):
        self.issue();reg=m.external_registry(self.sender,True);p=reg/'.external-incomplete-test';p.write_bytes(b'torn')
        with self.assertRaises(ValueError):self.admit()
        p.unlink()
        with mock.patch.object(m,'EXTERNAL_CAP',1):
            other=reg/('2'*64+'.json');other.write_bytes(b'existing')
            with self.assertRaises(ValueError):self.admit()
            self.assertEqual(other.read_bytes(),b'existing')
    def test_actual_capacity_boundary(self):
        self.issue();reg=m.external_registry(self.sender,True)
        # Synthetic occupied names exercise the real count cap; not 511 verified receipts.
        for i in range(1,512):(reg/(f'{i:064x}'+'.json')).write_bytes(b'occupied')
        self.assertEqual(self.admit()['custody'],'recorded');self.assertEqual(len(list(reg.iterdir())),512)
        self.assertEqual(self.admit()['custody'],'already_recorded')
        self.receipt=self.receiver/'second.json';req=self.request(challenge='3'*64);self.issue(req)
        with self.assertRaises(ValueError):self.admit(req)
        self.assertEqual(len(list(reg.iterdir())),512)
    def test_custody_lookup_revalidates_signature(self):
        self.issue();self.admit();stored=self.sender/'external-receipts'/(self.challenge+'.json');stored.write_bytes(b'broken')
        with self.assertRaises(ValueError):m.external_lookup(self.sender,self.backup,self.req,self.pub)
    def test_missing_openssl_refuses(self):
        with mock.patch.object(m,'external_openssl',side_effect=OSError('unavailable')),self.assertRaises(OSError):self.issue()
        self.assertFalse(self.receipt.exists())
    def test_crypto_policy_not_overridden(self):
        # Confirm no empty OpenSSL config or provider path is supplied. System
        # default config is used; unsupported operations still fail closed.
        with mock.patch.dict(os.environ,{'OPENSSL_CONF':'/tmp/untrusted.cnf','OPENSSL_MODULES':'/tmp/untrusted'},clear=False):
            with mock.patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'ok',b'')) as run:
                self.assertEqual(m.external_openssl(['version']),b'ok')
                self.assertEqual(run.call_args.kwargs['env'],{'PATH':'/usr/bin:/bin','LANG':'C'})
        with mock.patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'provider rejected')):
            with self.assertRaises(ValueError):m.external_openssl(['version'])
    def test_request_validation(self):
        for changes in ({'challenge':'0'*64},{'receiver':'bad / path'},{'schema':1},{'uid':0},{'gid':True},{'key_pin':'INVALID'}):
            with self.assertRaises(ValueError):self.request(**changes)
    def test_atomic_publish_collision(self):
        publish=m.publish_evidence
        def collide(src,dst):dst.write_bytes(b'competitor');publish(src,dst)
        with mock.patch.object(m,'publish_evidence',side_effect=collide),self.assertRaises(OSError):self.issue()
        self.assertEqual(self.receipt.read_bytes(),b'competitor');self.assertTrue(list(self.receiver.glob('.external-incomplete-*')))
    def test_cli_dispatch_and_readonly_check(self):
        self.issue();argv=['waf-offline-maintenance','external-receipt-check',str(self.backup),'--manifest-sha256',self.req['manifest_sha256'],'--evidence-schema','4','--source-uid',str(self.uid),'--source-gid',str(self.gid),'--receiver-id','archive-lab','--receiver-key-sha256',self.keypin,'--challenge',self.challenge,'--receipt',str(self.receipt),'--receiver-public-key',str(self.pub)]
        import contextlib,io
        with mock.patch.object(m,'HOME',self.sender),mock.patch.object(sys,'argv',argv),contextlib.redirect_stdout(io.StringIO()) as output:m.main()
        self.assertEqual(json.loads(output.getvalue())['status'],'EXTERNAL_RECEIVER_SIGNATURE_VERIFIED');self.assertFalse((self.sender/'external-receipts').exists())
        with mock.patch.object(m,'HOME',self.sender),mock.patch.object(sys,'argv',[argv[0],'external-receipt-import',*argv[2:]]),contextlib.redirect_stdout(io.StringIO()) as output:m.main()
        self.assertEqual(json.loads(output.getvalue())['custody'],'recorded')
        lookup=[argv[0],'external-receipt-lookup',*argv[2:-4],*argv[-2:]]
        with mock.patch.object(m,'HOME',self.sender),mock.patch.object(sys,'argv',lookup),contextlib.redirect_stdout(io.StringIO()) as output:m.main()
        self.assertEqual(json.loads(output.getvalue())['custody'],'recorded_reverified')
        dest=self.receiver/'cli-issued.json';issue=[argv[0],'external-receipt-issue',str(self.remote),*argv[3:-4],'--receipt',str(dest),'--receiver-private-key',str(self.key)]
        with mock.patch.object(m,'HOME',self.receiver),mock.patch.object(sys,'argv',issue),contextlib.redirect_stdout(io.StringIO()) as output:m.main()
        self.assertEqual(json.loads(output.getvalue())['status'],'EXTERNAL_RECEIVER_ASSERTION_ISSUED');self.assertTrue(dest.exists())

if __name__=='__main__':unittest.main(verbosity=2)
