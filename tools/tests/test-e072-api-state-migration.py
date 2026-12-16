#!/usr/bin/env python3
"""Deferred tests; no production paths or real binaries are used."""
import importlib.util
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('maintenance',Path(__file__).resolve().parents[1]/'waf_offline_maintenance.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class APIStateMigration(unittest.TestCase):
    def test_exact_nonversion_bytes(self):
        old=b' { "operations": [ { "value": 9007199254740993, "version":0 } ], "version" : 0 }\n'
        new=b' { "operations": [ { "value": 9007199254740993, "version":0 } ], "version" : 1 }\n'
        self.assertEqual(m.migrate_api_v1_bytes(old),new)
        self.assertEqual(m.migrate_api_v1_bytes(b'{"operations":[]}'),b'{"version":1,"operations":[]}')
        for bad in (b'{"version":0,"version":1}',b'{"version":2,"operations":[]}',b'{"Version":0,"operations":[]}',b'{"version":false,"operations":[]}',b'{"version":null}',b'{}',b'{"version":0,"value":NaN}'):
            with self.subTest(raw=bad),self.assertRaises(ValueError):m.migrate_api_v1_bytes(bad)

    def test_semantic_legacy_operation_migration_exact_tokens(self):
        old=(b' { "operations": [{"site":"Shop","method":"get","path":"/a",'
             b'"id":"","fingerprint":"","samples":9007199254740993,'
             b'"raw_path_examples":["/a"]}], "version" : 0 }\n')
        expected_id=hashlib.sha256(b'shop|GET|/a').hexdigest()[:32].encode()
        expected_fp=hashlib.sha256(b'GET /a').hexdigest().encode()
        expected=m.migrate_api_v1_bytes(old).replace(b'"id":""',b'"id":"'+expected_id+b'"').replace(b'"fingerprint":""',b'"fingerprint":"'+expected_fp+b'"')
        self.assertEqual(m.migrate_legacy_operation_identity_bytes(old),expected)
        self.assertEqual(m.migrate_api_v1_bytes(old),old.replace(b'"version" : 0',b'"version" : 1'))

    def test_semantic_legacy_operation_migration_refuses_conflicts(self):
        row=b'{"site":"shop","method":"GET","path":"/a","id":"","fingerprint":""}'
        for rows in (b'[]',b'null',b'['+row+b','+row+b']',
                     b'['+row.replace(b'"id":""',b'"id":"invalid"')+b']',
                     b'['+row.replace(b'"id":""',b'"id":"","ID":"other"')+b']',
                     b'['+row.replace(b'"shop"',b'"\\u00e9"')+b']',
                     b'['+row.replace(b'"id":""',b'"id":null')+b']'):
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                m.migrate_legacy_operation_identity_bytes(b'{"version":0,"operations":'+rows+b'}')

    def test_semantic_legacy_operation_plan_binding(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);root=base/'live';home=base/'home';home.mkdir(mode=0o700)
            for rel in m.REQUIRED:(root/rel).mkdir(parents=True)
            state=root/'etc/waf/api-operations.json'
            old=b'{"version":0,"operations":[{"site":"shop","method":"GET","path":"/a","id":"","fingerprint":""}]}'
            state.write_bytes(old);state.chmod(0o600)
            checker=root/'usr/bin/waf-proxy';checker.parent.mkdir(parents=True);checker.write_bytes(b'fixture-not-executable');checker.chmod(0o755)
            backup=home/'before';m.backup_image(root,backup);pin=m.digest(backup/'manifest.json');checker_pin=m.digest(checker)
            with mock.patch.object(m,'schema_guard'),mock.patch.object(m,'package_quiescent'),mock.patch.object(m,'check_evidence_binary'),mock.patch.object(m,'package_check_api_state') as check:
                oldplan,_,_=m.schema_plan(backup,state.name,pin,checker,checker_pin)
                plan,_,new=m.schema_plan(backup,state.name,pin,checker,checker_pin,materialize_operation_identity=True)
                self.assertNotEqual(m.metadata_json_sha(oldplan),m.metadata_json_sha(plan))
                plan_pin=m.metadata_json_sha(plan)
                with self.assertRaises(ValueError):
                    m.schema_apply(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None)
                self.assertEqual(state.read_bytes(),old);self.assertFalse((home/m.SCHEMA_INTENT).exists())
                def fail_live(image,*args):
                    if image==root:raise ValueError('fixture postcondition interruption')
                check.side_effect=fail_live
                with self.assertRaises(ValueError):
                    m.schema_apply(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None,materialize_operation_identity=True)
                self.assertTrue((home/m.SCHEMA_INTENT).exists());self.assertEqual(state.read_bytes(),new)
                check.side_effect=None
                with self.assertRaises(ValueError):
                    m.schema_recover(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None,observed='target',review='fixture review')
                self.assertEqual(state.read_bytes(),new)
                result=m.schema_recover(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None,observed='target',review='fixture review',materialize_operation_identity=True)
                self.assertEqual(result['observed'],'predecessor');self.assertEqual(state.read_bytes(),old)
                self.assertFalse((home/m.SCHEMA_INTENT).exists());self.assertTrue((home/m.SCHEMA_RESULT).exists())

    def test_exact_observation_and_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);rel='etc/waf/api-operations.json';path=root/rel;path.parent.mkdir(parents=True)
            old=b'{"version":0,"operations":[]}';new=m.migrate_api_v1_bytes(old);path.write_bytes(old)
            entries=m.inventory(root,roots=('etc/waf',));plan={'path':rel,'after_sha256':hashlib.sha256(new).hexdigest(),'after_size':len(new)}
            inventory=m.inventory
            with mock.patch.object(m,'inventory',side_effect=lambda r:inventory(r,roots=('etc/waf',))):
                # The mocked inventory retains real file hashing and metadata.
                self.assertEqual(m.schema_observed(root,entries,plan),'predecessor')
                path.write_bytes(new);m.metadata(path,entries[rel]);self.assertEqual(m.schema_observed(root,entries,plan),'target')
                (path.parent/'unreviewed').write_bytes(b'new')
                self.assertEqual(m.schema_observed(root,entries,plan),'conflict')

    def test_interrupted_migration_recovers_exact_original(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);root=base/'live';home=base/'home';home.mkdir(mode=0o700)
            for rel in m.REQUIRED:(root/rel).mkdir(parents=True)
            state=root/'etc/waf/api-operations.json';old=b'{"version":0,"operations":[]}';state.write_bytes(old);state.chmod(0o600)
            checker=root/'usr/bin/waf-proxy';checker.parent.mkdir(parents=True);checker.write_bytes(b'fixture-not-executable');checker.chmod(0o755)
            backup=home/'before';m.backup_image(root,backup);pin=m.digest(backup/'manifest.json');checker_pin=m.digest(checker)
            with mock.patch.object(m,'schema_guard'),mock.patch.object(m,'package_quiescent'),mock.patch.object(m,'check_evidence_binary'),mock.patch.object(m,'package_check_api_state') as check:
                plan,_,_=m.schema_plan(backup,state.name,pin,checker,checker_pin);plan_pin=m.metadata_json_sha(plan)
                def fail_live(image,*args):
                    if image==root:raise ValueError('fixture postcondition interruption')
                check.side_effect=fail_live
                with self.assertRaises(ValueError):m.schema_apply(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None)
                self.assertTrue((home/m.SCHEMA_INTENT).exists());self.assertEqual(state.read_bytes(),m.migrate_api_v1_bytes(old))
                check.side_effect=None
                result=m.schema_recover(root,home,backup,state.name,pin,checker,checker_pin,plan_pin,lambda:None,observed='target',review='fixture review')
                self.assertEqual(result['observed'],'predecessor');self.assertEqual(state.read_bytes(),old)
                self.assertFalse((home/m.SCHEMA_INTENT).exists());self.assertTrue((home/m.SCHEMA_RESULT).exists())

    def test_unsupported_migration_refuses_before_backup_access(self):
        for name in ('api-sequence.json','sitemap.json','api-sequence.key','../config.json'):
            with self.subTest(name=name),self.assertRaises(ValueError):m.schema_plan(Path('/not-accessed'),name,'a'*64,Path('/not-executed'),'b'*64)

if __name__=='__main__':unittest.main()
