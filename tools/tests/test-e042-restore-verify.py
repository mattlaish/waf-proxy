#!/usr/bin/env python3
"""Exercise the E04.2 restore verifier against real directory trees."""
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('e042', ROOT / 'tools' / 'e042_restore_verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

FILES = {
    'etc/waf/config.json': b'{"sites":[]}',
    'etc/waf/coraza.conf': b'SecRuleEngine On\n',
    'etc/waf/crs/rules/REQUEST-901.conf': b'# rule\n',
    'etc/waf/certs/site.key': b'fixture-private-key',
    'etc/waf/waf-proxy.env': b'WAF_ADMIN_TOKEN=fixture',
    'var/lib/waf-proxy/admin-audit.jsonl': b'{"event_id":"a"}\n',
    'var/lib/waf-proxy/api-sequence.json': b'{"version":2}',
    'var/lib/waf-proxy/api-sequence.key': b'k' * 32,
    'var/log/waf/audit.log': b'line\n',
}


class RestoreVerify(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.live = Path(self.t.name) / 'live'
        for rel, b in FILES.items():
            p = self.live / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b)
            p.chmod(0o600)
        self.before = v.snapshot(self.live)

    def restored(self):
        dst = Path(self.t.name) / 'restored'
        shutil.copytree(self.live, dst, copy_function=shutil.copy2)
        return dst

    def test_exact_restore_passes_and_new_logs_are_allowed(self):
        dst = self.restored()
        (dst / 'var/log/waf/after-restore.log').write_bytes(b'new\n')
        r = v.compare(self.before, dst)
        self.assertEqual(r['verdict'], 'RESTORED_EXACT', r['failed_categories'])
        self.assertEqual(r['counts']['logs']['added'], 1)

    def test_every_state_category_is_enforced(self):
        cases = {
            'keys': lambda d: (d / 'etc/waf/certs/site.key').write_bytes(b'other-key'),
            'config': lambda d: (d / 'etc/waf/config.json').unlink(),
            'policy': lambda d: (d / 'etc/waf/crs/rules/REQUEST-901.conf').write_bytes(b'# changed\n'),
            'data': lambda d: (d / 'var/lib/waf-proxy/admin-audit.jsonl').write_bytes(b''),
        }
        for cat, damage in cases.items():
            with self.subTest(cat):
                dst = self.restored()
                damage(dst)
                r = v.compare(self.before, dst)
                self.assertEqual(r['verdict'], 'NOT_RESTORED')
                self.assertIn(cat, r['failed_categories'])
                shutil.rmtree(dst)

    def test_permission_change_on_a_key_fails(self):
        dst = self.restored()
        (dst / 'var/lib/waf-proxy/api-sequence.key').chmod(0o644)
        r = v.compare(self.before, dst)
        self.assertIn('keys', r['failed_categories'])
        self.assertEqual(r['details']['keys']['changed'][0]['attributes'], ['mode'])

    def test_unexpected_new_policy_file_fails(self):
        dst = self.restored()
        (dst / 'var/lib/waf-proxy/api-graphql.json').write_bytes(b'{}')
        self.assertIn('policy', v.compare(self.before, dst)['failed_categories'])

    def test_report_never_contains_contents_or_digests(self):
        dst = self.restored()
        (dst / 'etc/waf/certs/site.key').write_bytes(b'other-key')
        text = json.dumps(v.compare(self.before, dst))
        self.assertNotIn('fixture-private-key', text)
        self.assertNotIn(self.before['entries']['etc/waf/certs/site.key']['sha256'], text)

    def test_symlinked_state_is_refused(self):
        dst = self.restored()
        os.remove(dst / 'etc/waf/coraza.conf')
        os.symlink('/etc/hostname', dst / 'etc/waf/coraza.conf')
        with self.assertRaises(ValueError):
            v.compare(self.before, dst)

    def test_cli_writes_private_reports_and_exit_codes(self):
        out = Path(self.t.name)
        self.assertEqual(v.main(['snapshot', '--root', str(self.live), '--out', str(out / 's.json')]), 0)
        self.assertEqual((out / 's.json').stat().st_mode & 0o777, 0o600)
        dst = self.restored()
        self.assertEqual(v.main(['compare', '--before', str(out / 's.json'), '--root', str(dst), '--out', str(out / 'r.json')]), 0)
        (dst / 'etc/waf/config.json').write_bytes(b'{}')
        self.assertEqual(v.main(['compare', '--before', str(out / 's.json'), '--root', str(dst), '--out', str(out / 'r2.json')]), 1)
        self.assertEqual(v.main(['compare', '--before', str(out / 's.json'), '--root', str(dst), '--out', str(out / 'r2.json')]), 2)


if __name__ == '__main__':
    unittest.main()
