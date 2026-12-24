#!/usr/bin/env python3
"""C5 owner decision: configured certificate, key and secret files outside the
backup roots are listed at backup time and must be acknowledged, by an exact
digest of the list, before a restore is staged."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('maintenance', Path(__file__).resolve().parents[1] / 'waf_offline_maintenance.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ExternalFiles(unittest.TestCase):
    def image(self, config, env=None):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(root, ignore_errors=True))
        etc = root / 'etc' / 'waf'
        etc.mkdir(parents=True)
        (etc / 'config.json').write_text(json.dumps(config))
        if env is not None:
            (etc / 'waf-proxy.env').write_text(env)
        return root

    def test_lists_only_paths_outside_the_backup_roots(self):
        root = self.image(
            {'sites': [
                {'name': 'shop', 'tls_cert': '/etc/letsencrypt/live/shop/fullchain.pem', 'tls_key': '/etc/letsencrypt/live/shop/privkey.pem'},
                {'name': 'api', 'tls_cert': 'certs/api.crt', 'tls_key': '/etc/waf/certs/api.key'},
                {'name': 'plain'},
            ]},
            '# comment\nWAF_ADMIN_TLS_CERT=/opt/admin/admin.crt\nWAF_ADMIN_TLS_KEY="/var/lib/waf-proxy/admin.key"\n'
            'WAF_TLS_SESSION_TICKET_SECRET_FILE=/etc/../srv/ticket\nUNRELATED=/elsewhere/file\n')
        self.assertEqual(m.external_dependencies(root), [
            '/etc/letsencrypt/live/shop/fullchain.pem', '/etc/letsencrypt/live/shop/privkey.pem',
            '/opt/admin/admin.crt', '/srv/ticket'])

    def test_restore_requires_the_exact_acknowledgement(self):
        root = self.image({'sites': [{'name': 'shop', 'tls_cert': '/etc/letsencrypt/a.pem', 'tls_key': '/etc/letsencrypt/a.key'}]})
        deps = m.external_dependencies(root)
        digest = m.external_ack_digest(deps)
        with self.assertRaisesRegex(ValueError, '--external-files-provided ' + digest):
            m.require_external_ack(root, None)
        with self.assertRaises(ValueError):
            m.require_external_ack(root, 'a' * 64)
        m.require_external_ack(root, digest)  # accepted

    def test_nothing_external_needs_no_acknowledgement(self):
        root = self.image({'sites': [{'name': 'shop', 'tls_cert': 'certs/a.pem', 'tls_key': '/etc/waf/certs/a.key'}]})
        self.assertEqual(m.external_dependencies(root), [])
        m.require_external_ack(root, None)

    def test_report_shows_fingerprints_or_absence(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b'cert')
        self.addCleanup(lambda: Path(f.name).unlink(missing_ok=True))
        lines = m.external_report([f.name, '/nonexistent/c5.pem'])
        self.assertRegex(lines[0], r'^EXTERNAL_FILE_NOT_IN_BACKUP path=.* sha256=[0-9a-f]{64}$')
        self.assertEqual(lines[1], 'EXTERNAL_FILE_NOT_IN_BACKUP path=/nonexistent/c5.pem sha256=missing')


if __name__ == '__main__':
    unittest.main()
