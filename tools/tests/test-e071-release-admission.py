#!/usr/bin/env python3
"""Deferred E07.1 unit cases; not executed during Implementation First."""
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import unittest
import tempfile
import stat
import zipfile
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_admission import (load_policy, json_obj, fresh, verify_source_archive,
                               verify_module_sboms, native_dependency_evidence, EVIDENCE,
                               validate_risk_review, validate_crs_review, crs_inventory_digest, crs_changes)
from govuln_result import summarize


class ReleaseAdmission(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)
        self.policy = {'schema_version': 1, 'revision': 1,
                       'valid_from': '2026-12-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z',
                       'max_evidence_age_days': 7, 'keys': [
                           {'id': 'fixture', 'public_key': base64.b64encode(b'Ed' + bytes(range(40))).decode(),
                            'status': 'ACTIVE', 'valid_from': '2026-12-01T00:00:00Z', 'valid_until': '2027-01-01T00:00:00Z'}]}

    def policy_bytes(self):
        raw = json.dumps(self.policy).encode()
        return raw, hashlib.sha256(raw).hexdigest()

    def test_policy_pin_and_revocation(self):
        raw, pin = self.policy_bytes()
        self.assertEqual(load_policy(raw, pin, 'fixture', self.now)[0]['revision'], 1)
        with self.assertRaises(ValueError):
            load_policy(raw, '0' * 64, 'fixture', self.now)
        self.policy['keys'][0]['status'] = 'REVOKED'
        with self.assertRaises(ValueError):
            load_policy(*self.policy_bytes(), 'fixture', self.now)

    def test_duplicate_material_and_expiry(self):
        self.policy['keys'].append(dict(self.policy['keys'][0], id='alias'))
        with self.assertRaises(ValueError):
            load_policy(*self.policy_bytes(), 'fixture', self.now)
        self.policy['keys'].pop()
        self.policy['keys'][0]['valid_until'] = '2026-12-08T00:00:00Z'
        with self.assertRaises(ValueError):
            load_policy(*self.policy_bytes(), 'fixture', self.now)
        with self.assertRaises(ValueError):
            fresh('2026-11-01T00:00:00Z', self.now, 7)
        with self.assertRaises(ValueError):
            json_obj(b'{"x":1,"x":2}')

    def test_scan_symbol_vs_package(self):
        config = json.dumps({'config': {'scanner_name': 'govulncheck', 'scan_level': 'symbol', 'scan_mode': 'source', 'go_version': 'go1.26.12'}})
        package = json.dumps({'finding': {'osv': 'GO-EXAMPLE-1', 'trace': [{'module': 'example.org/m', 'package': 'example.org/m'}]}})
        symbol = json.dumps({'finding': {'osv': 'GO-EXAMPLE-2', 'trace': [{'module': 'example.org/m', 'function': 'Example'}]}})
        self.assertEqual(summarize(config + '\n' + package + '\n' + symbol), {'symbol_findings': ['GO-EXAMPLE-2'], 'module_or_package_findings': ['GO-EXAMPLE-1']})
        for raw in ('', package, config + '\nnot-json', config + '\n' + config):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                summarize(raw)


    def test_archive_embedded_evidence_and_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'source'; root.mkdir()
            (root / 'go.mod').write_text('module waf-proxy\n')
            artifact = Path(tmp) / 'source.zip'
            blobs = {name: name.encode() for name in EVIDENCE}
            def write_archive(extra=False, mismatch=False):
                entries = {'go.mod': (root / 'go.mod').read_bytes(), 'RELEASE_MANIFEST.txt': b'fixture'}
                entries.update({'release-evidence/' + k: v for k, v in blobs.items()})
                if extra:
                    entries['bin/unexpected'] = b'not permitted'
                if mismatch:
                    entries['release-evidence/PROVENANCE.json'] = b'different'
                with zipfile.ZipFile(artifact, 'w') as z:
                    for name, raw in entries.items():
                        info = zipfile.ZipInfo(name); info.create_system = 3
                        info.external_attr = (stat.S_IFREG | 0o644) << 16
                        z.writestr(info, raw)
            with patch('release_admission.trusted_command', return_value='ARTIFACT_INTEGRITY_PASS source_files=1 packaged_files=7') as verifier:
                write_archive()
                self.assertEqual(verify_source_archive(root, artifact, blobs)['kind'], 'EXACT_SOURCE_ARCHIVE')
                verifier.assert_called_once()
                for opts in ({'extra': True}, {'mismatch': True}):
                    write_archive(**opts)
                    with self.assertRaises(ValueError):
                        verify_source_archive(root, artifact, blobs)
                verifier.assert_called_once()

    def test_binary_sbom_hash_and_dependency_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'go.mod').write_text('module waf-proxy\nrequire example.org/m v1.0.0\n')
            pin = 'a' * 64
            spdx = {'packages': [{'SPDXID': 'SPDXRef-Package-WAF', 'name': 'waf-proxy', 'checksums': [{'algorithm': 'SHA256', 'checksumValue': pin}]},
                                 {'SPDXID': 'SPDXRef-GoModule-1', 'name': 'example.org/m', 'versionInfo': 'v1.0.0'}]}
            cdx = {'metadata': {'component': {'name': 'waf-proxy', 'hashes': [{'alg': 'SHA-256', 'content': pin}]}},
                   'components': [{'name': 'example.org/m', 'version': 'v1.0.0'}]}
            verify_module_sboms(root, spdx, cdx, pin)
            with self.assertRaises(ValueError):
                verify_module_sboms(root, spdx, cdx, 'b' * 64)
            cdx['components'].append(dict(cdx['components'][0]))
            with self.assertRaises(ValueError):
                verify_module_sboms(root, spdx, cdx, pin)

    def test_native_missing_or_unexpected_dependencies_refused(self):
        a = SimpleNamespace(artifact=Path('unused'), native_evidence_dir=None)
        for variant, deps in [('native-vectorscan', {'libhs.so.5'}), ('portable-coraza', {'libc.so.6'})]:
            with patch('release_admission.elf_requirements', return_value=deps):
                with self.assertRaises(ValueError):
                    native_dependency_evidence(a, {'build_variant': variant}, 'a' * 64, 'b' * 64,
                                               ('c' * 40, '1', '1'), self.now, 7, {})
        with patch('release_admission.elf_requirements', return_value=set()):
            self.assertEqual(native_dependency_evidence(a, {'build_variant': 'portable-coraza'}, 'a' * 64,
                            'b' * 64, ('c' * 40, '1', '1'), self.now, 7, {})['status'],
                             'NO_ELF_DYNAMIC_DEPENDENCIES_OBSERVED')


    def test_risk_review_requires_exact_current_dispositions(self):
        source, artifact, scan = 'a' * 64, 'b' * 64, 'c' * 64
        ci = ('d' * 40, '1', '1')
        scans = {'portable': {'sha256': scan, 'executed_at': '2026-12-08T00:00:00Z',
                              'findings': {'symbol_findings': [], 'module_or_package_findings': ['GO-FIXTURE']}}}
        item = {'scan_variant': 'portable', 'osv': 'GO-FIXTURE', 'disposition': 'REVIEWED_NOT_REACHABLE',
                'reason': 'synthetic fixture', 'approval_ref': 'fixture-only', 'valid_until': '2026-12-10T00:00:00Z'}
        review = {'schema_version': 1, 'source_manifest_sha256': source, 'artifact_sha256': artifact,
                  'ci_identity': list(ci), 'review_ref': 'fixture', 'reviewed_at': '2026-12-08T01:00:00Z',
                  'scan_sha256': {'portable': scan}, 'findings': [item]}
        def check():
            return validate_risk_review(json.dumps(review).encode(), source, artifact, ci, scans, 'fixture', self.now, 7)
        self.assertEqual(check()['reviewed_finding_count'], 1)
        for entries in ([], [item, item], [dict(item, valid_until='2026-12-09T00:00:00Z')],
                        [dict(item, disposition='UNREVIEWED')]):
            review['findings'] = entries
            with self.assertRaises(ValueError):
                check()
        review['findings'] = [item]
        scans['native-vectorscan'] = dict(scans['portable'])
        review['scan_sha256']['native-vectorscan'] = scan
        with self.assertRaises(ValueError):
            check()
        del scans['native-vectorscan']; del review['scan_sha256']['native-vectorscan']
        scans['portable']['findings']['symbol_findings'] = ['GO-FIXTURE']
        with self.assertRaises(ValueError):
            check()

    def test_crs_review_binds_real_delta_and_raw_report(self):
        source, artifact = 'a' * 64, 'b' * 64
        ci = ('c' * 40, '1', '1')
        old = {'removed.conf': '1' * 64, 'changed.conf': '2' * 64}
        new = {'added.conf': '3' * 64, 'changed.conf': '4' * 64}
        delta = crs_changes(old, new)
        self.assertEqual((delta['added'], delta['removed'], delta['modified']), (1, 1, 1))
        report = b'synthetic report fixture only'
        review = {'schema_version': 1, 'source_manifest_sha256': source, 'artifact_sha256': artifact,
                  'ci_identity': list(ci), 'review_ref': 'fixture', 'previous_crs_sha256': crs_inventory_digest(old),
                  'current_crs_sha256': crs_inventory_digest(new), 'delta': delta, 'scanner': 'fixture',
                  'scanner_version': 'fixture', 'scanned_at': '2026-12-08T00:00:00Z',
                  'reviewed_at': '2026-12-08T01:00:00Z', 'status': 'REVIEWED_NO_BLOCKING_FINDINGS',
                  'exit_code': 0, 'report_sha256': hashlib.sha256(report).hexdigest()}
        def check(report_bytes=report, prev=old):
            return validate_crs_review(json.dumps(review).encode(), report_bytes, source, artifact, ci,
                                       prev, new, crs_inventory_digest(old), 'fixture', self.now, 7)
        self.assertFalse(check()['rule_behavior_verified'])
        with self.assertRaises(ValueError):
            check(b'changed report')
        with self.assertRaises(ValueError):
            check(prev={'wrong.conf': '5' * 64})
        review['exit_code'] = 1
        with self.assertRaises(ValueError):
            check()
        review['exit_code'] = 0
        review['delta'] = dict(delta, added=2)
        with self.assertRaises(ValueError):
            check()


if __name__ == '__main__':
    unittest.main()
