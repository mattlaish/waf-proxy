#!/usr/bin/env python3
"""Offline review packet and trust-policy verification, never deployment approval.

Inputs must be stable operator-controlled snapshots. The signed packet binds
claims and bytes; it cannot prove the truth of a compromised CI runner/reviewer.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import os
import zipfile

from release_ci_evidence import CHECKS, PINNED_GO
from source_manifest import manifest_text, sha256_file, source_files, ignored
from release_evidence import parse_go_mod
from govuln_result import summarize

MAX_JSON = 32 * 1024 * 1024
MAX_FILE = 512 * 1024 * 1024
EVIDENCE = ('SOURCE_MANIFEST.sha256', 'RELEASE_EVIDENCE.json', 'PROVENANCE.json',
            'sbom.spdx.json', 'sbom.cyclonedx.json')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def bounded_file(path, maximum):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size <= maximum, 'invalid file or size')
    return st


def raw_file(path, maximum=MAX_JSON):
    before = bounded_file(path, maximum)
    with path.open('rb') as f:
        raw = f.read(maximum + 1)
    after = path.lstat()
    require(len(raw) == before.st_size and (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'input changed while reading')
    return raw


def file_digest(path):
    before = bounded_file(path, MAX_FILE)
    value = sha256_file(path)
    # atime may change on reads; compare identity and modification fields only.
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'input changed while hashing')
    return value


def unique_pairs(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, 'duplicate JSON key')
        obj[k] = v
    return obj


def json_obj(raw):
    obj = json.loads(raw, object_pairs_hook=unique_pairs)
    require(isinstance(obj, dict), 'JSON object required')
    return obj


def exact(obj, fields):
    require(isinstance(obj, dict) and set(obj) == set(fields), 'unexpected JSON fields')


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value), 'UTC timestamp required')
    return dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def text(value, maximum=256):
    require(isinstance(value, str) and 0 < len(value) <= maximum and value.strip() and all(c.isprintable() for c in value), 'invalid bounded review text')
    return value


def load_policy(raw, pin, signer, now):
    require(is_digest(pin) and digest(raw) == pin, 'independent policy digest mismatch')
    p = json_obj(raw)
    exact(p, ('schema_version', 'revision', 'valid_from', 'valid_until', 'max_evidence_age_days', 'keys'))
    require(type(p['schema_version']) is int and p['schema_version'] == 1 and type(p['revision']) is int and p['revision'] > 0, 'invalid trust policy version')
    require(timestamp(p['valid_from']) <= now < timestamp(p['valid_until']), 'trust policy not currently valid')
    days = p['max_evidence_age_days']
    require(type(days) is int and 1 <= days <= 30, 'invalid evidence age limit')
    require(isinstance(p['keys'], list) and 1 <= len(p['keys']) <= 32, 'invalid key inventory')
    ids, material = set(), set()
    selected = None
    for k in p['keys']:
        exact(k, ('id', 'public_key', 'status', 'valid_from', 'valid_until'))
        ident, pub = text(k['id'], 64), text(k['public_key'], 128)
        decoded = base64.b64decode(pub, validate=True)
        require(len(decoded) == 42 and decoded[:2] == b'Ed' and base64.b64encode(decoded).decode() == pub, 'invalid minisign public key')
        require(ident not in ids and decoded[10:] not in material, 'duplicate trust key')
        ids.add(ident); material.add(decoded[10:])
        start, end = timestamp(k['valid_from']), timestamp(k['valid_until'])
        require(start < end and k['status'] in ('ACTIVE', 'REVOKED'), 'invalid key status or interval')
        if ident == signer:
            require(k['status'] == 'ACTIVE' and start <= now < end, 'signer revoked or expired')
            selected = (pub, start, end)
    require(selected is not None, 'unknown signer')
    return p, selected


def fresh(value, now, days):
    t = timestamp(value)
    require(now - dt.timedelta(days=days) <= t <= now, 'stale or future evidence')
    return t


def crs_inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'CRS directory required')
    entries = []
    total = 0
    for p in sorted(root.rglob('*')):
        st = p.lstat()
        if stat.S_ISDIR(st.st_mode):
            continue
        require(stat.S_ISREG(st.st_mode), 'CRS special file or symlink refused')
        rel = p.relative_to(root).as_posix()
        require('\n' not in rel and '\r' not in rel and len(entries) < 10000, 'invalid CRS inventory')
        total += st.st_size
        require(total <= MAX_FILE, 'CRS inventory size limit')
        entries.append((rel, file_digest(p)))
    require(entries, 'empty CRS inventory')
    return dict(entries)


def crs_inventory_digest(entries):
    return digest(''.join(f'{h}  {n}\n' for n, h in sorted(entries.items())).encode())


def crs_identity(root):
    entries = crs_inventory(root)
    return crs_inventory_digest(entries), len(entries)


def trusted_command(argv):
    # Only local verifier tooling is executed, never an artifact or its scripts.
    exe = shutil.which(argv[0])
    require(exe is not None, 'required local verifier unavailable')
    env = {'PATH': os.environ.get('PATH', os.defpath), 'LC_ALL': 'C',
           'GOTOOLCHAIN': 'local', 'PYTHONDONTWRITEBYTECODE': '1'}
    cp = subprocess.run([exe, *map(str, argv[1:])], env=env,
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, timeout=180, check=False)
    require(cp.returncode == 0 and len(cp.stdout) <= MAX_JSON, 'local verifier failed')
    return cp.stdout.decode('utf-8', errors='strict')


def verify_source_archive(root, artifact, blobs):
    # Existing verifier covers source bytes/modes, manifests, required scripts and
    # module inventory. Preflight exact builder inventory before its extraction.
    require(root.is_dir() and not root.is_symlink(), "invalid source root")
    for path in root.rglob("*"):
        if not ignored(path.relative_to(root)):
            require(not path.is_symlink() and (path.is_file() or path.is_dir()), "unsafe source entry")
    expected = {p.relative_to(root).as_posix() for p in source_files(root)}
    expected.update('release-evidence/' + name for name in EVIDENCE)
    expected.add('RELEASE_MANIFEST.txt')
    require(len(expected) <= 10000, 'source inventory limit')
    with zipfile.ZipFile(artifact) as z:
        infos = z.infolist()
        require(len(infos) == len(expected) and {i.filename for i in infos} == expected,
                'archive inventory mismatch')
        total = 0
        for i in infos:
            require(all(part not in ('', '.', '..') for part in i.filename.split('/')) and
                    '\\' not in i.filename and all(c.isprintable() for c in i.filename), 'unsafe archive path')
            mode = i.external_attr >> 16
            require(stat.S_ISREG(mode) and not mode & 0o7022 and not i.flag_bits & 1,
                    'unsafe archive entry')
            require(i.file_size <= 128 * 1024 * 1024, 'archive entry too large')
            total += i.file_size
            require(total <= MAX_FILE, 'archive expanded size too large')
        for name, raw in blobs.items():
            info = z.getinfo('release-evidence/' + name)
            require(info.file_size == len(raw) and z.read(info) == raw,
                    'embedded/external release evidence mismatch')
    verifier = Path(__file__).resolve().parent.parent / 'verify-release-artifact.sh'
    output = trusted_command(['bash', verifier, artifact.resolve(), root.resolve()])
    require(re.search(r'^ARTIFACT_INTEGRITY_PASS source_files=\d+ packaged_files=\d+$',
                      output, re.MULTILINE) is not None, 'archive verifier receipt missing')
    return {'kind': 'EXACT_SOURCE_ARCHIVE', 'verifier_sha256': file_digest(verifier),
            'entry_count': len(expected)}


def verify_module_sboms(root, spdx, cdx, artifact_sha=None):
    module, _, deps = parse_go_mod(root / 'go.mod')
    expected = {(d['module'], d['version']) for d in deps}
    packages = spdx['packages']
    roots = [x for x in packages if x.get('SPDXID') == 'SPDXRef-Package-WAF']
    libs = [x for x in packages if x.get('SPDXID') != 'SPDXRef-Package-WAF']
    components = cdx['components']
    require(len(roots) == 1 and roots[0].get('name') == module and
            cdx['metadata']['component'].get('name') == module, 'SBOM root mismatch')
    for items, version_key in ((libs, 'versionInfo'), (components, 'version')):
        require(len(items) == len(expected) and
                {(x.get('name'), x.get(version_key)) for x in items} == expected,
                'SBOM module inventory mismatch')
    if artifact_sha is not None:
        require(roots[0].get('checksums') == [{'algorithm': 'SHA256', 'checksumValue': artifact_sha}] and
                cdx['metadata']['component'].get('hashes') == [{'alg': 'SHA-256', 'content': artifact_sha}],
                'SBOM binary digest mismatch')


def binary_relationship(a, e, source, artifact_sha, ci_identity, now, days, hashes):
    require(a.build_provenance is not None, 'binary build provenance required')
    raw = raw_file(a.build_provenance)
    build = json_obj(raw)
    variant = e['build_variant']
    require(type(build.get('schema_version')) is int and build['schema_version'] == 2 and
            build.get('source_manifest_sha256') == build.get('source_manifest_after_sha256') == source and
            build.get('build_variant') == variant and build.get('artifact_type') == e['artifact_type'] and
            build.get('version') == e['release'] and build.get('commit') == ci_identity[0] and
            build.get('go_version') == PINNED_GO[2:] and build.get('hsm_pkcs11_enabled') is False,
            'binary build identity mismatch')
    require(fresh(build.get('started_at'), now, days) <= fresh(build.get('finished_at'), now, days),
            'binary build time mismatch')
    binaries = build.get('binaries')
    require(isinstance(binaries, list) and len(binaries) == 3 and
            {x.get('name') for x in binaries} == {'waf-proxy', 'wafctl', 'waf-tlsfront'},
            'binary build inventory mismatch')
    # Only waf-proxy is the artifact under this admission contract. Companion
    # binaries and package payloads require separate qualification/authority.
    main = next(x for x in binaries if x['name'] == 'waf-proxy')
    require(main.get('sha256') == artifact_sha and type(main.get('size')) is int and
            main['size'] == a.artifact.stat().st_size, 'build binary digest mismatch')
    metadata = trusted_command(['go', 'version', '-m', a.artifact.resolve()])
    lines = metadata.splitlines()
    require(lines and lines[0].rsplit(': ', 1)[-1] == PINNED_GO, 'binary Go version mismatch')
    require('\tpath\twaf-proxy' in lines, 'binary main package mismatch')
    _, _, deps = parse_go_mod(a.root / 'go.mod')
    declared = {(d['module'], d['version']) for d in deps}
    linked = set()
    for line in lines[1:]:
        require(not line.startswith('\t=>\t'), 'binary module replacement unsupported')
        if line.startswith('\tdep\t'):
            fields = line.split('\t')
            require(len(fields) >= 4 and (fields[2], fields[3]) in declared, 'binary dependency differs from go.mod')
            linked.add((fields[2], fields[3]))
    require(any(name == 'github.com/corazawaf/coraza/v3' for name, _ in linked), 'Coraza build module missing')
    settings = {}
    for line in lines[1:]:
        if line.startswith('\tbuild\t'):
            k, v = line.split('\t', 2)[2].split('=', 1)
            require(k not in settings, 'duplicate build setting')
            settings[k] = v
    native = variant == 'native-vectorscan'
    require(settings.get('CGO_ENABLED') == ('1' if native else '0') and
            settings.get('-tags', '') == ('vectorscan' if native else ''), 'binary build settings mismatch')
    require(settings.get('GOOS') == 'linux', 'unsupported binary operating system')
    hashes['build/BUILD_PROVENANCE.json'] = digest(raw)
    # The first line includes the local filename; bind metadata, not the
    # operator's choice of snapshot path.
    hashes['build/go-version-m'] = digest(('\n'.join([PINNED_GO, *lines[1:]]) + '\n').encode())
    return {'kind': 'BUILD_PROVENANCE_AND_STATIC_METADATA', 'goos': settings['GOOS'],
            'goarch': text(settings.get('GOARCH'), 32), 'binary_sha256': artifact_sha}


def elf_requirements(path):
    # readelf parses bytes; ldd and the candidate executable are never invoked.
    bounded_file(path, MAX_FILE)
    with path.open('rb') as f:
        require(f.read(4) == b'\x7fELF', 'non-ELF component')
    dynamic = trusted_command(['readelf', '-dW', path.resolve()])
    headers = trusted_command(['readelf', '-lW', path.resolve()])
    names = re.findall(r'\(NEEDED\).*?\[([^\]\n]+)\]', dynamic)
    require(len(names) == len(re.findall(r'\(NEEDED\)', dynamic)), 'unparsed ELF dependency')
    interp = re.findall(r'\[Requesting program interpreter: ([^\]\n]+)\]', headers)
    require(len(interp) <= 1 and len(interp) == headers.count('Requesting program interpreter:'),
            'unparsed ELF interpreter')
    if interp:
        require(interp[0].startswith('/'), 'invalid ELF interpreter')
        names.append(Path(interp[0]).name)
    require(all(re.fullmatch(r'[A-Za-z0-9_.+-]{1,128}', n) and n not in ('.', '..') for n in names),
            'unsupported ELF dependency name')
    return set(names)


def native_dependency_evidence(a, e, source, artifact_sha, ci_identity, now, days, hashes):
    required = elf_requirements(a.artifact)
    if e['build_variant'] == 'portable-coraza':
        require(not required and a.native_evidence_dir is None, 'portable binary has native dependencies')
        return {'status': 'NO_ELF_DYNAMIC_DEPENDENCIES_OBSERVED'}
    require(a.native_evidence_dir is not None and
            any(re.fullmatch(r'libhs\.so(?:\.[0-9]+)*', n) for n in required),
            'native libhs dependency missing')
    root = a.native_evidence_dir
    require(root.is_dir() and not root.is_symlink(), 'invalid native evidence root')
    raw = raw_file(root / 'NATIVE_DEPENDENCY_REVIEW.json')
    rec = json_obj(raw)
    exact(rec, ('schema_version', 'source_manifest_sha256', 'artifact_sha256', 'build_variant',
                'commit', 'run_id', 'run_attempt', 'executed_at', 'status', 'exit_code',
                'scanner', 'scanner_version', 'report_sha256', 'review_ref', 'components'))
    require(type(rec['schema_version']) is int and rec['schema_version'] == 1 and
            rec['source_manifest_sha256'] == source and rec['artifact_sha256'] == artifact_sha and
            rec['build_variant'] == e['build_variant'] and
            tuple(rec[k] for k in ('commit', 'run_id', 'run_attempt')) == ci_identity and
            rec['status'] == 'REVIEWED_NO_BLOCKING_FINDINGS' and
            type(rec['exit_code']) is int and rec['exit_code'] == 0, 'native review not passed')
    fresh(rec['executed_at'], now, days)
    for k in ('scanner', 'scanner_version', 'review_ref'):
        text(rec[k])
    # Separate tagged Go source scan; the portable scan is not evidence for
    # build-tag-specific code. The native library scanner remains independent.
    go_raw = raw_file(root / 'native-govulncheck.json')
    go_scan = json_obj(go_raw)
    native_go_findings = validate_go_scan(go_scan, source, ci_identity, now, days, '1', 'vectorscan')
    hashes['native/native-govulncheck.json'] = digest(go_raw)
    report = raw_file(root / 'native-scan.log')
    require(report.strip() and digest(report) == rec['report_sha256'], 'native scan report mismatch')
    components = rec['components']
    require(isinstance(components, list) and 1 <= len(components) <= 128, 'invalid native inventory')
    inventory = {}
    for item in components:
        exact(item, ('name', 'package', 'version', 'sha256', 'scan_disposition'))
        name = item['name']
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.+-]{1,128}', name) and
                name not in ('.', '..') and name not in inventory, 'invalid native component name')
        text(item['package']); text(item['version'])
        require(item['scan_disposition'] == 'REVIEWED_NO_BLOCKING_FINDINGS' and is_digest(item['sha256']),
                'native component not reviewed')
        inventory[name] = item
    libs = root / 'libraries'
    require(libs.is_dir() and not libs.is_symlink() and
            {p.name for p in libs.iterdir()} == set(inventory), 'native snapshot inventory mismatch')
    # Traverse the bounded supplied ELF dependency closure. No host loader
    # resolution is claimed, and no runtime/dlopen dependency is inferred.
    visited = set()
    total_bytes = 0
    while required - visited:
        name = min(required - visited)
        require(name in inventory, 'uncovered native ELF dependency')
        lib = libs / name
        total_bytes += bounded_file(lib, MAX_FILE).st_size
        require(total_bytes <= MAX_FILE, 'native snapshot size limit')
        require(file_digest(lib) == inventory[name]['sha256'], 'native component digest mismatch')
        required.update(elf_requirements(lib))
        visited.add(name)
        require(len(required) <= 128, 'native dependency limit')
    require(visited == set(inventory), 'unexpected native component')
    hashes['native/NATIVE_DEPENDENCY_REVIEW.json'] = digest(raw)
    hashes['native/native-scan.log'] = digest(report)
    for name in sorted(visited):
        require(file_digest(libs / name) == inventory[name]['sha256'], 'native component changed')
        hashes['native/libraries/' + name] = inventory[name]['sha256']
    return {'status': 'REVIEWED_SUPPLIED_ELF_CLOSURE', 'component_count': len(visited),
            'runtime_resolution_verified': False, 'go_vulnerability_findings': native_go_findings,
            'go_scan_executed_at': go_scan['executed_at']}


def validate_go_scan(scan, source, ci_identity, now, days, cgo, tags):
    require(scan.get('schema_version') == 1 and scan.get('evidence_type') == scan.get('tool') == 'govulncheck' and scan.get('status') == 'PASS' and type(scan.get('exit_code')) is int and scan['exit_code'] == 0, 'scan non-pass')
    require(scan.get('source_manifest_sha256') == scan.get('source_manifest_after_sha256') == source and scan.get('go_version') == PINNED_GO and scan.get('scan_scope') == './...' and scan.get('cgo_enabled') == cgo and scan.get('build_tags', '') == tags, 'scan source/scope mismatch')
    require(tuple(scan.get(k) for k in ('commit', 'run_id', 'run_attempt')) == ci_identity, 'scan CI run mismatch')
    fresh(scan.get('executed_at'), now, days)
    require(scan.get('tool_version') not in ('', 'unknown', 'NOT_AVAILABLE', None), 'scanner version missing')
    output = scan.get('output')
    require(isinstance(output, str) and output.strip() and digest(output.encode()) == scan.get('result_digest'), 'scan raw output mismatch')
    findings = summarize(output)
    require(not findings['symbol_findings'], 'reported vulnerable symbol')
    return findings



def crs_changes(previous, current):
    """Exact content delta; no rule evaluation or enforcement claim."""
    delta = []
    for name in sorted(set(previous) | set(current)):
        before, after = previous.get(name), current.get(name)
        if before != after:
            delta.append({'path': name, 'before_sha256': before, 'after_sha256': after})
    return {'added': sum(x['before_sha256'] is None for x in delta),
            'removed': sum(x['after_sha256'] is None for x in delta),
            'modified': sum(x['before_sha256'] is not None and x['after_sha256'] is not None for x in delta),
            'delta_sha256': digest(json.dumps(delta, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode())}


def validate_risk_review(raw, source, artifact, ci_identity, scans, review_ref, now, days):
    """Require individual, time-bounded dispositions of every reported non-symbol OSV ID.

    These are human attestations bound by the signed packet, not a proof of
    reachability. Missing scans and symbol findings are never waivable here.
    """
    r = json_obj(raw)
    exact(r, ('schema_version', 'source_manifest_sha256', 'artifact_sha256', 'ci_identity',
              'review_ref', 'reviewed_at', 'scan_sha256', 'findings'))
    require(type(r['schema_version']) is int and r['schema_version'] == 1 and
            r['source_manifest_sha256'] == source and r['artifact_sha256'] == artifact and
            r['ci_identity'] == list(ci_identity) and r['review_ref'] == review_ref,
            'risk review identity mismatch')
    reviewed = fresh(r['reviewed_at'], now, days)
    require(r['scan_sha256'] == {name: scan['sha256'] for name, scan in scans.items()},
            'risk review scan binding mismatch')
    expected = set()
    for name, scan in scans.items():
        require(not scan['findings']['symbol_findings'] and
                timestamp(scan['executed_at']) <= reviewed, 'risk review precedes scan or symbol finding')
        expected.update((name, ident) for ident in scan['findings']['module_or_package_findings'])
    entries = r['findings']
    require(isinstance(entries, list) and len(entries) <= 10000, 'invalid risk review inventory')
    seen = set()
    for item in entries:
        exact(item, ('scan_variant', 'osv', 'disposition', 'reason', 'approval_ref', 'valid_until'))
        pair = (text(item['scan_variant'], 64), text(item['osv'], 128))
        require(pair in expected and pair not in seen, 'unexpected or duplicate risk disposition')
        seen.add(pair)
        require(item['disposition'] in ('REVIEWED_NOT_REACHABLE', 'APPROVED_BOUNDED_RISK'),
                'unresolved risk disposition')
        text(item['reason'], 2048); text(item['approval_ref'])
        until = timestamp(item['valid_until'])
        require(reviewed <= now < until <= reviewed + dt.timedelta(days=days), 'risk disposition expired or unbounded')
    require(seen == expected, 'missing risk disposition')
    return {'reviewed_finding_count': len(seen), 'review_sha256': digest(raw),
            'reachability_independently_proven': False}


def validate_crs_review(raw, report, source, artifact, ci_identity, previous, current,
                        previous_pin, review_ref, now, days):
    r = json_obj(raw)
    exact(r, ('schema_version', 'source_manifest_sha256', 'artifact_sha256', 'ci_identity',
              'review_ref', 'previous_crs_sha256', 'current_crs_sha256', 'delta',
              'scanner', 'scanner_version', 'scanned_at', 'reviewed_at', 'status',
              'exit_code', 'report_sha256'))
    old, new = crs_inventory_digest(previous), crs_inventory_digest(current)
    delta = crs_changes(previous, current)
    require(type(r['schema_version']) is int and r['schema_version'] == 1 and
            r['source_manifest_sha256'] == source and r['artifact_sha256'] == artifact and
            r['ci_identity'] == list(ci_identity) and r['review_ref'] == review_ref and
            is_digest(previous_pin) and r['previous_crs_sha256'] == old == previous_pin and
            r['current_crs_sha256'] == new and r['delta'] == delta, 'CRS review identity mismatch')
    require(fresh(r['scanned_at'], now, days) <= fresh(r['reviewed_at'], now, days), 'CRS review precedes scan')
    text(r['scanner']); text(r['scanner_version'])
    require(r['status'] == 'REVIEWED_NO_BLOCKING_FINDINGS' and type(r['exit_code']) is int and
            r['exit_code'] == 0 and report.strip() and r['report_sha256'] == digest(report),
            'CRS scan missing or not reviewed')
    return {'previous_crs_sha256': old, 'current_crs_sha256': new, 'delta': delta,
            'review_sha256': digest(raw), 'report_sha256': digest(report),
            'rule_behavior_verified': False}


def collect(a, now, days, review):
    manifest = manifest_text(a.root).encode()
    source = digest(manifest)
    blobs = {n: raw_file(a.evidence_dir / n) for n in EVIDENCE}
    require(blobs['SOURCE_MANIFEST.sha256'] == manifest, 'source manifest mismatch')
    e = json_obj(blobs['RELEASE_EVIDENCE.json']); p = json_obj(blobs['PROVENANCE.json'])
    s = json_obj(blobs['sbom.spdx.json']); c = json_obj(blobs['sbom.cyclonedx.json'])
    require(e.get('schema_version') == 2 and p.get('schema_version') == 1, 'unsupported evidence schema')
    require(e.get('source_manifest_sha256') == p.get('source_manifest_sha256') == source, 'provenance source mismatch')
    variant = e.get('build_variant'); kind = e.get('artifact_type')
    require((variant, kind) in {('source', 'SOURCE_ARCHIVE'), ('portable-coraza', 'PORTABLE_BINARY'), ('native-vectorscan', 'NATIVE_BINARY')}, 'invalid artifact kind')
    require(p.get('build_variant') == variant and p.get('artifact_type') == kind, 'provenance artifact mismatch')
    for key, name in [('release_evidence_sha256', 'RELEASE_EVIDENCE.json'), ('spdx_sha256', 'sbom.spdx.json'), ('cyclonedx_sha256', 'sbom.cyclonedx.json')]:
        require(p.get(key) == digest(blobs[name]), 'provenance digest mismatch')
    require(s.get('spdxVersion') == 'SPDX-2.3' and isinstance(s.get('packages'), list) and s['packages'] and c.get('bomFormat') == 'CycloneDX' and c.get('specVersion') == '1.5' and isinstance(c.get('components'), list), 'invalid SBOM shape')
    artifact_sha = file_digest(a.artifact)
    verify_module_sboms(a.root, s, c, artifact_sha if variant != 'source' else None)
    if variant != 'source':
        require(e.get('artifact', {}).get('sha256') == artifact_sha and e['artifact'].get('size') == a.artifact.stat().st_size, 'binary identity mismatch')
        require(e.get('versions', {}).get('go_runtime', {}).get('version', '').split()[2:3] == [PINNED_GO], 'binary evidence toolchain mismatch')
    if variant == 'native-vectorscan':
        require(e.get('native_vectorscan_provenance') == {'required': True, 'status': 'DETECTED'}, 'missing native provenance')
    current_crs = crs_inventory(a.crs)
    crs_sha, count = crs_inventory_digest(current_crs), len(current_crs)
    crs = e.get('versions', {}).get('crs', {})
    require(crs.get('status') == 'HASHED' and crs.get('sha256_tree') == crs_sha and crs.get('file_count') == count, 'CRS evidence mismatch')
    hashes = {'release/' + k: digest(v) for k, v in blobs.items()}
    ci_identity = None
    for check, (command, cgo) in CHECKS.items():
        rec_raw = raw_file(a.ci_dir / (check + '.json'))
        rec = json_obj(rec_raw)
        require(rec.get('schema_version') == 1 and rec.get('check') == check and rec.get('command') == command and rec.get('cgo_enabled') == cgo and rec.get('go_version') == PINNED_GO, 'CI check contract mismatch')
        require(rec.get('status') == 'PASS' and type(rec.get('exit_code')) is int and rec['exit_code'] == 0 and rec.get('source_manifest_sha256') == rec.get('source_manifest_after_sha256') == source, 'CI check not passed on exact source')
        require(fresh(rec.get('started_at'), now, days) <= fresh(rec.get('finished_at'), now, days), 'CI clock mismatch')
        ident = tuple(rec.get(k) for k in ('commit', 'run_id', 'run_attempt'))
        require(all(isinstance(v, str) for v in ident) and re.fullmatch(r'[0-9a-f]{40}', ident[0]) and all(re.fullmatch(r'[1-9][0-9]{0,19}', v) for v in ident[1:]), 'invalid CI run identity')
        if ci_identity is None:
            ci_identity = ident
        require(ident == ci_identity, 'mixed CI runs')
        log_sha = file_digest(a.ci_dir / (check + '.log'))
        require(rec.get('log_sha256') == log_sha, 'CI raw log mismatch')
        hashes['ci/' + check + '.json'] = digest(rec_raw)
        hashes['ci/' + check + '.log'] = log_sha
    # A missing, failed, blocked, stale or unbound scan can NEVER be overridden.
    scan_raw = raw_file(a.scan)
    scan = json_obj(scan_raw)
    require(e.get('govulncheck') == scan, 'embedded/external scan mismatch')
    findings = validate_go_scan(scan, source, ci_identity, now, days, '0', '')
    hashes['scan/govulncheck.json'] = digest(scan_raw)
    if variant == 'source':
        require(a.build_provenance is None and a.native_evidence_dir is None, 'unexpected binary evidence')
        relationship = verify_source_archive(a.root, a.artifact, blobs)
        native = {'status': 'NOT_APPLICABLE_SOURCE_ARCHIVE'}
    else:
        relationship = binary_relationship(a, e, source, artifact_sha, ci_identity, now, days, hashes)
        native = native_dependency_evidence(a, e, source, artifact_sha, ci_identity, now, days, hashes)
    scans = {'portable': {'sha256': digest(scan_raw), 'findings': findings,
                           'executed_at': scan['executed_at']}}
    if variant == 'native-vectorscan':
        scans['native-vectorscan'] = {'sha256': hashes['native/native-govulncheck.json'],
                                      'findings': native['go_vulnerability_findings'],
                                      'executed_at': native['go_scan_executed_at']}
    require(a.review_evidence_dir.is_dir() and not a.review_evidence_dir.is_symlink(), 'invalid review evidence directory')
    risk_raw = raw_file(a.review_evidence_dir / 'RISK_REVIEW.json')
    crs_raw = raw_file(a.review_evidence_dir / 'CRS_REVIEW.json')
    crs_report = raw_file(a.review_evidence_dir / 'crs-scan.log')
    previous_crs = crs_inventory(a.previous_crs)
    risk_review = validate_risk_review(risk_raw, source, artifact_sha, ci_identity, scans,
                                      review['risk_review_ref'], now, days)
    crs_review = validate_crs_review(crs_raw, crs_report, source, artifact_sha, ci_identity,
                                    previous_crs, current_crs, review['previous_crs_sha256'],
                                    review['crs_review_ref'], now, days)
    for name, raw in (('RISK_REVIEW.json', risk_raw), ('CRS_REVIEW.json', crs_raw), ('crs-scan.log', crs_report)):
        require(raw_file(a.review_evidence_dir / name) == raw, 'review evidence changed')
        hashes['review/' + name] = digest(raw)
    require(crs_inventory(a.crs) == current_crs and crs_inventory(a.previous_crs) == previous_crs,
            'CRS snapshot changed')
    require(file_digest(a.artifact) == artifact_sha, 'artifact changed during verification')
    require(all(raw_file(a.evidence_dir / n) == raw for n, raw in blobs.items()), 'release evidence changed')
    # No action follows verification; consumer must reverify the exact snapshot.
    require(manifest_text(a.root).encode() == manifest, 'source changed during verification')
    return {'release': text(e.get('release')), 'artifact_type': kind, 'build_variant': variant,
            'artifact_sha256': artifact_sha, 'source_manifest_sha256': source,
            'crs_sha256': crs_sha, 'risk_review': risk_review, 'crs_review': crs_review, 'artifact_relationship': relationship, 'native_dependencies': native, 'ci_identity': list(ci_identity), 'vulnerability_findings': findings, 'evidence_sha256': hashes}


def verify_signature(raw, signature, key):
    exe = shutil.which('minisign')
    require(exe is not None, 'trusted local minisign unavailable')
    with tempfile.TemporaryDirectory(prefix='waf-release-review-') as d:
        p = Path(d); (p / 'packet').write_bytes(raw); (p / 'packet.minisig').write_bytes(signature)
        cp = subprocess.run([exe, '-Vm', str(p / 'packet'), '-x', str(p / 'packet.minisig'), '-P', key],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
        require(cp.returncode == 0, 'review packet signature invalid')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=('prepare', 'verify'))
    for name in ('root', 'evidence-dir', 'ci-dir', 'scan', 'crs', 'artifact', 'policy', 'review-evidence-dir', 'previous-crs'):
        ap.add_argument('--' + name, type=Path, required=True)
    ap.add_argument('--build-provenance', type=Path)
    ap.add_argument('--native-evidence-dir', type=Path)
    ap.add_argument('--policy-sha256', required=True)
    ap.add_argument('--signer', required=True)
    ap.add_argument('--risk-review-ref'); ap.add_argument('--crs-review-ref'); ap.add_argument('--artifact-review-ref')
    ap.add_argument('--previous-crs-sha256')
    ap.add_argument('--packet', type=Path); ap.add_argument('--signature', type=Path)
    a = ap.parse_args()
    try:
        now = dt.datetime.now(dt.timezone.utc)
        policy, (key, key_start, key_end) = load_policy(raw_file(a.policy, 65536), a.policy_sha256, a.signer, now)
        days = policy['max_evidence_age_days']
        if a.action == 'verify':
            require(a.packet and a.signature and not any((a.risk_review_ref, a.crs_review_ref, a.artifact_review_ref, a.previous_crs_sha256)), 'verify requires signed packet only')
            raw = raw_file(a.packet, 131072)
            verify_signature(raw, raw_file(a.signature, 16384), key)
            packet = json_obj(raw)
        else:
            require(not a.packet and not a.signature, 'prepare emits unsigned packet only')
            packet = {'schema_version': 3, 'policy_sha256': a.policy_sha256, 'policy_revision': policy['revision'], 'signer': a.signer,
                      'created_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'), 'risk_review_ref': a.risk_review_ref,
                      'crs_review_ref': a.crs_review_ref, 'artifact_review_ref': a.artifact_review_ref,
                      'previous_crs_sha256': a.previous_crs_sha256, 'decision': 'REVIEWED_NO_BLOCKING_FINDINGS',
                      'identity': None}
            packet['identity'] = collect(a, now, days, packet)
        exact(packet, ('schema_version', 'policy_sha256', 'policy_revision', 'signer', 'created_at', 'risk_review_ref', 'crs_review_ref', 'artifact_review_ref', 'previous_crs_sha256', 'decision', 'identity'))
        require(type(packet['schema_version']) is int and packet['schema_version'] == 3 and packet['policy_sha256'] == a.policy_sha256 and packet['policy_revision'] == policy['revision'] and packet['signer'] == a.signer, 'packet trust policy mismatch')
        require(key_start <= fresh(packet['created_at'], now, days) < key_end and timestamp(policy['valid_from']) <= timestamp(packet['created_at']), 'packet outside trust window')
        for field in ('risk_review_ref', 'crs_review_ref', 'artifact_review_ref'):
            text(packet[field])
        require(is_digest(packet['previous_crs_sha256']) and packet['decision'] == 'REVIEWED_NO_BLOCKING_FINDINGS', 'explicit review decision required')
        if a.action == 'verify':
            require(packet['identity'] == collect(a, now, days, packet), 'signed evidence identity mismatch')
            print('EVIDENCE_SIGNATURE_VERIFIED_NOT_RELEASE_APPROVAL')
        else:
            print(json.dumps(packet, sort_keys=True, indent=2))
        return 0
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, AttributeError, IndexError, RecursionError, zipfile.BadZipFile):
        # Never echo untrusted evidence, paths or credentials into diagnostics.
        print('EVIDENCE_REFUSED: missing, invalid, stale, non-pass or untrusted evidence', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
