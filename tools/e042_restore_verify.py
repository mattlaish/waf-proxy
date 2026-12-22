#!/usr/bin/env python3
"""E04.2 offline restore verification.

A restore drill is not proven by /healthz answering. Before the drill take a
snapshot of a fenced (stopped) node's managed state; after the offline
restore, compare the restored tree against it. Configuration, policy and
rules, keys and secrets, persisted data and the installed programs must come
back byte-for-byte with the same mode and ownership. Only log files may be new.

The inventory is the E07.2 offline maintenance tool's own inventory (same
roots, same symlink, hard-link and mount refusals), so both drills look at the
same state. The report names paths and differing attributes only: it never
prints file contents or key digests.
"""
import argparse
import datetime
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import waf_offline_maintenance as maint  # noqa: E402

FORMAT_SNAPSHOT = 'waf-e042-restore-snapshot-v1'
FORMAT_REPORT = 'waf-e042-restore-report-v1'
COMPARED = ('kind', 'mode', 'uid', 'gid', 'size', 'sha256')
CATEGORIES = ('keys', 'config', 'policy', 'data', 'program', 'logs')
REQUIRED_EXACT = ('keys', 'config', 'policy', 'data', 'program')
LIST_LIMIT = 200


def category(rel):
    name = rel.rsplit('/', 1)[-1]
    if rel.startswith('var/log/waf'):
        return 'logs'
    if rel.startswith('etc/waf/certs') or name.endswith(('.key', '.pem')) or name == 'waf-proxy.env' or name.endswith('.key.json'):
        return 'keys'
    if rel.startswith(('etc/waf/crs', 'etc/waf/rules')) or name in ('coraza.conf',) or (rel.startswith('var/lib/waf-proxy/') and name.startswith('api-')):
        return 'policy'
    if rel.startswith('etc/waf') or rel.startswith(('etc/systemd/', 'usr/lib/systemd/')):
        return 'config'
    if rel.startswith('var/lib/waf-proxy'):
        return 'data'
    return 'program'


def snapshot(root):
    entries = maint.inventory(Path(root))
    for rel in maint.REQUIRED:
        maint.require(rel in entries, 'required state directory missing: ' + rel)
    return {'format': FORMAT_SNAPSHOT, 'taken_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'entries': {rel: {k: row[k] for k in COMPARED if k in row} for rel, row in entries.items()}}


def compare(before, root):
    maint.require(before.get('format') == FORMAT_SNAPSHOT, 'not an E04.2 restore snapshot')
    after = snapshot(root)['entries']
    old = before['entries']
    result = {c: {'missing': [], 'changed': [], 'added': [], 'unchanged': 0} for c in CATEGORIES}
    for rel, row in old.items():
        bucket = result[category(rel)]
        if rel not in after:
            bucket['missing'].append(rel)
            continue
        diff = [k for k in COMPARED if row.get(k) != after[rel].get(k)]
        if diff:
            bucket['changed'].append({'path': rel, 'attributes': diff})
        else:
            bucket['unchanged'] += 1
    for rel in after:
        if rel not in old:
            result[category(rel)]['added'].append(rel)
    failures = []
    for c in REQUIRED_EXACT:
        b = result[c]
        if b['missing'] or b['changed'] or b['added']:
            failures.append(c)
    for c in ('logs',):
        if result[c]['missing'] or result[c]['changed']:
            failures.append(c)
    counts = {c: {k: (len(v) if isinstance(v, list) else v) for k, v in b.items()} for c, b in result.items()}
    for b in result.values():
        for k in ('missing', 'changed', 'added'):
            b[k] = sorted(b[k], key=lambda x: x if isinstance(x, str) else x['path'])[:LIST_LIMIT]
    return {'format': FORMAT_REPORT, 'compared_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'boundary': 'file-level restore evidence for one node; service behaviour still has to be exercised separately',
            'snapshot_taken_at': before.get('taken_at'), 'counts': counts, 'details': result,
            'verdict': 'RESTORED_EXACT' if not failures else 'NOT_RESTORED', 'failed_categories': failures}


def write_new(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write('\n')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('snapshot', help='record managed state of a fenced node')
    s.add_argument('--root', default='/')
    s.add_argument('--out', required=True)
    c = sub.add_parser('compare', help='verify a restored tree against a snapshot')
    c.add_argument('--before', required=True)
    c.add_argument('--root', default='/')
    c.add_argument('--out', required=True)
    a = p.parse_args(argv)
    try:
        if a.cmd == 'snapshot':
            write_new(a.out, snapshot(a.root))
            print('snapshot written:', a.out)
            return 0
        with open(a.before) as f:
            before = json.load(f)
        report = compare(before, a.root)
        write_new(a.out, report)
        print(report['verdict'], 'failed categories:', ','.join(report['failed_categories']) or 'none')
        return 0 if report['verdict'] == 'RESTORED_EXACT' else 1
    except (ValueError, OSError) as e:
        print('e042_restore_verify:', e, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
