#!/usr/bin/env python3
"""Capture exact-source evidence for the existing CI checks, not approval."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from source_manifest import manifest_digest, sha256_file

PINNED_GO = 'go1.26.12'
CHECKS = {
    'tidy': (['go', 'mod', 'tidy', '-diff'], '0'),
    'build': (['go', 'build', './...'], '0'),
    'vet': (['go', 'vet', './...'], '0'),
    'test': (['go', 'test', './...'], '0'),
    'race': (['go', 'test', '-race', './...'], '1'),
    'real-coraza': (['go', 'test', '-tags', 'realcoraza', '-run', 'TestRealCoraza', './...'], '1'),
}


def utc_now():
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('check', choices=CHECKS)
    a = ap.parse_args()
    root, out = a.root.resolve(), a.out.resolve()
    if out == root or root in out.parents:
        ap.error('CI evidence must remain outside source')
    commit, run, attempt = (os.environ.get(k, '') for k in ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or not all(re.fullmatch(r'[1-9][0-9]{0,19}', v) for v in (run, attempt)):
        ap.error('exact CI identity required')
    out.mkdir(parents=True, exist_ok=True)
    log, record = out / (a.check + '.log'), out / (a.check + '.json')
    if log.exists() or record.exists():
        ap.error('refusing overwrite of CI evidence')
    command, cgo = CHECKS[a.check]
    env = dict(os.environ, GOTOOLCHAIN='local', CGO_ENABLED=cgo)
    before = manifest_digest(root)
    started = utc_now()
    go_version = 'UNAVAILABLE'
    rc = 125
    with log.open('xb') as f:
        try:
            v = subprocess.run(['go', 'version'], cwd=root, env=env, capture_output=True, text=True, timeout=15, check=True)
            go_version = v.stdout.split()[2]
            if go_version != PINNED_GO:
                f.write(b'Pinned Go toolchain mismatch; check not executed\n')
            else:
                rc = subprocess.run(command, cwd=root, env=env, stdout=f, stderr=subprocess.STDOUT, check=False).returncode
        except (OSError, subprocess.SubprocessError, IndexError):
            f.write(b'CI prerequisite or execution unavailable\n')
    after = manifest_digest(root)
    obj = {'schema_version': 1, 'check': a.check, 'command': command, 'cgo_enabled': cgo,
           'go_version': go_version, 'commit': commit, 'run_id': run, 'run_attempt': attempt,
           'started_at': started, 'finished_at': utc_now(), 'source_manifest_sha256': before,
           'source_manifest_after_sha256': after, 'exit_code': rc, 'log_sha256': sha256_file(log),
           'status': 'PASS' if rc == 0 and before == after and go_version == PINNED_GO else 'NON_PASS'}
    with record.open('x', encoding='utf-8') as f:
        json.dump(obj, f, indent=2, sort_keys=True); f.write('\n')
    # Keep raw CI output in the uploaded log. Stream it without executing it.
    with log.open('rb') as f:
        import sys
        while chunk := f.read(65536):
            sys.stdout.buffer.write(chunk)
    return 0 if obj['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
