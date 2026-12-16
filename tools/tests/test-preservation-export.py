#!/usr/bin/env python3
"""Use a synthetic ZIP produced by the real R14 shipping route."""
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
source = pathlib.Path(sys.argv[1])
expected = source.with_suffix('.sha256').read_text().strip()
verify = root / 'verify_preservation_export.py'

def run(p, digest, expected_code):
    r = subprocess.run([sys.executable, str(verify), str(p), '--sha256', digest], capture_output=True, text=True)
    assert r.returncode == expected_code, (r.returncode, r.stdout, r.stderr)
    print(r.stdout.strip() or r.stderr.strip())

run(source, expected, 0)
with tempfile.TemporaryDirectory() as td:
    p = pathlib.Path(td) / 'bad.zip'
    original = source.read_bytes()
    p.write_bytes(original + b'x')
    run(p, expected, 1)
    with zipfile.ZipFile(io.BytesIO(original)) as z:
        files = {n: z.read(n) for n in z.namelist()}
    def pack(items):
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_STORED) as z:
            for n, b in items:
                z.writestr(n, b)
        return hashlib.sha256(p.read_bytes()).hexdigest()
    run(p, pack(list(files.items()) + [('unexpected', b'x')]), 1)
    corrupt = dict(files)
    corrupt['records.jsonl'] += b'{}\n'
    run(p, pack(corrupt.items()), 1)
    # Recomputed internal hashes do not make an unmasked projection valid.
    row = json.loads(files['records.jsonl'].splitlines()[0]); row['event']['client_ip'] = '192.0.2.1'
    payload = (json.dumps(row) + '\n').encode()
    m = json.loads(files['manifest.json']);m['payload_bytes'] = len(payload);m['payload_sha256'] = hashlib.sha256(payload).hexdigest()
    manifest = (json.dumps(m) + '\n').encode()
    checks = f"{hashlib.sha256(manifest).hexdigest()}  manifest.json\n{m['payload_sha256']}  records.jsonl\n".encode()
    run(p, pack([('manifest.json', manifest), ('records.jsonl', payload), ('SHA256SUMS.txt', checks)]), 1)
print('PASS: 5 preservation verifier cases')
