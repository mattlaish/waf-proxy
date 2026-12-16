#!/usr/bin/env python3
"""Receiver-side source tool. No private key or ZIP is sent to the WAF."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import os
import json
import zipfile

# Reuse the R14 actual ZIP verifier and R26 checked Ed25519 operation.
from verify_preservation_export import LIMIT, verify_bytes
from waf_offline_maintenance import (external_bytes, external_canonical, external_sign,
    external_publish, exact_digest, require)


def issue(bundle, pin, preparation_id, preparation_sha, receiver, key_pin, challenge, key, output):
    require(all(exact_digest(x) for x in (pin, preparation_sha, key_pin, challenge)) and challenge != '0'*64,
            'independent case digests required')
    require(re.fullmatch(r'[0-9a-f]{32}', preparation_id) is not None and
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', receiver) is not None, 'invalid case identity')
    def subject():
        return verify_bytes(external_bytes(bundle, LIMIT+8192), pin)
    v=subject()
    body=dict(schema='waf.external-preservation-receipt.v1', assertion='receiver_verified_exact_masked_zip',
        activation='not_approved', restore_admission='not_established', retention_persistence='not_established',
        bundle_sha256=pin, challenge=challenge, head=v['head'], issued_at=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        payload_sha256=v['payload_sha256'], preparation_event_id=preparation_id, preparation_sha256=preparation_sha,
        receiver_id=receiver, receiver_key_sha256=key_pin, rows=v['rows'], segment=v['segment'], source_sha256=v['source_sha256'])
    sig=external_sign(body,key,key_pin)
    require(subject()==v,'receiver ZIP changed during signing')
    raw=external_canonical(dict(body=body,signature=sig.hex()))
    external_publish(output,raw)
    return {'status':'EXTERNAL_MASKED_ZIP_ASSERTION_ISSUED','retention_persistence':'not_established','activation':'not_approved'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('bundle',type=Path)
    for k in ('sha256','preparation-event-id','preparation-sha256','receiver-id','receiver-key-sha256','challenge'):
        p.add_argument('--'+k,required=True)
    p.add_argument('--receiver-private-key',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args();os.umask(0o077)
    try:
        print(json.dumps(issue(a.bundle,a.sha256,a.preparation_event_id,a.preparation_sha256,a.receiver_id,a.receiver_key_sha256,a.challenge,a.receiver_private_key,a.receipt),sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,zipfile.BadZipFile) as e:
        print('FAIL: '+type(e).__name__,file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
