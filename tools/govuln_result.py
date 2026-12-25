#!/usr/bin/env python3
"""Conservative interpretation of govulncheck's source/symbol JSON stream.

A module/package finding is not proof of unreachability; a reviewer must
assess it. Any reported vulnerable symbol or malformed stream blocks.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path


def unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError('duplicate JSON key')
        obj[k] = v
    return obj


def summarize(raw):
    if not isinstance(raw, str) or len(raw.encode()) > 32 * 1024 * 1024:
        raise ValueError('invalid scan output size')
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    whitespace = re.compile(r'\s*')
    pos, config, messages = 0, None, 0
    called, other = set(), set()
    while pos < len(raw):
        m = whitespace.match(raw, pos); pos = m.end()
        if pos == len(raw):
            break
        obj, pos = decoder.raw_decode(raw, pos)
        messages += 1
        if messages > 100000 or not isinstance(obj, dict) or len(obj) != 1:
            raise ValueError('invalid scan message')
        tag, body = next(iter(obj.items()))
        if not isinstance(body, dict):
            raise ValueError('invalid scan body')
        if tag == 'config':
            if config is not None or messages != 1:
                raise ValueError('unexpected scan configuration')
            config = body
            if body.get('scanner_name') != 'govulncheck' or body.get('scan_level') != 'symbol' or body.get('scan_mode') != 'source' or body.get('go_version') != 'go1.26.12':
                raise ValueError('unsupported scanner configuration')
        elif config is None:
            raise ValueError('missing scan configuration')
        elif tag == 'finding':
            ident, trace = body.get('osv'), body.get('trace')
            if not isinstance(ident, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', ident) or not isinstance(trace, list) or not trace:
                raise ValueError('invalid finding')
            if any(not isinstance(f, dict) or not isinstance(f.get('module'), str) or not f['module'] or not isinstance(f.get('function', ''), str) for f in trace):
                raise ValueError('invalid finding trace')
            if any(f.get('function') for f in trace):
                called.add(ident)
            else:
                other.add(ident)
        elif tag not in ('progress', 'osv', 'sbom', 'SBOM'):  # govulncheck v1.9.0 emits SBOM
            raise ValueError('unsupported scan message')
    if config is None:
        raise ValueError('missing scan configuration')
    return {'symbol_findings': sorted(called), 'module_or_package_findings': sorted(other - called)}


def main():
    if len(sys.argv) != 2:
        return 2
    try:
        p = Path(sys.argv[1])
        if p.stat().st_size > 32 * 1024 * 1024:
            return 2
        summary = summarize(p.read_text(encoding='utf-8'))
        print(json.dumps(summary, sort_keys=True))
        return 1 if summary['symbol_findings'] else 0
    except (ValueError, OSError, RecursionError):
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
