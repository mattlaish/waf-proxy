#!/usr/bin/env python3
"""Compare SHA-256 manifests of HA node-local assets (rules, TLS, issuer trust).

Usage:
  1. Generate on each node:
       python3 tools/ha_node_parity_check.py snapshot --dir /etc/waf --out node-a.json
  2. Compare both nodes:
       python3 tools/ha_node_parity_check.py compare node-a.json node-b.json
"""
import argparse
import hashlib
import json
import pathlib
import sys

DEFAULT_PATTERNS = ("*.crt", "*.key", "*.pem", "rules/*.conf", "coraza.conf")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_snapshot(root: pathlib.Path, patterns=DEFAULT_PATTERNS) -> dict:
    files = {}
    for pat in patterns:
        for p in sorted(root.glob(pat)):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                files[rel] = {"sha256": sha256_file(p), "size": p.stat().st_size}
    return {"version": 1, "files": files}


def compare_snapshots(a: dict, b: dict) -> dict:
    fa, fb = a.get("files", {}), b.get("files", {})
    only_a = sorted(set(fa) - set(fb))
    only_b = sorted(set(fb) - set(fa))
    mismatch = sorted(k for k in set(fa) & set(fb) if fa[k] != fb[k])
    return {
        "ok": not (only_a or only_b or mismatch),
        "only_a": only_a,
        "only_b": only_b,
        "mismatched": mismatch,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="HA node asset parity checker")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("snapshot")
    sp.add_argument("--dir", required=True)
    sp.add_argument("--out", required=True)

    cp = sub.add_parser("compare")
    cp.add_argument("manifest_a")
    cp.add_argument("manifest_b")

    args = ap.parse_args()
    if args.cmd == "snapshot":
        snap = build_snapshot(pathlib.Path(args.dir))
        pathlib.Path(args.out).write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote snapshot ({len(snap['files'])} files) to {args.out}")
        return 0

    a = json.loads(pathlib.Path(args.manifest_a).read_text(encoding="utf-8"))
    b = json.loads(pathlib.Path(args.manifest_b).read_text(encoding="utf-8"))
    diff = compare_snapshots(a, b)
    print(json.dumps(diff, indent=2))
    return 0 if diff["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
