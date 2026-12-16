#!/usr/bin/env python3
"""Offline verification of a masked R14 export; never extracts or uploads files."""
import argparse
import hashlib
import io
import json
import pathlib
import re
import sys
import zipfile

LIMIT = 36 << 20
SCHEMA = "waf.retention.preservation.v1"
HEX = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def integer(n, low, high):
    return type(n) is int and low <= n <= high


def verify(path, expected):
    require(isinstance(expected, str) and HEX.fullmatch(expected), "expected SHA-256 required")
    with pathlib.Path(path).open("rb") as f:
        raw = f.read(LIMIT + 8193)
    return verify_bytes(raw, expected)


def verify_bytes(raw, expected):
    require(isinstance(expected, str) and HEX.fullmatch(expected), "expected SHA-256 required")
    require(len(raw) <= LIMIT + 8192, "oversized ZIP")
    require(sha(raw) == expected, "outer ZIP SHA-256 mismatch")
    limits = {"manifest.json": 4096, "records.jsonl": LIMIT, "SHA256SUMS.txt": 256}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        require(len(infos) == 3 and {i.filename for i in infos} == set(limits), "unexpected or duplicate ZIP entries")
        for i in infos:
            require(not i.is_dir() and i.compress_type == zipfile.ZIP_STORED and not i.flag_bits & 1 and 0 < i.file_size <= limits[i.filename] and i.compress_size == i.file_size, "unsafe ZIP member")
        manifest, payload, checks = (z.read(n) for n in limits)
    require(checks == f"{sha(manifest)}  manifest.json\n{sha(payload)}  records.jsonl\n".encode(), "internal SHA-256 mismatch")
    m = decode(manifest)
    require(isinstance(m, dict) and m.get("schema") == SCHEMA and m.get("coverage") == "local_persistent_security_metadata_only" and m.get("selection") == "active_legal_hold_only_including_outside_search_window" and m.get("masking") == "metadata_without_client_ip_or_actor" and m.get("physical_deletion") == "disabled" and m.get("external_receipt") == "not_verified" and m.get("advisory_only") is True and m.get("custody_state") == "committed", "unexpected export contract")
    require(isinstance(m.get("head"), str) and HEX.fullmatch(m["head"]) and integer(m.get("policy_days"), 7, 3650), "invalid policy metadata")
    s = m.get("segment")
    require(isinstance(s, dict) and integer(s.get("segment"), 0, 3) and type(s.get("sealed")) is bool and integer(s.get("source_bytes"), 1, 32 << 20) and isinstance(s.get("source_sha256"), str) and HEX.fullmatch(s["source_sha256"]), "invalid source descriptor")
    require(all(integer(s.get(k), 0, 50000) for k in ("rows", "held_rows", "age_eligible_unheld_rows", "other_rows")) and s["rows"] == s["held_rows"] + s["age_eligible_unheld_rows"] + s["other_rows"], "invalid segment counts")
    require(m.get("payload_sha256") == sha(payload) and m.get("payload_bytes") == len(payload) and integer(m.get("exported_rows"), 1, 50000) and m["exported_rows"] == s["held_rows"], "invalid payload descriptor")
    require(payload.endswith(b"\n"), "incomplete payload")
    last = count = 0
    allowed = {"kind", "request_id", "incident_id", "correlation_basis", "coraza_observed", "security_block_observed", "transaction_rules_truncated", "occurred_at", "event_id", "site", "method", "http_status", "rule_id", "severity", "action", "durability"}
    for line in io.BytesIO(payload):
        row = decode(line)
        require(isinstance(row, dict) and set(row) == {"ordinal", "event"} and integer(row["ordinal"], last + 1, s["rows"]), "invalid row ordinal")
        event = row["event"]
        require(isinstance(event, dict) and set(event) <= allowed and event.get("kind") in ("access", "transaction_match", "incident", "attack_notification") and event.get("durability") == "local_history_observed" and isinstance(event.get("occurred_at"), str) and isinstance(event.get("site"), str), "invalid or unmasked metadata")
        last = row["ordinal"]
        count += 1
    require(count == m["exported_rows"], "payload row count mismatch")
    return {"integrity": "PASS", "zip_sha256": expected, "segment": s["segment"], "rows": count, "head": m["head"], "source_sha256": s["source_sha256"], "payload_sha256": m["payload_sha256"], "authenticity": "not_established", "external_receipt": "not_verified"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle")
    p.add_argument("--sha256", required=True, help="independently retained response/audit SHA-256")
    a = p.parse_args()
    try:
        print(json.dumps(verify(a.bundle, a.sha256), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile, RuntimeError) as e:
        print(f"FAIL: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
