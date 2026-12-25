#!/usr/bin/env python3
"""HA "Audit and alerts": production wiring puts the node ID on audit and alert records."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[2]
errors = []


def require(cond, msg):
    if not cond:
        errors.append(msg)


admin = (root / "admin.go").read_text()
main = (root / "main.go").read_text()
users = (root / "users.go").read_text()
siem = (root / "siem_receipt.go").read_text()
require("as.audit.node = s.nodeLabel" in admin, "admin audit log must carry the node ID")
require("notifier.node = s.nodeLabel" in main, "notifier must carry the node ID")
require("s.syslog.node = s.nodeLabel" in main, "syslog must carry the node ID")
require('`json:"node,omitempty"`' in users, "audit record node field must stay omitempty (standalone records unchanged)")
require('`json:"node,omitempty"`' in siem, "SIEM event node field must stay omitempty")
require((root / "core_node_identity_test.go").exists(), "node identity tests missing")
if errors:
    print("\n".join(errors))
    sys.exit(1)
print("node identity source gate: PASS")
