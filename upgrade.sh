#!/usr/bin/env bash
# Offline source-install replacement; no build, stop/start or implicit rollback.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
if [[ $# -ne 4 || "$3" != --ack ]]; then
  echo 'usage: sudo ./upgrade.sh /var/lib/waf-maintenance/BACKUP /absolute/approval.json --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED' >&2
  echo 'First drain/fence both services, make and verify an offline backup, and approve exact predecessor/target digests and schema compatibility. See E07.2 guide.' >&2
  exit 2
fi
exec /usr/bin/python3 -I "$SRC/tools/waf_offline_maintenance.py" upgrade-source "$1" "$SRC" "$2" --ack "$4"
