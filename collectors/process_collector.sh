#!/usr/bin/env bash

set -euo pipefail

# Validate arguments
if [[ $# -lt 5 || $# -gt 6 ]]; then
    echo "Usage: $0 PID EVENT_ID AUDIT_EVENT_ID EVENT_TYPE SOURCE [EVENT_TIMESTAMP]" >&2
    exit 1
fi

# Extract arguments
PID="$1"
EVENT_ID="$2"
AUDIT_EVENT_ID="$3"
EVENT_TYPE="$4"
SOURCE="$5"
EVENT_TIMESTAMP="${6:-}"

# Validate PID
if [[ ! "$PID" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: Invalid PID" >&2
    exit 1
fi

# Locate Python collector
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Execute Python collector
exec python3 "$SCRIPT_DIR/process_collector.py" \
    "$PID" \
    "$EVENT_ID" \
    "$AUDIT_EVENT_ID" \
    "$EVENT_TYPE" \
    "$SOURCE" \
    "$EVENT_TIMESTAMP"
#!/bin/bash

# Process Collector
# Collects information about running processes
#!/usr/bin/env bash

set -uo pipefail

# --------------------------------------------------
# PROCESS COLLECTOR
# Purpose: Collect process-related security evidence
# --------------------------------------------------

# Validate the number of arguments
if [[ $# -lt 5 || $# -gt 6 ]]; then
    echo "Usage: $0 PID EVENT_ID AUDIT_EVENT_ID EVENT_TYPE SOURCE [EVENT_TIMESTAMP]" >&2
    exit 1
fi

# Receive event context
PID="$1"
EVENT_ID="$2"
AUDIT_EVENT_ID="$3"
EVENT_TYPE="$4"
SOURCE="$5"
EVENT_TIMESTAMP="${6:-}"

# Validate PID
if [[ ! "$PID" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: Invalid PID" >&2
    exit 1
fi

# Pass validated context to Python collector
exec python3 - "$PID" "$EVENT_ID" "$AUDIT_EVENT_ID" \
    "$EVENT_TYPE" "$SOURCE" "$EVENT_TIMESTAMP" <<'PY'

import sys

pid = int(sys.argv[1])
event_id = sys.argv[2]
audit_event_id = sys.argv[3]
event_type = sys.argv[4]
source = sys.argv[5]
event_timestamp = sys.argv[6]

print("Process collector received event context successfully.")

print("PID:", pid)
print("Event ID:", event_id)
print("Audit Event ID:", audit_event_id)
print("Event Type:", event_type)
print("Source:", source)
print("Event Timestamp:", event_timestamp)

PY
if [[ $# -lt 5 || $# -gt 6 ]]; then
exec python3 - "$PID" "$EVENT_ID" ...
pid = int(sys.argv[1])
