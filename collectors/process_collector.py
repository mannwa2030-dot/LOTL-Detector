#!/usr/bin/env python3

import os
import sys
import json
import time


# -------------------------------
# Read text from Linux /proc
# -------------------------------

def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        return file.read()


# -------------------------------
# Read process start ticks
# -------------------------------

def read_process_start_ticks(pid):
    stat = read_text(f"/proc/{pid}/stat")

    # Process name is enclosed in parentheses.
    # Find the last ')' to handle spaces in process names.
    closing_bracket = stat.rfind(")")

    if closing_bracket == -1:
        raise RuntimeError("Invalid process stat format")

    fields_after_name = stat[closing_bracket + 1:].split()

    # Field 22 overall = index 19 after removing PID and name.
    return int(fields_after_name[19])


# -------------------------------
# Read process status information
# -------------------------------

def read_status(pid):
    status_text = read_text(f"/proc/{pid}/status")

    information = {}

    for line in status_text.splitlines():

        if line.startswith("PPid:"):
            information["parent_pid"] = int(line.split()[1])

        elif line.startswith("Uid:"):
            values = [int(x) for x in line.split()[1:]]

            information["uids"] = {
                "real": values[0],
                "effective": values[1],
                "saved": values[2],
                "filesystem": values[3]
            }

    return information


# -------------------------------
# Collect parent process
# -------------------------------

def collect_parent(parent_pid):

    base = f"/proc/{parent_pid}"

    parent = {
        "pid": parent_pid,
        "identity": {
            "name": None
        },
        "execution": {
            "executable_path": None
        },
        "timing": {
            "start_ticks": None
        },
        "status": "complete",
        "errors": []
    }

    try:
        parent["identity"]["name"] = read_text(
            f"{base}/comm"
        ).strip()

        parent["execution"]["executable_path"] = os.readlink(
            f"{base}/exe"
        )

        parent["timing"]["start_ticks"] = (
            read_process_start_ticks(parent_pid)
        )

    except FileNotFoundError:
        parent["status"] = "process_not_found"
        parent["errors"].append(
            "Parent process was unavailable during collection"
        )

    except (PermissionError, OSError, RuntimeError, ValueError) as error:
        parent["status"] = "partial"
        parent["errors"].append(str(error))

    return parent


# -------------------------------
# Collect main process
# -------------------------------

def collect_process(pid):

    start_ticks_before = read_process_start_ticks(pid)

    base = f"/proc/{pid}"

    record = {
        "identity": {
            "pid": pid,
            "name": None,
            "start_ticks": start_ticks_before,
            "uids": {}
        },

        "execution": {
            "executable_path": None,
            "arguments": None,
            "working_directory": None
        },

        "relationships": {
            "parent_pid": None,
            "parent": None
        },

        "event_timestamp": None,

        "collection_metadata": {
            "status": "success",
            "errors": []
        }
    }

    # Process name
    record["identity"]["name"] = read_text(
        f"{base}/comm"
    ).strip()

    # Executable path
    try:
        record["execution"]["executable_path"] = os.readlink(
            f"{base}/exe"
        )
    except (OSError, RuntimeError) as error:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(str(error))

    # Command-line arguments
    try:
        cmdline = open(f"{base}/cmdline", "rb").read()

        record["execution"]["arguments"] = [
            arg.decode("utf-8", errors="replace")
            for arg in cmdline.split(b"\0")
            if arg
        ]

    except (OSError, RuntimeError) as error:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(str(error))

    # Working directory
    try:
        record["execution"]["working_directory"] = os.readlink(
            f"{base}/cwd"
        )

    except (OSError, RuntimeError) as error:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(str(error))

    # Process status, parent PID and user IDs
    status_info = read_status(pid)

    record["relationships"]["parent_pid"] = (
        status_info.get("parent_pid")
    )

    record["identity"]["uids"] = status_info.get("uids", {})

    # Check process identity again
    start_ticks_after = read_process_start_ticks(pid)

    if start_ticks_before != start_ticks_after:
        raise RuntimeError(
            "Process identity changed during collection"
        )

    # Collect immediate parent information
    parent_pid = record["relationships"]["parent_pid"]

    if parent_pid and parent_pid != pid:
        record["relationships"]["parent"] = collect_parent(
            parent_pid
        )

    return record


# -------------------------------
# Main program
# -------------------------------

def main():

    if len(sys.argv) not in (6, 7):
        print(
            "Usage: process_collector.py PID EVENT_ID "
            "AUDIT_EVENT_ID EVENT_TYPE SOURCE [EVENT_TIMESTAMP]",
            file=sys.stderr
        )
        sys.exit(1)

    pid = int(sys.argv[1])

    event_id = sys.argv[2]
    audit_event_id = sys.argv[3]
    event_type = sys.argv[4]
    source = sys.argv[5]

    event_timestamp = (
        sys.argv[6] if len(sys.argv) == 7 and sys.argv[6] else None
    )

    try:
        record = collect_process(pid)

        record["event_timestamp"] = (
            event_timestamp or time.strftime(
                "%Y-%m-%dT%H:%M:%S%z"
            )
        )

    except FileNotFoundError:
        record = {
            "collection_metadata": {
                "status": "process_not_found",
                "errors": [
                    "Process was not available in /proc during collection"
                ]
            }
        }

    except PermissionError as error:
        record = {
            "collection_metadata": {
                "status": "partial",
                "errors": [str(error)]
            }
        }

    except (RuntimeError, OSError, ValueError) as error:
        record = {
            "collection_metadata": {
                "status": "partial",
                "errors": [str(error)]
            }
        }

    record["event_context"] = {
        "event_id": event_id,
        "audit_event_id": audit_event_id,
        "event_type": event_type,
        "source": source
    }

    print(json.dumps(record, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main()
     "timestamp": utc_now(),
            "status": "complete",
            "missing_attributes": [],
            "errors": [],
        },
        "process": None,
    }

    try:
        record["process"] = collect_process(pid)

        if event_timestamp:
            record["event_timestamp"] = event_timestamp

    except FileNotFoundError:
        record["collection_metadata"]["status"] = "process_not_found"
        record["collection_metadata"]["errors"].append(
            "Process was not available in /proc during collection"
        )

    except PermissionError:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(
            "Permission denied while collecting process information"
        )
    except RuntimeError as error:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(
            str(error)

        )

    except OSError as error:
        record["collection_metadata"]["status"] = "partial"
        record["collection_metadata"]["errors"].append(
            str(error)
        )

    print(json.dumps(record, ensure_ascii=False))

if __name__ == "__main__":
    main()
       
