#!/usr/bin/env python3

import os
import sys
import json
import time


# --------------------------------
# Read text from Linux /proc
# --------------------------------

def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        return file.read()


# --------------------------------
# Read process start ticks
# --------------------------------

def read_process_start_ticks(pid):

    stat = read_text(f"/proc/{pid}/stat")

    # Find the last closing bracket to handle spaces
    # and parentheses in process names.
    closing_bracket = stat.rfind(")")

    if closing_bracket == -1:
        raise RuntimeError("Invalid process stat format")

    fields_after_name = stat[closing_bracket + 1:].split()

    # Field 22 overall = index 19 after removing PID and name.
    return int(fields_after_name[19])


# --------------------------------
# Read process status information
# --------------------------------

def read_status(pid):

    status_text = read_text(f"/proc/{pid}/status")

    information = {}

    for line in status_text.splitlines():

        if line.startswith("PPid:"):

            values = line.split()

            if len(values) >= 2:
                information["parent_pid"] = int(values[1])

        elif line.startswith("Uid:"):

            values = line.split()[1:]

            if len(values) >= 4:
                information["uids"] = {
                    "real": int(values[0]),
                    "effective": int(values[1]),
                    "saved": int(values[2]),
                    "filesystem": int(values[3])
                }

    return information


# --------------------------------
# Collect parent process
# --------------------------------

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

    # Collect parent process name
    try:
        parent["identity"]["name"] = read_text(
            f"{base}/comm"
        ).strip()

    except (OSError, RuntimeError) as error:
        parent["errors"].append(
            f"Could not read parent name: {error}"
        )

    # Collect parent executable path
    try:
        parent["execution"]["executable_path"] = os.readlink(
            f"{base}/exe"
        )

    except (OSError, RuntimeError) as error:
        parent["errors"].append(
            f"Could not read parent executable: {error}"
        )

    # Collect parent start time
    try:
        parent["timing"]["start_ticks"] = (
            read_process_start_ticks(parent_pid)
        )

    except (OSError, RuntimeError, ValueError) as error:
        parent["errors"].append(
            f"Could not read parent start time: {error}"
        )

    if parent["errors"]:
        parent["status"] = "partial"

    return parent


# --------------------------------
# Collect main process
# --------------------------------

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

    metadata = record["collection_metadata"]

    # --------------------------------
    # Process name
    # --------------------------------

    try:
        record["identity"]["name"] = read_text(
            f"{base}/comm"
        ).strip()

    except (OSError, RuntimeError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not read process name: {error}"
        )

    # --------------------------------
    # Executable path
    # --------------------------------

    try:
        record["execution"]["executable_path"] = os.readlink(
            f"{base}/exe"
        )

    except (OSError, RuntimeError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not read executable path: {error}"
        )

    # --------------------------------
    # Command-line arguments
    # --------------------------------

    try:
        with open(f"{base}/cmdline", "rb") as file:
            cmdline = file.read()

        record["execution"]["arguments"] = [
            arg.decode("utf-8", errors="replace")
            for arg in cmdline.split(b"\0")
            if arg
        ]

    except (OSError, RuntimeError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not read command-line arguments: {error}"
        )

    # --------------------------------
    # Working directory
    # --------------------------------

    try:
        record["execution"]["working_directory"] = os.readlink(
            f"{base}/cwd"
        )

    except (OSError, RuntimeError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not read working directory: {error}"
        )

    # --------------------------------
    # Parent PID and user IDs
    # --------------------------------

    try:
        status_info = read_status(pid)

        record["relationships"]["parent_pid"] = (
            status_info.get("parent_pid")
        )

        record["identity"]["uids"] = (
            status_info.get("uids", {})
        )

    except (OSError, RuntimeError, ValueError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not read process status: {error}"
        )

    # --------------------------------
    # Verify process identity
    # --------------------------------

    try:
        start_ticks_after = read_process_start_ticks(pid)

        if start_ticks_before != start_ticks_after:

            metadata["status"] = "partial"

            metadata["errors"].append(
                "Process identity changed during collection"
            )

    except (OSError, RuntimeError, ValueError) as error:

        metadata["status"] = "partial"

        metadata["errors"].append(
            f"Could not verify process identity: {error}"
        )

    # --------------------------------
    # Collect parent information
    # --------------------------------

    parent_pid = record["relationships"]["parent_pid"]

    if parent_pid and parent_pid != pid:

        record["relationships"]["parent"] = collect_parent(
            parent_pid
        )

    return record


# --------------------------------
# Main program
# --------------------------------

def main():

    if len(sys.argv) not in (6, 7):

        print(
            "Usage: process_collector.py PID EVENT_ID "
            "AUDIT_EVENT_ID EVENT_TYPE SOURCE [EVENT_TIMESTAMP]",
            file=sys.stderr
        )

        sys.exit(1)

    # Validate PID
    try:
        pid = int(sys.argv[1])

        if pid <= 0:
            raise ValueError

    except ValueError:

        print("Error: Invalid PID", file=sys.stderr)
        sys.exit(1)

    event_id = sys.argv[2]
    audit_event_id = sys.argv[3]
    event_type = sys.argv[4]
    source = sys.argv[5]

    event_timestamp = (
        sys.argv[6] if len(sys.argv) == 7 and sys.argv[6] else None
    )

    # Collect process information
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

    # Add event context
    record["event_context"] = {

        "event_id": event_id,
        "audit_event_id": audit_event_id,
        "event_type": event_type,
        "source": source
    }

    # Output JSON
    print(
        json.dumps(
            record,
            indent=4,
            ensure_ascii=False
        )
    )


if __name__ == "__main__":
    main()
