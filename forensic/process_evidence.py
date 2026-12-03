import os
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "storage" / "evidence"


def save_hashed_evidence(evidence, evidence_path):
    canonical = json.dumps(
        evidence, sort_keys=True, separators=(",", ":")
    )
    evidence["sha256_hash"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    with evidence_path.open("x", encoding="utf-8") as file:
        json.dump(evidence, file, indent=4)

    return evidence_path


def collect_process_evidence(pid):
    """Collect process information and preserve its integrity hash."""

    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("PID must be a positive integer")

    process_dir = Path(f"/proc/{pid}")

    if not process_dir.exists():
        raise ProcessLookupError(f"Process {pid} does not exist")

    evidence = {
        "pid": pid,
        "collection_time": datetime.now(timezone.utc).isoformat(),
        "process_info": {},
        "errors": []
    }

    try:
        evidence["process_info"]["executable"] = os.readlink(
            process_dir / "exe"
        )
    except OSError as error:
        evidence["errors"].append(f"Executable: {error}")

    try:
        raw_cmdline = (process_dir / "cmdline").read_bytes()
        evidence["process_info"]["arguments"] = [
            arg.decode("utf-8", errors="replace")
            for arg in raw_cmdline.split(b"\0") if arg
        ]
    except OSError as error:
        evidence["errors"].append(f"Command line: {error}")

    try:
        status = (process_dir / "status").read_text()
        for line in status.splitlines():
            if line.startswith(("Name:", "State:", "PPid:", "Uid:")):
                key, value = line.split(":", 1)
                evidence["process_info"][key] = value.strip()
    except OSError as error:
        evidence["errors"].append(f"Status: {error}")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    filename = (
        f"process_{pid}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}.json"
    )
    evidence_path = EVIDENCE_DIR / filename

    save_hashed_evidence(evidence, evidence_path)

    return evidence_path, evidence


if __name__ == "__main__":
    current_pid = os.getpid()
    path, result = collect_process_evidence(current_pid)
    print("Process evidence collected:", path)
    print("SHA-256:", result["sha256_hash"])
