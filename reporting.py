"""Save alerts and experiment results. Detection rules do not write files."""

import json
import time
from datetime import datetime, timezone
from pathlib import Path

# This information describes the current experiment's output folder.
run_directory = None
run_id = None
run_started_at = None
run_started_monotonic = None


def initialize_output(config):
    """Create separate output files for this run before capture starts."""
    global run_directory, run_id, run_started_at, run_started_monotonic

    started_at = datetime.now(timezone.utc)
    new_run_id = started_at.strftime("%Y%m%dT%H%M%S_%fZ")
    directory = Path(config["results_dir"]) / new_run_id
    # A new directory prevents accidentally overwriting an earlier experiment.
    directory.mkdir(parents=True)
    (directory / "alerts.jsonl").touch(exist_ok=False)
    (directory / "config.json").write_text(
        json.dumps(config, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    (directory / "runtime.log").write_text(
        f"{started_at.isoformat()} | STARTING | run_id={new_run_id}\n",
        encoding="utf-8",
    )

    run_directory = directory
    run_id = new_run_id
    run_started_at = started_at.isoformat()
    run_started_monotonic = time.monotonic()


def write_runtime(message):
    """Append a UTC timestamp and an operational message to the run log."""
    timestamp = datetime.now(timezone.utc).isoformat()
    with (run_directory / "runtime.log").open("a", encoding="utf-8") as log_file:
        log_file.write(f"{timestamp} | {message}\n")


def write_alert(alert):
    """Append one JSON object per line, closing the file after each alert."""
    if run_directory is None:
        raise RuntimeError("Initialize output files before processing alerts.")

    record = {
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": alert["rule"],
        "source": alert["source"],
        "destination": alert["destination"],
        "details": alert["details"],
    }
    line = json.dumps(record, allow_nan=False) + "\n"
    with (run_directory / "alerts.jsonl").open("a", encoding="utf-8") as alert_file:
        alert_file.write(line)


def save_summary(statistics, error_message=None):
    """Save final counters on normal shutdown or a handled capture/output error."""
    summary = {
        "run_id": run_id,
        "started_at": run_started_at,
        "ended_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.monotonic() - run_started_monotonic, 3),
        "status": "error" if error_message else "stopped",
        "error": error_message,
    }
    summary.update(statistics)
    with (run_directory / "summary.json").open("w", encoding="utf-8") as summary_file:
        json.dump(summary, summary_file, indent=2, allow_nan=False)
        summary_file.write("\n")


