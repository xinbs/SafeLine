#!/usr/bin/env python3
"""Export SafeLine block metadata to a JSONL collector spool."""

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time


OVERLAP_SECONDS = 120
PAGE_SIZE = 500
FIRST_RUN_SECONDS = 86400
RETENTION_SECONDS = 7 * 86400
STREAMS = {
    "detect": "mgt_detect_log_basic",
    "rule": "mgt_rule_detect_log_basic",
}


def blocks(container, password, stream, first, end):
    """Read a fixed time interval in pages under the existing read-only role."""
    table = STREAMS[stream]
    after = (first, 0)
    while True:
        query = f"""
        SELECT json_build_object(
            'id', id, 'created_at', created_at, 'event_time', "timestamp",
            'event_id', left(event_id, 128), 'host', left(host, 255),
            'port', dst_port, 'site_uuid', left(site_uuid, 128),
            'src_ip', left(src_ip, 64), 'socket_ip', left(socket_ip, 64), 'risk_level', risk_level,
            'attack_type', attack_type, 'rule_id', left(rule_id, 128)
        ) FROM public.{table}
        WHERE action = 1 AND created_at <= {end}
          AND (created_at, id) > ({after[0]}, {after[1]})
        ORDER BY created_at, id LIMIT {PAGE_SIZE};
        """
        args = [
            "docker", "exec", "-i",
            "-e", "PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=4000",
            container, "sh", "-ec",
            'IFS= read -r PGPASSWORD; export PGPASSWORD; '
            'exec psql -XqAt -w -v ON_ERROR_STOP=1 -h 127.0.0.1 '
            '-U safeline_native_read -d native_events -f -',
        ]
        result = subprocess.run(args, input=password + "\n" + query, text=True,
                                capture_output=True, timeout=10, check=True)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        yield from rows
        if len(rows) < PAGE_SIZE:
            return
        after = (rows[-1]["created_at"], rows[-1]["id"])


def as_log(stream, row):
    row_id = row.pop("id")
    created_at = row.pop("created_at")
    event_time = row.pop("event_time") or created_at
    return {
        **row,
        "timestamp": dt.datetime.fromtimestamp(event_time, dt.timezone.utc).isoformat(),
        "message": "SafeLine blocked a request",
        "stream": stream,
        "event_key": f"{stream}:{row_id}",
    }


def export(container, password, spool, db_path):
    # Leave two seconds for recently written rows. The overlap covers concurrent
    # inserts missed by the earlier snapshot, and the journal suppresses repeats.
    end = int(time.time()) - 2
    with sqlite3.connect(db_path, timeout=2) as state:
        state.execute("CREATE TABLE IF NOT EXISTS cursor (completed INTEGER NOT NULL)")
        state.execute(
            "CREATE TABLE IF NOT EXISTS seen (stream TEXT, id INTEGER, created INTEGER, "
            "PRIMARY KEY (stream, id))"
        )
        state.commit()
        state.execute("BEGIN IMMEDIATE")
        saved = state.execute("SELECT completed FROM cursor").fetchone()
        if saved and end <= saved[0]:
            return
        first = max(end - RETENTION_SECONDS,
                    saved[0] - OVERLAP_SECONDS if saved else end - FIRST_RUN_SECONDS)
        count = 0
        try:
            with spool.open("a", encoding="utf-8") as output:
                for stream in STREAMS:
                    for row in blocks(container, password, stream, first, end):
                        inserted = state.execute(
                            "INSERT OR IGNORE INTO seen VALUES (?, ?, ?)",
                            (stream, row["id"], row["created_at"]),
                        )
                        if inserted.rowcount:
                            output.write(json.dumps(as_log(stream, row), separators=(",", ":")) + "\n")
                            count += 1
                output.flush()
                os.fsync(output.fileno())
            state.execute("DELETE FROM seen WHERE created < ?", (end - OVERLAP_SECONDS,))
            state.execute("DELETE FROM cursor")
            state.execute("INSERT INTO cursor VALUES (?)", (end,))
            state.commit()
        except BaseException:
            # Keep the previous cursor on failure. If a crash follows the spool
            # write, the retry may repeat a stable event_key for deduplication.
            state.rollback()
            raise
    if count:
        print(f"Exported {count} SafeLine block events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--credential", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    password = args.credential.read_text(encoding="utf-8").strip()
    if not password or "\n" in password or "\r" in password:
        parser.error("invalid PostgreSQL credential file")
    try:
        export(args.container, password, args.state_dir / "blocks.jsonl",
               args.state_dir / "checkpoint.sqlite3")
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        # A DB error can contain connection details. Do not copy it to the journal.
        parser.exit(1, f"SafeLine block export failed: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
