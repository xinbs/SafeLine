#!/usr/bin/env python3
"""Deliver confirmed native blocks to the local access-policy control socket."""

import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import time

from export_blocks import blocks, STREAMS


class PolicyConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=8)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def send(path, values):
    client = PolicyConnection(path)
    try:
        client.request("POST", "/events", json.dumps(values),
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        response.read()
        if response.status != 200:
            raise RuntimeError(f"access policy returned HTTP {response.status}")
    finally:
        client.close()


def poll(args, password):
    end = int(time.time()) - 2
    try:
        previous = int(args.cursor.read_text())
    except FileNotFoundError:
        previous = end
    if end < previous:
        return
    # Replay a small overlap for transactions committed after the last query.
    # Native event IDs make the retry idempotent.
    first = max(end - 86400, previous - 120)
    events = []
    for stream in STREAMS:
        for item in blocks(args.container, password, stream, first, end):
            events.append({
                "event_id": item["event_id"] or f'{stream}:{item["id"]}',
                "socket_ip": item["socket_ip"] or "",
                "site_uuid": item["site_uuid"] or "",
                "stream": stream,
                "rule_id": item["rule_id"] or "",
                "event_time": item["event_time"] or item["created_at"],
            })
            if len(events) == 500:
                send(args.socket, events)
                events.clear()
    send(args.socket, events)
    with tempfile.NamedTemporaryFile(mode="w", dir=args.cursor.parent, delete=False) as file:
        path = Path(file.name)
        try:
            file.write(str(end) + "\n")
            file.flush()
            os.fsync(file.fileno())
            path.replace(args.cursor)
        finally:
            path.unlink(missing_ok=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--container", required=True)
    p.add_argument("--credential", type=Path, required=True)
    p.add_argument("--cursor", type=Path, required=True)
    p.add_argument("--socket", required=True)
    args = p.parse_args()
    os.umask(0o077)
    try:
        password = args.credential.read_text().strip()
        if not password or "\n" in password or "\r" in password:
            raise ValueError("bad credential file")
        poll(args, password)
    except Exception as err:
        # Do not include database messages or credentials in the journal.
        p.exit(1, f"Access policy feed failed: {type(err).__name__}\n")


if __name__ == "__main__":
    main()
