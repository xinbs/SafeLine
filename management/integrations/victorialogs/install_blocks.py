#!/usr/bin/env python3
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


root = Path("/data/safeline-selfbuild")
export_state = Path("/var/lib/safeline-blocks-export")
collector_name = "vlagent-safeline-blocks"
export_name = "safeline-blocks-export"
binary = "/usr/local/bin/vlagent-stock878"
collector_state = f"/var/lib/{collector_name}"
flag_names = {"-remoteWrite.url", "-remoteWrite.tlsCAFile", "-remoteWrite.basicAuth.username"}


def args(service):
    pid = int(subprocess.check_output(["systemctl", "show", "-P", "MainPID", service], text=True))
    if pid <= 1:
        raise ValueError("Access collector is not active")
    parts = Path(f"/proc/{pid}/cmdline").read_bytes().decode().strip("\0").split("\0")
    if parts[0] != binary:
        raise ValueError("Unexpected collector executable")
    options = dict(part.split("=", 1) for part in parts[1:] if "=" in part)
    if not flag_names <= options.keys():
        raise ValueError("Access collector transport options are incomplete")
    password_line = Path("/etc/systemd/system/vlagent-safeline-selfbuild.service").read_text()
    match = re.search(r"(?m)^LoadCredential=victorialogs-password:(/[A-Za-z0-9._/-]+)$", password_line)
    if not match:
        raise ValueError("Could not locate the existing VictoriaLogs credential file")
    endpoint = re.fullmatch(r"https://([0-9.]+):[0-9]+/insert/native", options["-remoteWrite.url"])
    if not endpoint:
        raise ValueError("Expected the current authenticated TLS native ingestion endpoint")
    return {key: options[key] for key in flag_names}, match[1], endpoint[1]


def unit_arg(value):
    if any(not 32 <= ord(char) <= 126 for char in value):
        raise ValueError("Invalid unit argument")
    return '"' + value.translate(str.maketrans({"\\": "\\\\", '"': '\\"', "%": "%%", "$": "$$"})) + '"'


def install_new(path, data, mode):
    if path.exists() or path.is_symlink():
        if path.is_symlink() or path.read_bytes() != data:
            raise ValueError(f"Existing configuration differs at {path}")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        staging = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fchmod(temp.fileno(), mode)
            staging.replace(path)
        finally:
            staging.unlink(missing_ok=True)


opts, credential, address = args("vlagent-safeline-selfbuild.service")
opts.update({
    "-remoteWrite.basicAuth.passwordFile": f"/run/credentials/{collector_name}.service/victorialogs-password",
    "-tmpDataPath": collector_state + "/queue",
    "-remoteWrite.maxDiskUsagePerURL": "64MiB",
    "-memory.allowedBytes": "32MiB",
    "-fileCollector.glob": str(export_state / "blocks.jsonl"),
    "-fileCollector.checkpointsPath": collector_state + "/checkpoints.json",
    "-fileCollector.extraFields": '{"app":"safeline_block"}',
    "-fileCollector.streamFields": "app,stream",
    "-fileCollector.timeField": "timestamp",
    "-fileCollector.msgField": "message",
    "-httpListenAddr": "",
})
argv = " ".join(unit_arg(f"{key}={opts[key]}") for key in sorted(opts))
units = Path("/etc/systemd/system")
sources = {
    root / "export-blocks.py": (Path(sys.argv[1]).read_bytes(), 0o600),
    units / (export_name + ".service"): (f'''[Unit]
Description=Export native SafeLine block events
After=docker.service safeline-selfbuild.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {root}/export-blocks.py --container safeline-selfbuild-pg --credential %d/native-reader --state-dir {export_state}
LoadCredential=native-reader:{root}/state/native-events/reader.password
StateDirectory={export_name}
StateDirectoryMode=0700
TimeoutStartSec=55s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
'''.encode(), 0o644),
    units / (export_name + ".timer"): (f'''[Unit]
Description=Poll native SafeLine block events
[Timer]
OnBootSec=1min
OnUnitActiveSec=30s
AccuracySec=3s
[Install]
WantedBy=timers.target
'''.encode(), 0o644),
    units / (collector_name + ".service"): (f'''[Unit]
Description=Ship native SafeLine block events to VictoriaLogs
After=network-online.target
Wants=network-online.target
[Service]
ExecStart={binary} {argv}
LoadCredential=victorialogs-password:{credential}
StateDirectory={collector_name}
StateDirectoryMode=0700
Restart=on-failure
RestartSec=5s
MemoryMax=128M
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
IPAddressDeny=any
IPAddressAllow={address}/32
[Install]
WantedBy=multi-user.target
'''.encode(), 0o600),
    Path("/etc/logrotate.d/safeline-blocks-export"): (f'''{export_state}/blocks.jsonl {{
    daily
    maxsize 16M
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
}}
'''.encode(), 0o644),
}
for path, (data, mode) in sources.items():
    if path.is_symlink() or (path.exists() and path.read_bytes() != data):
        raise ValueError(f"Existing configuration differs at {path}")
for path, (data, mode) in sources.items():
    install_new(path, data, mode)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "start", export_name + ".service"], check=True)
subprocess.run(["systemctl", "enable", "--now", export_name + ".timer", collector_name + ".service"], check=True)
