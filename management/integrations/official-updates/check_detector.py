#!/usr/bin/env python3
"""Compare the running detector with the latest public stable release."""

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path


RELEASE_API = "https://api.github.com/repos/chaitin/SafeLine/releases/latest"
OFFICIAL = "docker.io/chaitin/safeline-detector"
MIRROR = "swr.cn-east-3.myhuaweicloud.com/chaitin-safeline/safeline-detector"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")


def docker(*argv, timeout=35):
    return subprocess.run(["docker", *argv], check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout).stdout


def manifest(repo, tag, os_name, arch):
    data = json.loads(docker("manifest", "inspect", "--verbose", f"{repo}:{tag}"))
    entries = data if isinstance(data, list) else [data]
    matches = []
    for entry in entries:
        info = entry.get("Descriptor", {})
        p = info.get("platform", {})
        if (p.get("os"), p.get("architecture")) != (os_name, arch):
            continue
        image_digest = info.get("digest", "")
        config = entry.get("SchemaV2Manifest", {}).get("config", {}).get("digest", "")
        if DIGEST.fullmatch(image_digest) and DIGEST.fullmatch(config):
            matches.append((image_digest, config))
    if len(matches) != 1:
        raise ValueError("expected one platform-specific detector manifest")
    return matches[0]


def fetch_release():
    request = urllib.request.Request(RELEASE_API, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "SafeLine-selfbuild-detector-update-check",
    })
    with urllib.request.urlopen(request, timeout=15) as response:
        data = json.load(response)
    tag = data.get("tag_name", "")
    if not TAG.fullmatch(tag) or data["draft"] or data["prerelease"]:
        raise ValueError("official release is not a stable version")
    return tag


def check(container, stage):
    live = docker("inspect", "--format", "{{.Image}}", container).strip()
    if not DIGEST.fullmatch(live):
        raise ValueError("invalid running image identifier")
    info = json.loads(docker("image", "inspect", live))[0]
    tag = fetch_release()
    repo = OFFICIAL
    try:
        digest, image = manifest(repo, tag[1:], info["Os"], info["Architecture"])
    except (subprocess.SubprocessError, ValueError):
        # The same China-region mirror is documented by the vendor.
        repo = MIRROR
        digest, image = manifest(repo, tag[1:], info["Os"], info["Architecture"])
    pinned = f"{repo}@{digest}"
    result = {
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "stable": tag,
        "running_image": live,
        "official_image": image,
        "candidate": pinned,
        "update_available": live != image,
        "downloaded": False,
    }
    if stage and result["update_available"]:
        docker("pull", pinned, timeout=240)
        installed = docker("image", "inspect", "--format", "{{.Id}}", pinned).strip()
        if installed != image:
            raise ValueError("staged image config digest differs from the manifest")
        result["downloaded"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", default="safeline-selfbuild-detector")
    parser.add_argument("--status", type=Path, required=True)
    parser.add_argument("--stage", action="store_true")
    args = parser.parse_args()
    try:
        status = check(args.container, args.stage)
    except Exception as error:
        parser.exit(1, f"Detector update check failed: {type(error).__name__}\n")

    with tempfile.NamedTemporaryFile("w", dir=args.status.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(status, file, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
            temporary.replace(args.status)
        finally:
            temporary.unlink(missing_ok=True)
    print(json.dumps(status))


if __name__ == "__main__":
    main()
