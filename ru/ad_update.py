#!/usr/bin/env python3
"""Refresh the AdGuard and StevenBlack DNS blocklists independently."""

import argparse
from contextlib import contextmanager
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen


DIRECTORY = Path("/var/lib/awg-geo/adlists")
APPLY = "/usr/local/lib/awg-geo/apply-data"
ADGUARD_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
STEVENBLACK_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
MAX_DOWNLOAD = 32 * 1024 * 1024
ADGUARD_MIN_RULES = 100_000
STEVENBLACK_MIN_RULES = 40_000
PENDING = ".pending"
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOSTNAME = re.compile(r"(?=.{1,253}$)" + LABEL + r"(?:\." + LABEL + r")+")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
ADGUARD_ANCHORED = re.compile(r"\|\|[A-Za-z0-9_.*-]+\.")
STEVENBLACK_COUNT = re.compile(r"# Number of unique domains: ([0-9][0-9,]*)")


def download(url):
    request = Request(url, headers={"User-Agent": "awg-ad-updater/1", "Accept-Encoding": "identity"})
    with urlopen(request, timeout=45) as response:
        if response.status != 200 or response.headers.get("Content-Range"):
            raise ValueError("unexpected HTTP response for a full list")
        length = response.headers.get("Content-Length")
        expected = int(length) if length is not None else None
        if expected is not None and not 0 < expected <= MAX_DOWNLOAD:
            raise ValueError("invalid advertised download size")
        data = response.read(MAX_DOWNLOAD + 1)
    if not data or len(data) > MAX_DOWNLOAD:
        raise ValueError("empty or oversized download")
    if expected is not None and len(data) != expected:
        raise ValueError(f"incomplete download ({len(data)} of {expected} bytes)")
    return data


def source_lines(data):
    text = data.decode("utf-8-sig")
    if CONTROL.search(text):
        raise ValueError("unexpected control character in list")
    return [line.strip() for line in text.split("\n")]


def adguard_rules(data):
    lines = source_lines(data)
    if "! Title: AdGuard DNS filter" not in lines[:20]:
        raise ValueError("missing AdGuard DNS filter title")
    rules = []
    anchored = 0
    for line in lines:
        if not line or line.startswith(("!", "#")):
            continue
        rule = line.removeprefix("@@")
        if not rule or rule.startswith("<") or any(char.isspace() for char in rule):
            raise ValueError("invalid AdGuard rule line")
        anchored += bool(ADGUARD_ANCHORED.match(rule))
        rules.append(line)
    if len(rules) < ADGUARD_MIN_RULES or anchored * 10 < len(rules) * 9:
        raise ValueError(f"unexpected AdGuard ruleset ({len(rules)} rules, {anchored} domain anchors)")
    return rules


def stevenblack_rules(data):
    lines = source_lines(data)
    if "# Title: StevenBlack/hosts" not in lines[:20]:
        raise ValueError("missing StevenBlack/hosts title")
    count = next((match for line in lines[:20] if (match := STEVENBLACK_COUNT.fullmatch(line))), None)
    if count is None:
        raise ValueError("missing StevenBlack domain count")
    expected = int(count[1].replace(",", ""))
    names = set()
    for line in lines:
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        if len(fields) < 2:
            raise ValueError("incomplete StevenBlack hosts record")
        if fields[0] != "0.0.0.0":
            ipaddress.ip_address(fields[0])
            if names:
                raise ValueError("unexpected address in StevenBlack blocklist")
            continue  # Standard local hosts records at the start of the file.
        for name in fields[1:]:
            name = name.lower().removesuffix(".")
            if name == "0.0.0.0":
                continue  # Sentinel in the standard hosts preamble.
            if not HOSTNAME.fullmatch(name):
                raise ValueError("invalid hostname in StevenBlack blocklist")
            names.add(name)
    if len(names) < STEVENBLACK_MIN_RULES or len(names) != expected:
        raise ValueError(f"unexpected StevenBlack domain count ({len(names)} of {expected})")
    return [f"0.0.0.0 {name}" for name in sorted(names)]


SOURCES = {
    "adguard.txt": (ADGUARD_URL, adguard_rules),
    "stevenblack.txt": (STEVENBLACK_URL, stevenblack_rules),
}


def restart_dns():
    # The existing helper tests a candidate listener, restarts the DNS service,
    # and waits for a local DNS response on the live listener.
    subprocess.run([APPLY, "geosite"], check=True, timeout=150)


@contextmanager
def update_lock(directory):
    import fcntl

    # Serialize with GeoSite updates, which also restart the same resolver.
    root = directory.parent if directory == DIRECTORY else directory
    with (root / ".update.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_file(path, data, mode=0o644):
    with path.open("xb") as stream:
        path.chmod(mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def retire_pending(directory, discarded):
    # Rename the complete journal away before deleting its backups.
    os.replace(directory / PENDING, discarded)
    sync_directory(directory)
    sync_directory(discarded.parent)


def recover(directory, restart):
    pending = directory / PENDING
    if not pending.exists():
        return
    manifest = json.loads((pending / "manifest.json").read_bytes())
    if manifest["restart"] and restart is None:
        raise RuntimeError("pending live rollback requires running without --no-restart")
    with tempfile.TemporaryDirectory(prefix=".ad-rollback-", dir=directory) as temporary:
        stage = Path(temporary)
        for name, existed in manifest["files"].items():
            if name not in SOURCES:
                raise ValueError("unknown file in adlist rollback journal")
            if existed:
                write_file(stage / name, (pending / name).read_bytes())
                os.replace(stage / name, directory / name)
            else:
                (directory / name).unlink(missing_ok=True)
        sync_directory(directory)
        if manifest["restart"]:
            restart()
        retire_pending(directory, stage / "discarded")
    print("Restored previous adlists after an incomplete update", flush=True)


def publish(directory, candidates, previous, restart):
    with tempfile.TemporaryDirectory(prefix=".ad-stage-", dir=directory) as temporary:
        stage = Path(temporary)
        journal = stage / "journal"
        journal.mkdir(mode=0o700)
        for name, data in candidates.items():
            write_file(stage / name, data)
            if previous[name] is not None:
                write_file(journal / name, previous[name])
        manifest = {
            "restart": restart is not None and all(previous.values()),
            "files": {name: previous[name] is not None for name in candidates},
        }
        write_file(journal / "manifest.json", json.dumps(manifest).encode("utf-8"), mode=0o600)
        sync_directory(journal)
        os.replace(journal, directory / PENDING)
        sync_directory(directory)
        sync_directory(stage)
        try:
            for name in candidates:
                os.replace(stage / name, directory / name)
            sync_directory(directory)
            if restart is not None:
                restart()
        except BaseException:
            recover(directory, restart)
            raise
        retire_pending(directory, journal)


def existing_file(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def run(directory, restart):
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    with update_lock(directory):
        recover(directory, restart)
        previous = {name: existing_file(directory / name) for name in SOURCES}
        candidates = {}
        failed = False
        for name, (url, normalize) in SOURCES.items():
            try:
                rules = normalize(download(url))
                current = previous[name]
                if name == "adguard.txt" and current and len(rules) * 5 < current.count(b"\n") * 4:
                    raise ValueError(f"AdGuard ruleset shrank by more than 20% ({len(rules)} rules)")
                data = ("\n".join(rules) + "\n").encode("utf-8")
                if current == data:
                    print(f"{name}: unchanged ({len(rules)} rules)", flush=True)
                else:
                    candidates[name] = data
            except (HTTPException, OSError, ValueError) as error:
                failed = True
                print(f"{name}: update failed: {error}", file=sys.stderr, flush=True)
        if any(not previous[name] and name not in candidates for name in SOURCES):
            print("Both valid lists are required for initial installation", file=sys.stderr, flush=True)
            return 1
        if candidates:
            publish(directory, candidates, previous, restart)
            for name, data in candidates.items():
                count = data.count(b"\n")
                print(f"{name}: updated ({count} rules)", flush=True)
        return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DIRECTORY, help="override the list directory for testing")
    parser.add_argument("--no-restart", action="store_true", help="prepare lists before starting DNS")
    args = parser.parse_args()
    if args.directory != DIRECTORY and not args.no_restart:
        parser.error("a custom --directory requires --no-restart")
    try:
        return run(args.directory, None if args.no_restart else restart_dns)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"adlist update failed: {error}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
