#!/usr/bin/env python3
"""Refresh the AdGuard and StevenBlack DNS blocklists independently."""

import argparse
from contextlib import ExitStack, contextmanager
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen


DIRECTORY = Path("/var/lib/awg-geo/adlists")
APPLY = "/usr/local/lib/awg-geo/apply-data"
ADGUARD_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
STEVENBLACK_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
MAX_DOWNLOAD = 32 * 1024 * 1024
ADGUARD_WARN_BELOW = 100_000
STEVENBLACK_WARN_BELOW = 40_000
PENDING = ".pending"
SNAPSHOTS = ".snapshots"
CURRENT = "current"
ACTIVATION = ".activation.json"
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
    if not rules:
        raise ValueError("empty AdGuard ruleset")
    if len(rules) < ADGUARD_WARN_BELOW or anchored * 10 < len(rules) * 9:
        print(f"warning: unusual AdGuard ruleset ({len(rules)} rules, {anchored} domain anchors)",
              file=sys.stderr, flush=True)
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
    if not names or len(names) != expected:
        raise ValueError(f"unexpected StevenBlack domain count ({len(names)} of {expected})")
    if len(names) < STEVENBLACK_WARN_BELOW:
        print(f"warning: small StevenBlack ruleset ({len(names)} domains)", file=sys.stderr, flush=True)
    return [f"0.0.0.0 {name}" for name in sorted(names)]


SOURCES = {
    "adguard.txt": (ADGUARD_URL, adguard_rules),
    "stevenblack.txt": (STEVENBLACK_URL, stevenblack_rules),
}


def preflight_dns(candidate):
    subprocess.run([APPLY, "adlists-preflight", candidate], check=True, timeout=30)


def restart_dns():
    subprocess.run([APPLY, "dns-restart"], check=True, timeout=150)


@contextmanager
def update_lock(directory):
    import fcntl

    # Serialize with GeoSite updates, which also restart the same resolver.
    root = directory.parent if directory == DIRECTORY else directory
    with (root / ".update.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def snapshot_lock(directory, exclusive=False):
    import fcntl

    # DNS startup only holds this lock while reading the pair. In particular,
    # it never needs the updater lock that is held across systemctl restart.
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(descriptor)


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


def snapshot_path(directory, target):
    target = Path(target)
    if target.parent != Path(SNAPSHOTS) or not target.name.startswith("pair-"):
        raise ValueError("invalid adlist snapshot link")
    snapshot = directory / target
    if snapshot.is_symlink() or not snapshot.is_dir():
        raise ValueError("missing or invalid adlist snapshot")
    return snapshot


def active_snapshot(directory):
    try:
        target = os.readlink(directory / CURRENT)
    except FileNotFoundError:
        return None
    return snapshot_path(directory, target)


def legacy_pair(directory):
    # The old updater published two files separately. Reconstruct the old
    # committed pair from its journal without ever using a changed live file.
    pending = directory / PENDING
    files = json.loads((pending / "manifest.json").read_bytes())["files"] if pending.exists() else {}
    if not isinstance(files, dict) or any(name not in SOURCES or type(existed) is not bool
                                          for name, existed in files.items()):
        raise ValueError("invalid legacy adlist rollback journal")
    return {
        name: (existing_file(directory / name) if name not in files else
               (pending / name).read_bytes() if files[name] else None)
        for name in SOURCES
    }


def snapshot_pair(directory):
    pair = {name: (directory / name).read_bytes() for name in SOURCES}
    if not all(pair.values()):
        raise ValueError("incomplete adlist snapshot")
    return pair


def activation_state(directory):
    raw = existing_file(directory / ACTIVATION)
    if raw is None:
        return None
    state = json.loads(raw)
    if (not isinstance(state, dict) or set(state) != {"candidate", "previous", "rollback"}
            or not isinstance(state["candidate"], str)
            or (state["previous"] is not None and not isinstance(state["previous"], str))
            or not isinstance(state["rollback"], bool)):
        raise ValueError("invalid adlist activation journal")
    return state


def read_pair(directory):
    """Pin both files in memory while selection and pruning are locked out."""
    with snapshot_lock(directory):
        state = activation_state(directory)
        if state is not None and state["rollback"]:
            if state["previous"] is None:
                raise ValueError("no complete, previously saved adlist pair after activation failure")
            return snapshot_pair(snapshot_path(directory, state["previous"]))
        active = active_snapshot(directory)
        if active is not None:
            return snapshot_pair(active)
        pair = legacy_pair(directory)
        if not all(pair.values()):
            raise ValueError("no complete, previously saved adlist pair")
        return pair


def save_snapshot(directory, pair):
    if not all(pair.values()):
        raise ValueError("cannot save an incomplete adlist snapshot")
    snapshots = directory / SNAPSHOTS
    snapshots.mkdir(exist_ok=True)
    sync_directory(directory)
    stage = Path(tempfile.mkdtemp(prefix="pair-", dir=snapshots))
    try:
        for name, data in pair.items():
            write_file(stage / name, data)
        stage.chmod(0o755)
        sync_directory(stage)
        sync_directory(snapshots)
    except BaseException:
        shutil.rmtree(stage)
        raise
    return stage


def replace_link(path, target):
    if path.is_symlink() and os.readlink(path) == str(target):
        return
    temp = path.with_name(f".{path.name}.next")
    temp.unlink(missing_ok=True)
    temp.symlink_to(target, target_is_directory=path.name == CURRENT)
    os.replace(temp, path)


def select_snapshot(directory, snapshot):
    link = directory / CURRENT
    if snapshot is None:
        link.unlink(missing_ok=True)
    else:
        replace_link(link, snapshot.relative_to(directory))
    sync_directory(directory)


def finish_migration(directory):
    for name in SOURCES:
        replace_link(directory / name, Path(CURRENT) / name)
    sync_directory(directory)
    pending = directory / PENDING
    if pending.exists():
        shutil.rmtree(pending)
        sync_directory(directory)


def migrate(directory):
    with snapshot_lock(directory, exclusive=True):
        active = active_snapshot(directory)
        pair = snapshot_pair(active) if active is not None else legacy_pair(directory)
        if active is None and all(pair.values()):
            active = save_snapshot(directory, pair)
            select_snapshot(directory, active)
        if active is not None:
            finish_migration(directory)
    return active, pair


def write_activation(directory, candidate, previous, rollback=False):
    state = {
        "candidate": str(candidate.relative_to(directory)),
        "previous": str(previous.relative_to(directory)) if previous is not None else None,
        "rollback": rollback,
    }
    with snapshot_lock(directory, exclusive=True):
        temp = directory / ".activation.next"
        temp.unlink(missing_ok=True)
        write_file(temp, json.dumps(state).encode("utf-8"), mode=0o600)
        os.replace(temp, directory / ACTIVATION)
        sync_directory(directory)


def clear_activation(directory):
    (directory / ACTIVATION).unlink()
    sync_directory(directory)


def rollback_activation(directory, previous, restart):
    with snapshot_lock(directory, exclusive=True):
        select_snapshot(directory, previous)
    if previous is not None:
        restart()
    clear_activation(directory)


def activate(directory, candidate, previous, restart):
    with snapshot_lock(directory, exclusive=True):
        if active_snapshot(directory) != candidate:
            try:
                select_snapshot(directory, candidate)
            except BaseException:
                # Nothing has touched the running resolver at this point.
                if active_snapshot(directory) != previous:
                    select_snapshot(directory, previous)
                clear_activation(directory)
                raise
    try:
        restart()
    except BaseException:
        write_activation(directory, candidate, previous, rollback=True)
        rollback_activation(directory, previous, restart)
        raise
    clear_activation(directory)


def recover_activation(directory, restart):
    state = activation_state(directory)
    if state is None:
        return
    if restart is None:
        raise RuntimeError("finish pending DNS activation with a normal updater run first")
    previous = snapshot_path(directory, state["previous"]) if state["previous"] is not None else None
    if state["rollback"]:
        rollback_activation(directory, previous, restart)
        print("Restored and checked DNS after an interrupted rollback", flush=True)
    else:
        candidate = snapshot_path(directory, state["candidate"])
        activate(directory, candidate, previous, restart)
        print("Completed DNS activation after an interrupted update", flush=True)


@contextmanager
def staged_snapshot(directory, pair):
    candidate = save_snapshot(directory, pair)
    try:
        yield candidate
    finally:
        with snapshot_lock(directory, exclusive=True):
            if not (directory / ACTIVATION).exists() and active_snapshot(directory) != candidate:
                shutil.rmtree(candidate)


def choose_candidate(stage, changes, active, preflight):
    combined = stage(changes)
    if preflight is None:
        return combined, changes
    try:
        preflight(combined)
        return combined, changes
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        if active is None or len(changes) == 1:
            raise
        print(f"combined preflight failed: {error}; checking sources separately", file=sys.stderr, flush=True)

    selected = None
    accepted = {}
    for name, rules in changes.items():
        change = {name: rules}
        candidate = stage(change)
        try:
            preflight(candidate)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"{name}: preflight failed with the previous companion list: {error}", file=sys.stderr, flush=True)
            continue
        if selected is None:
            selected, accepted = candidate, change
        else:
            # Each source works alone, but their new rules could not be used together.
            print(f"{name}: retaining previous rules because the combined preflight failed",
                  file=sys.stderr, flush=True)
    return selected, accepted


def publish(directory, previous_rules, changes, active, restart, preflight):
    with ExitStack() as staged:
        def stage(updates):
            return staged.enter_context(staged_snapshot(directory, {**previous_rules, **updates}))

        candidate, accepted = choose_candidate(stage, changes, active, preflight)
        if candidate is None:
            return accepted
        if restart is None:
            with snapshot_lock(directory, exclusive=True):
                select_snapshot(directory, candidate)
        else:
            write_activation(directory, candidate, active)
            activate(directory, candidate, active, restart)
        with snapshot_lock(directory, exclusive=True):
            finish_migration(directory)
    with snapshot_lock(directory, exclusive=True):
        for snapshot in (directory / SNAPSHOTS).glob("pair-*"):
            if snapshot not in (candidate, active) and not snapshot.is_symlink() and snapshot.is_dir():
                shutil.rmtree(snapshot)
    return accepted


def existing_file(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def run(directory, restart, preflight=None, migrate_only=False):
    if restart is not None and preflight is None:
        raise ValueError("a live adlist update requires DNS preflight")
    directory = directory.absolute()
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    sync_directory(directory.parent)
    with update_lock(directory):
        recover_activation(directory, restart)
        active, previous = migrate(directory)
        if migrate_only:
            if active is None:
                raise ValueError("no complete, previously saved adlist pair to migrate")
            print(f"Ready adlist snapshot: {active}", flush=True)
            return 0
        candidates = {}
        failed = False
        for name, (url, normalize) in SOURCES.items():
            try:
                rules = normalize(download(url))
                current = previous[name]
                if name == "adguard.txt" and current and len(rules) * 5 < current.count(b"\n") * 4:
                    print(f"warning: AdGuard ruleset shrank by more than 20% ({len(rules)} rules)",
                          file=sys.stderr, flush=True)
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
            if active is not None and restart is None:
                raise ValueError("--no-restart can only publish a new pair before initial setup")
            accepted = publish(directory, previous, candidates, active, restart, preflight)
            failed = failed or len(accepted) != len(candidates)
            for name, data in accepted.items():
                count = data.count(b"\n")
                print(f"{name}: updated ({count} rules)", flush=True)
        return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DIRECTORY, help="override the list directory for testing")
    parser.add_argument("--mosdns", help="path to the new mosdns binary for --no-restart")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--no-restart", action="store_true", help="prepare lists before starting DNS")
    mode.add_argument("--migrate-only", action="store_true", help="migrate a saved pair without downloading or restarting DNS")
    args = parser.parse_args()
    offline = args.no_restart or args.migrate_only
    if args.directory != DIRECTORY and not offline:
        parser.error("a custom --directory requires --no-restart or --migrate-only")
    if args.mosdns and not args.no_restart:
        parser.error("--mosdns is only used with --no-restart")

    def check_initial(candidate):
        binary = args.mosdns or str(Path(APPLY).with_name("mosdns"))
        subprocess.run([binary, "check-adlists", candidate], check=True, timeout=30)

    try:
        if args.migrate_only:
            return run(args.directory, None, migrate_only=True)
        if args.no_restart:
            return run(args.directory, None, check_initial)
        return run(args.directory, restart_dns, preflight_dns)
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"adlist update failed: {error}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
