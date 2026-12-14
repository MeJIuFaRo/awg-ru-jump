"""Offline acceptance tests. Run on Linux: python3 -m unittest -v test_geo_update."""

import contextlib
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

import geo_update as updater


def vint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, value):
    if isinstance(value, int):
        return vint(number << 3) + vint(value)
    return vint((number << 3) | 2) + vint(len(value)) + value


def geoip(octet):
    def cidr(ip, prefix):
        return field(2, field(1, ipaddress.ip_address(ip).packed) + field(2, prefix))
    other = field(1, field(1, b"EXAMPLE") + cidr("192.0.2.0", 24))
    selected = cidr(f"198.51.100.{octet * 32}", 27) + cidr("2001:db8::", 32)
    return other + field(1, selected + field(1, b"RU"))


def geosite(octet):
    def domain(kind, name):
        return field(2, field(1, kind) + field(2, name.encode("utf-8")))
    selected = b"".join(domain(kind, f"site{octet}{kind}.example") for kind in range(4))
    other = field(1, field(1, b"RU-BLOCKED") + domain(2, "excluded.example"))
    return other + field(1, field(1, b"CATEGORY-RU") + selected)


class Release:
    """Serve the same byte streams and asset sizes as the two GitHub endpoints."""

    def __init__(self, version):
        self.tag = str(version)
        self.files = {}
        self.offline = set()
        self.requests = []
        self.set_data("geoip", geoip(version))
        self.set_data("geosite", geosite(version))

    def set_data(self, source, data):
        name = source + ".dat"
        self.files[name] = data
        digest = hashlib.sha256(data).hexdigest()
        self.files[name + ".sha256sum"] = f"{digest}  {name}\n".encode()

    def download(self, url, output, limit):
        self.requests.append(url)
        if url == updater.LATEST:
            assets = [dict(name=name, size=len(data)) for name, data in self.files.items()]
            data = json.dumps(dict(tag_name=self.tag, assets=assets)).encode()
        else:
            prefix = f"https://github.com/{updater.REPO}/releases/download/{self.tag}/"
            if not url.startswith(prefix):
                raise AssertionError(f"unexpected URL {url}")
            name = url[len(prefix):]
            if name in self.offline:
                raise OSError(f"{name} unavailable")
            data = self.files[name]
        if len(data) > limit:
            raise ValueError("download size limit exceeded")
        output.write(data)
        return len(data)


class UpdateAcceptance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = {}
        self.calls = []
        self.fail_next = set()
        self.rotation_count = 0
        self.initial = Release(1)
        self.assertEqual(self.update(self.initial, day=1), 0)
        self.current_before = {s: self.current(s).resolve() for s in updater.CATEGORIES}
        self.live_before = self.live.copy()
        self.calls.clear()

    def current(self, source):
        return self.root / source / "current"

    def apply(self, action, *args):
        self.calls.append(action)
        if action == "geosite-preflight":
            candidate, = args
            self.assertNotEqual(candidate.parent.resolve(), self.current("geosite").resolve())
            self.assertTrue(candidate.read_bytes())
            self.assertFalse((self.root / "geosite" / "pending.json").exists())
        elif action != "rotate":
            # This simulates a backend that can fail *after* changing its live set.
            source = "geosite" if action == "dns-restart" else action
            self.live[source] = (self.current(source) / "rules.txt").read_text()
        if action in self.fail_next:
            self.fail_next.remove(action)
            raise RuntimeError(f"{action} hook failed")
        if action == "rotate":
            self.rotation_count += 1

    def update(self, release, day=2):
        self.logs = io.StringIO()
        with patch.object(updater, "download", release.download), contextlib.redirect_stdout(self.logs):
            return updater.run(self.root, self.apply, today=f"2026-01-{day:02}")

    def assert_effects(self, release, expected):
        for source in updater.CATEGORIES:
            directory = self.current(source)
            data = release if source in expected else self.initial
            meta = json.loads((directory / "metadata.json").read_text())
            self.assertEqual(meta["tag"], data.tag)
            self.assertEqual((directory / f"{source}.dat").read_bytes(), data.files[f"{source}.dat"])
            self.assertEqual((directory / f"{source}.dat.sha256sum").read_bytes(),
                             data.files[f"{source}.dat.sha256sum"])
            rules = (directory / "rules.txt").read_text()
            self.assertEqual(self.live[source], rules)
            self.assertEqual(meta["count"], len(rules.splitlines()))
            self.assertEqual(meta["rules_sha256"], hashlib.sha256(rules.encode()).hexdigest())
            self.assertEqual(source in expected, directory.resolve() != self.current_before[source])
            self.assertEqual(source in expected, rules != self.live_before[source])
            if source in expected:
                self.assertEqual((directory.parent / "previous").resolve(), self.current_before[source])
            else:
                self.assertFalse((directory.parent / "previous").is_symlink())
            self.assertIn(f" {source} ", self.logs.getvalue())

    def test_both_available(self):
        release = Release(2)
        self.assertEqual(self.update(release), 0)
        self.assert_effects(release, {"geoip", "geosite"})
        self.assertEqual(self.calls, ["geoip", "geosite-preflight", "dns-restart", "rotate"])
        self.assertEqual(self.live["geoip"], "198.51.100.64/27\n")
        self.assertEqual(set(self.live["geosite"].splitlines()),
                         {f"{t}:site2{i}.example" for i, t in enumerate(updater.DOMAIN_TYPES)})

    def test_geoip_only(self):
        release = Release(2)
        release.offline.add("geosite.dat")
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, {"geoip"})
        self.assertEqual(self.calls, ["geoip"])

    def test_geosite_only(self):
        release = Release(2)
        release.offline.add("geoip.dat.sha256sum")
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, {"geosite"})
        self.assertEqual(self.calls, ["geosite-preflight", "dns-restart", "rotate"])

    def test_neither_available(self):
        release = Release(2)
        release.offline.update(("geoip.dat", "geosite.dat"))
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, set())
        self.assertEqual(self.calls, [])

    def test_wrong_checksum_and_empty_category(self):
        release = Release(2)
        release.files["geoip.dat"] += b"changed"
        release.set_data("geosite", field(1, field(1, b"CATEGORY-RU")))
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, set())
        self.assertIn("SHA-256 mismatch", self.logs.getvalue())
        self.assertIn("empty or absent category", self.logs.getvalue())
        self.assertEqual(self.calls, [])

    def test_same_tag_still_validates_and_rotates_once_a_day(self):
        self.assertEqual(self.update(self.initial), 0)
        self.assertEqual(self.calls, ["rotate"])
        self.assertEqual(self.update(self.initial), 0)
        self.assertEqual(self.calls, ["rotate"])
        self.assertEqual(self.rotation_count, 2)
        self.initial.set_data("geosite", b"\x0a\x07trunc")
        self.assertEqual(self.update(self.initial, day=3), 1)
        self.assertEqual(self.calls, ["rotate"])
        self.assertEqual(self.live, self.live_before)
        self.assertIn("truncated protobuf", self.logs.getvalue())

    def test_hook_failure_after_live_change_rolls_back_one_source(self):
        release = Release(2)
        self.fail_next.add("dns-restart")
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, {"geoip"})
        self.assertEqual(self.calls, ["geoip", "geosite-preflight", "dns-restart", "dns-restart"])
        self.assertIn("geosite rolled-back", self.logs.getvalue())
        self.calls.clear()
        self.assertEqual(self.update(release), 0)
        self.assertEqual(self.calls, ["geosite-preflight", "dns-restart", "rotate"])
        self.assert_effects(release, {"geoip", "geosite"})

    def test_bad_geosite_candidate_leaves_the_resolver_running(self):
        release = Release(2)
        self.fail_next.add("geosite-preflight")
        self.assertEqual(self.update(release), 1)
        self.assert_effects(release, {"geoip"})
        self.assertEqual(self.calls, ["geoip", "geosite-preflight"])
        self.assertFalse((self.root / "geosite" / "pending.json").exists())

    def test_geosite_preflight_precedes_publication_and_restart(self):
        release = Release(2)
        apply = self.apply

        def observe(action, *args):
            if action == "geosite-preflight":
                self.assertEqual(self.current("geosite").resolve(), self.current_before["geosite"])
                self.assertNotEqual(args[0].read_text(), self.live_before["geosite"])
            apply(action, *args)

        with patch.object(self, "apply", side_effect=observe):
            self.assertEqual(self.update(release), 0)
        self.assert_effects(release, {"geoip", "geosite"})
        self.assertEqual(self.calls, ["geoip", "geosite-preflight", "dns-restart", "rotate"])

    def test_dns_start_uses_previous_geosite_for_legacy_pending_update(self):
        current = self.current("geosite")
        previous = current.resolve()
        unverified = current.parent / "version-unverified"
        unverified.mkdir()
        (unverified / "rules.txt").write_text("regexp:[\n")
        updater.set_link(current, unverified.name)
        journal = current.parent / "pending.json"
        transaction = dict(current=previous.name, previous=None, apply=True)
        journal.write_text(json.dumps(transaction))
        cfg = self.root / "mosdns.yaml"
        current_rules = str(current / "rules.txt")
        cfg.write_text(f"files:\n  - {current_rules}\n")
        runtime = self.root / "dns-runtime"
        runtime.mkdir()
        apply_data = Path(__file__).with_name("templates") / "apply-data.in"
        prepare_dns = runpy.run_path(str(apply_data))["prepare_dns"]
        with patch.dict(prepare_dns.__globals__, ROOT=self.root, CONFIG=cfg,
                        DNS_RUNTIME=runtime, GEOSITE_RULES=current_rules):
            prepare_dns()
            selection = (runtime / cfg.name).read_text().split("  - ")[1].strip()
            self.assertEqual(Path(selection).read_text(), self.live_before["geosite"])
            transaction["geosite_verified"] = True
            journal.write_text(json.dumps(transaction))
            prepare_dns()
            selection = (runtime / cfg.name).read_text().split("  - ")[1].strip()
            self.assertEqual(selection, current_rules)
        self.assertEqual(current.resolve(), unverified)

    def test_bootstrap_checks_geosite_without_activating_services(self):
        release = Release(2)

        def verify(command, *, check):
            self.assertTrue(check)
            self.assertEqual(command[0], updater.APPLY)
            self.apply(*command[1:])

        with patch("sys.argv", ["geo_update.py", "--state-dir", str(self.root), "--no-apply"]), \
                patch.object(updater, "download", release.download), \
                patch.object(updater.subprocess, "run", side_effect=verify), contextlib.redirect_stdout(self.logs):
            self.assertEqual(updater.main(), 0)
        metadata = self.current("geosite") / "metadata.json"
        self.assertEqual(json.loads(metadata.read_text())["tag"], release.tag)
        self.assertEqual(self.calls, ["geosite-preflight"])
        self.assertEqual(self.live, self.live_before)

    def test_bootstrap_does_not_replace_geosite_if_preflight_fails(self):
        for release in (self.initial, Release(2)):
            self.calls.clear()
            self.fail_next.add("geosite-preflight")
            with patch.object(updater, "download", release.download), contextlib.redirect_stdout(self.logs):
                self.assertEqual(updater.run(self.root, self.apply, bootstrap=True), 1)
            self.assertEqual(self.current("geosite").resolve(), self.current_before["geosite"])
            self.assertEqual(self.calls, ["geosite-preflight"])
            self.assertEqual(self.live, self.live_before)

    def test_failed_rotation_is_retried(self):
        self.fail_next.add("rotate")
        self.assertEqual(self.update(self.initial), 1)
        self.assertEqual(self.update(self.initial), 0)
        self.assertEqual(self.calls, ["rotate", "rotate"])
        self.assertEqual(self.rotation_count, 2)

    def test_only_current_and_previous_versions_remain(self):
        for version in (2, 3, 4):
            self.assertEqual(self.update(Release(version), day=version), 0)
        for source in updater.CATEGORIES:
            parent = self.current(source).parent
            self.assertEqual({p.resolve() for p in parent.glob("version-*")},
                             {(parent / "current").resolve(), (parent / "previous").resolve()})
            self.assertEqual(json.loads((parent / "previous" / "metadata.json").read_text())["tag"], "3")


if __name__ == "__main__":
    unittest.main()
