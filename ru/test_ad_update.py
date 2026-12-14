"""Offline acceptance tests. Run from ru: python3 -m unittest -v test_ad_update."""

from contextlib import redirect_stderr, redirect_stdout
from http.client import IncompleteRead
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import ad_update as updater


ADGUARD = "adguard.txt"
HOSTS = "stevenblack.txt"


def adguard(version=1, count=30, header_version=None):
    rules = [f"||ads{i}.v{version}.example^" for i in range(count)]
    rules += [
        "||ads-*.example^", "@@||allowed.example^|", r"/^counter[0-9]+\.example$/",
        "||priority.example^$important", "||disabled.example^$badfilter",
    ]
    return "\r\n".join(["! Title: AdGuard DNS filter", f"! Version: {header_version or version}", "", *rules]).encode()


def stevenblack(version=1, count=3, declared=None):
    records = [f"0.0.0.0\tAd_{i}.v{version}.EXAMPLE # comment" for i in reversed(range(count))]
    return "\n".join([
        "# Title: StevenBlack/hosts", f"# Number of unique domains: {count if declared is None else declared}",
        "127.0.0.1 localhost localhost.localdomain", "fe80::1%lo0 localhost", "0.0.0.0 0.0.0.0",
        *records, "# comment", "",
    ]).encode()


@unittest.skipUnless(os.name == "posix", "requires Linux file locks and filesystem operations")
class RefreshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "adlists"
        self.live = []
        self.output = io.StringIO()

    def lists(self):
        active = updater.active_snapshot(self.directory) or self.directory
        return {name: updater.existing_file(active / name) for name in (ADGUARD, HOSTS)}

    def restart(self):
        self.live.append(self.lists())

    def update(self, adguard_data, hosts_data, restart=None, preflight=None):
        inputs = dict(zip((updater.ADGUARD_URL, updater.STEVENBLACK_URL), (adguard_data, hosts_data)))

        def download(url):
            result = inputs[url]
            if isinstance(result, Exception):
                raise result
            return result

        with patch.object(updater, "download", side_effect=download) as fetch:
            with redirect_stdout(self.output), redirect_stderr(self.output):
                check = preflight if preflight is not None else (updater.snapshot_pair if restart is not None else None)
                status = updater.run(self.directory, restart, check)
            self.assertEqual([call.args[0] for call in fetch.call_args_list], list(inputs))
        return status

    def bootstrap(self):
        self.assertEqual(self.update(adguard(), stevenblack()), 0)
        return self.lists()

    def test_bootstrap_preserves_adguard_rules_and_removes_hosts_preamble(self):
        lists = self.bootstrap()
        self.assertEqual(self.live, [])
        self.assertIn(b"@@||allowed.example^|\n", lists[ADGUARD])
        self.assertIn(b"||ads-*.example^\n", lists[ADGUARD])
        self.assertIn(rb"/^counter[0-9]+\.example$/" + b"\n", lists[ADGUARD])
        self.assertIn(b"$important\n", lists[ADGUARD])
        self.assertIn(b"$badfilter\n", lists[ADGUARD])
        self.assertNotIn(b"\r", lists[ADGUARD])
        self.assertNotIn(b"! Version:", lists[ADGUARD])
        self.assertEqual(lists[HOSTS], b"0.0.0.0 ad_0.v1.example\n0.0.0.0 ad_1.v1.example\n0.0.0.0 ad_2.v1.example\n")

    def test_does_not_activate_partial_bootstrap(self):
        self.assertEqual(self.update(adguard(), OSError("unavailable"), self.restart), 1)
        self.assertEqual(self.lists(), {ADGUARD: None, HOSTS: None})
        self.assertEqual(self.live, [])

    def test_bootstrap_cli_requires_parseable_sources_before_publishing(self):
        args = ["ad_update.py", "--no-restart", "--directory", str(self.directory),
                "--mosdns", "/opt/test/mosdns"]
        bad = b"! Title: AdGuard DNS filter\n||ads.example^$unknownmodifier\n"

        def check(command, **kwargs):
            self.assertEqual(command[:2], ["/opt/test/mosdns", "check-adlists"])
            self.assertTrue(kwargs["check"])
            self.assertIsNone(updater.active_snapshot(self.directory))
            self.assertIn(b"$unknownmodifier", updater.snapshot_pair(command[2])[ADGUARD])
            raise subprocess.CalledProcessError(1, command)

        with patch("sys.argv", args), patch.object(updater, "download", side_effect=[bad, stevenblack()]), \
                patch.object(subprocess, "run", side_effect=check) as validate, \
                redirect_stdout(self.output), redirect_stderr(self.output):
            self.assertEqual(updater.main(), 1)
        validate.assert_called_once()
        self.assertIsNone(updater.active_snapshot(self.directory))

    def test_only_the_valid_source_advances(self):
        self.bootstrap()
        for version, bad_source in enumerate((ADGUARD, HOSTS), 2):
            with self.subTest(bad_source=bad_source):
                self.live.clear()
                old = self.lists()
                incoming = {ADGUARD: adguard(version), HOSTS: stevenblack(version)}
                incoming[bad_source] = OSError("unavailable")
                self.assertEqual(self.update(incoming[ADGUARD], incoming[HOSTS], self.restart), 1)
                new = self.lists()
                self.assertEqual(new[bad_source], old[bad_source])
                good_source = HOSTS if bad_source == ADGUARD else ADGUARD
                self.assertNotEqual(new[good_source], old[good_source])
                self.assertEqual(self.live, [new])

    def test_large_valid_shrink_replaces_rules_while_incomplete_hosts_keep_previous(self):
        old = self.bootstrap()
        self.assertEqual(self.update(adguard(2, count=15), stevenblack(2, declared=4), self.restart), 1)
        new = self.lists()
        self.assertIn(b"||ads0.v1.example^\n", old[ADGUARD])
        self.assertNotIn(b"||ads0.v1.example^\n", new[ADGUARD])
        self.assertIn(b"||ads0.v2.example^\n", new[ADGUARD])
        self.assertEqual(new[HOSTS], old[HOSTS])
        self.assertEqual(self.live, [new])
        self.assertIn("shrank by more than 20%", self.output.getvalue())
        self.assertIn("3 of 4", self.output.getvalue())

    def test_changes_in_rule_mix_and_small_nonempty_sources_apply(self):
        self.bootstrap()
        regex = rb"/^track[0-9]+\.example$/"
        self.assertEqual(self.update(b"! Title: AdGuard DNS filter\n" + regex,
                                     stevenblack(2, count=1), self.restart), 0)
        self.assertEqual(self.lists()[ADGUARD], regex + b"\n")
        self.assertEqual(self.lists()[HOSTS], b"0.0.0.0 ad_0.v2.example\n")

    def test_header_only_sources_keep_last_good(self):
        old = self.bootstrap()
        self.assertEqual(self.update(b"! Title: AdGuard DNS filter\n! comment",
                                     stevenblack(count=0), self.restart), 1)
        self.assertEqual(self.lists(), old)
        self.assertEqual(self.live, [])

    def test_empty_and_html_responses_keep_both_versions(self):
        old = self.bootstrap()
        self.assertEqual(self.update(b"", b"<html>Service unavailable</html>", self.restart), 1)
        self.assertEqual(self.lists(), old)
        self.assertEqual(self.live, [])

    def test_only_rule_changes_restart_once(self):
        old = self.bootstrap()
        self.assertEqual(self.update(adguard(header_version=2), stevenblack(), self.restart), 0)
        self.assertEqual(self.live, [])
        self.assertEqual(self.lists(), old)
        self.assertEqual(self.update(adguard(2), stevenblack(2), self.restart), 0)
        self.assertEqual(self.live, [self.lists()])
        self.assertNotEqual(self.lists(), old)

    def test_preflight_sees_the_complete_candidate_before_selection(self):
        old = self.bootstrap()
        old_path = updater.active_snapshot(self.directory)
        restart = MagicMock()

        def preflight(candidate):
            self.assertEqual(self.lists(), old)
            self.assertFalse((self.directory / updater.ACTIVATION).exists())
            self.assertEqual(updater.active_snapshot(self.directory), old_path)
            pair = updater.snapshot_pair(candidate)
            self.assertIn(b"||ads0.v2.example^\n", pair[ADGUARD])
            self.assertEqual(pair[HOSTS], old[HOSTS])
            raise RuntimeError("candidate failed preflight")

        with self.assertRaisesRegex(RuntimeError, "candidate failed preflight"):
            self.update(adguard(2), OSError("offline"), restart, preflight)
        restart.assert_not_called()
        self.assertEqual(self.lists(), old)
        self.assertEqual(list((self.directory / updater.SNAPSHOTS).iterdir()), [old_path])

    def assert_preflight_fallback(self, accepted, selected):
        old = self.bootstrap()
        old_path = updater.active_snapshot(self.directory)
        removed = {ADGUARD: b"||ads0.v1.example^\n", HOSTS: b"0.0.0.0 ad_0.v1.example\n"}
        added = {ADGUARD: b"||fresh-adguard.example^\n", HOSTS: b"0.0.0.0 fresh-hosts.example\n"}
        new = {name: content.replace(removed[name], added[name]) for name, content in old.items()}
        new[HOSTS] = b"".join(sorted(new[HOSTS].splitlines(keepends=True)))
        single = {name: {**old, name: new[name]} for name in updater.SOURCES}
        checked = []

        def preflight(candidate):
            self.assertEqual(updater.active_snapshot(self.directory), old_path)
            self.assertEqual(self.lists(), old)
            self.assertFalse((self.directory / updater.ACTIVATION).exists())
            pair = updater.snapshot_pair(candidate)
            checked.append(pair)
            if pair not in [single[name] for name in accepted]:
                raise RuntimeError("candidate failed preflight")

        adguard_data = b"! Title: AdGuard DNS filter\n" + new[ADGUARD]
        hosts_data = stevenblack().replace(b"Ad_0.v1.EXAMPLE", b"Fresh-hosts.example")
        self.assertEqual(self.update(adguard_data, hosts_data, self.restart, preflight), 1)
        self.assertEqual(checked, [new, *single.values()])
        self.assertFalse((self.directory / updater.ACTIVATION).exists())
        if selected is None:
            self.assertEqual(self.live, [])
            self.assertEqual(self.lists(), old)
            self.assertEqual(updater.active_snapshot(self.directory), old_path)
            self.assertEqual(list((self.directory / updater.SNAPSHOTS).iterdir()), [old_path])
        else:
            self.assertEqual(self.live, [single[selected]])
            new_live = self.lists()
            self.assertEqual(new_live, single[selected])
            self.assertEqual(set(new_live[selected].splitlines()) - set(old[selected].splitlines()),
                             {added[selected].strip()})
            self.assertEqual(set(old[selected].splitlines()) - set(new_live[selected].splitlines()),
                             {removed[selected].strip()})
            self.assertIn(f"{selected}: updated", self.output.getvalue())

    def test_only_adguard_passes_preflight_with_the_other_previous_list(self):
        self.assert_preflight_fallback((ADGUARD,), ADGUARD)

    def test_only_stevenblack_passes_preflight_with_the_other_previous_list(self):
        self.assert_preflight_fallback((HOSTS,), HOSTS)

    def test_no_source_passes_preflight_with_the_other_previous_list(self):
        self.assert_preflight_fallback((), None)

    def test_both_sources_pass_separately_and_first_source_wins(self):
        self.assert_preflight_fallback(tuple(updater.SOURCES), next(iter(updater.SOURCES)))

    def test_failed_pointer_selection_does_not_restart_the_service(self):
        old = self.bootstrap()
        restart = MagicMock()
        with patch.object(updater, "select_snapshot", side_effect=OSError("cannot select new snapshot")):
            with self.assertRaisesRegex(OSError, "cannot select new snapshot"):
                self.update(adguard(2), stevenblack(2), restart)
        restart.assert_not_called()
        self.assertEqual(self.lists(), old)
        self.assertFalse((self.directory / updater.ACTIVATION).exists())

    def test_bootstrap_mode_cannot_replace_an_existing_snapshot(self):
        old = self.bootstrap()
        with self.assertRaisesRegex(ValueError, "initial setup"):
            self.update(adguard(2), stevenblack(2))
        self.assertEqual(self.lists(), old)

    def test_failed_dns_health_check_rolls_back_and_rechecks(self):
        old = self.bootstrap()
        preflight = MagicMock(side_effect=updater.snapshot_pair)

        def failed_once():
            self.restart()
            if len(self.live) == 1:
                raise subprocess.CalledProcessError(1, "apply-data")

        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(2), stevenblack(2), failed_once, preflight)
        preflight.assert_called_once()
        self.assertEqual(len(self.live), 2)
        self.assertNotEqual(self.live[0], old)
        self.assertEqual(self.live[1], old)
        self.assertEqual(self.lists(), old)
        self.assertFalse((self.directory / updater.ACTIVATION).exists())

    def test_rollback_of_failed_first_live_install_restores_absence(self):
        def failed_start():
            self.restart()
            raise subprocess.CalledProcessError(1, "apply-data")

        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(), stevenblack(), failed_start)
        self.assertEqual(len(self.live), 1)
        self.assertEqual(self.lists(), {ADGUARD: None, HOSTS: None})
        self.assertFalse((self.directory / updater.ACTIVATION).exists())
        self.assertFalse((self.directory / updater.CURRENT).is_symlink())

    def test_retry_recovers_journal_before_fetch(self):
        old = self.bootstrap()
        self.restart = MagicMock(side_effect=subprocess.CalledProcessError(1, "apply-data"))
        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(2), stevenblack(2), self.restart)
        self.assertEqual(self.lists(), old)
        self.assertTrue((self.directory / updater.ACTIVATION).exists())
        self.restart.side_effect = None
        self.restart.reset_mock()
        self.assertEqual(self.update(OSError("offline"), OSError("offline"), self.restart), 1)
        self.restart.assert_called_once_with()
        self.assertFalse((self.directory / updater.ACTIVATION).exists())
        self.assertEqual(self.lists(), old)

    def test_resume_activation_when_killed_after_current_switch(self):
        self.bootstrap()
        previous = updater.active_snapshot(self.directory)
        payloads = {ADGUARD: adguard(2), HOSTS: stevenblack(2)}
        expected = {name: ("\n".join(normalize(payloads[name])) + "\n").encode()
                    for name, (_, normalize) in updater.SOURCES.items()}
        candidate = updater.save_snapshot(self.directory, expected)
        updater.write_activation(self.directory, candidate, previous)
        updater.select_snapshot(self.directory, candidate)
        self.assertEqual(updater.read_pair(self.directory), expected)
        preflight = MagicMock()
        self.assertEqual(self.update(adguard(2), stevenblack(2), self.restart, preflight), 0)
        preflight.assert_not_called()
        self.assertEqual(self.live, [expected])
        self.assertFalse((self.directory / updater.ACTIVATION).exists())

    def test_startup_pins_previous_if_killed_before_rollback_switch(self):
        old = self.bootstrap()
        previous = updater.active_snapshot(self.directory)
        failed = updater.save_snapshot(self.directory, {ADGUARD: b"failed adguard\n", HOSTS: b"failed hosts\n"})
        updater.select_snapshot(self.directory, failed)
        updater.write_activation(self.directory, failed, previous, rollback=True)
        self.assertEqual(updater.active_snapshot(self.directory), failed)
        self.assertEqual(updater.read_pair(self.directory), old)
        self.assertEqual(self.update(OSError("offline"), OSError("offline"), self.restart), 1)
        self.assertEqual(self.live, [old])
        self.assertEqual(updater.active_snapshot(self.directory), previous)
        self.assertFalse((self.directory / updater.ACTIVATION).exists())

    def legacy_fixture(self, prior_adguard=True):
        self.directory.mkdir()
        pending = self.directory / updater.PENDING
        pending.mkdir()
        (pending / "manifest.json").write_text(json.dumps({"files": {ADGUARD: prior_adguard}, "restart": True}))
        (pending / ADGUARD).write_bytes(b"old adguard\n")
        (self.directory / ADGUARD).write_bytes(b"uncommitted adguard\n")
        (self.directory / HOSTS).write_bytes(b"unchanged hosts\n")

    def test_migration_adopts_a_complete_saved_pair_without_network_or_restart(self):
        self.legacy_fixture()
        expected = {ADGUARD: b"old adguard\n", HOSTS: b"unchanged hosts\n"}
        self.assertEqual(updater.read_pair(self.directory), expected)
        with patch.object(updater, "download") as fetch, redirect_stdout(self.output):
            self.assertEqual(updater.run(self.directory, None, migrate_only=True), 0)
            active = updater.active_snapshot(self.directory)
            self.assertEqual(updater.run(self.directory, None, migrate_only=True), 0)
        fetch.assert_not_called()
        self.assertEqual(updater.active_snapshot(self.directory), active)
        self.assertEqual(self.lists(), expected)
        self.assertEqual([(self.directory / name).read_bytes() for name in expected], list(expected.values()))
        self.assertTrue(all((self.directory / name).is_symlink() for name in expected))
        self.assertFalse((self.directory / updater.PENDING).exists())

    def test_startup_and_migration_refuse_incomplete_legacy_rollback(self):
        self.legacy_fixture(prior_adguard=False)
        with self.assertRaisesRegex(ValueError, "no complete"):
            updater.read_pair(self.directory)
        with patch.object(updater, "download") as fetch:
            with self.assertRaisesRegex(ValueError, "no complete"):
                updater.run(self.directory, None, migrate_only=True)
        fetch.assert_not_called()
        self.assertTrue((self.directory / updater.PENDING).exists())
        self.assertIsNone(updater.active_snapshot(self.directory))

    def test_runtime_keeps_both_selected_files_after_the_snapshot_is_pruned(self):
        old = self.bootstrap()
        old_path = updater.active_snapshot(self.directory)
        runtime = self.directory.parent / "runtime"
        runtime.mkdir()
        config = self.directory.parent / "mosdns.yaml"
        config.write_text("matches:\n  - ad_blocked /var/lib/awg-geo/adlists\n", encoding="utf-8")
        prepare = runpy.run_path(str(Path(__file__).with_name("templates") / "apply-data.in"))["prepare_dns"]
        prepare.__globals__.update(ROOT=self.directory.parent, DNS_RUNTIME=runtime, CONFIG=config)
        prepare()
        self.assertIn(f'ad_blocked {runtime}/adlists', (runtime / "mosdns.yaml").read_text())
        self.assertEqual(self.update(adguard(2), stevenblack(2), self.restart), 0)
        self.assertEqual(self.update(adguard(3), stevenblack(3), self.restart), 0)
        self.assertFalse(old_path.exists())
        self.assertEqual(updater.snapshot_pair(runtime / "adlists"), old)


class DownloadTests(unittest.TestCase):
    def response(self, data, status=200, headers=None):
        response = MagicMock(status=status, headers=headers if headers is not None else {})
        response.__enter__.return_value = response
        if isinstance(data, Exception):
            response.read.side_effect = data
        else:
            response.read.return_value = data
        return response

    def test_valid_download(self):
        with patch.object(updater, "urlopen", return_value=self.response(b"ok", headers={"Content-Length": "2"})):
            self.assertEqual(updater.download(updater.ADGUARD_URL), b"ok")

    def test_partial_or_invalid_transfers(self):
        for data, status, headers in (
            (b"ok", 206, {"Content-Range": "bytes 0-1/50"}),
            (b"ok", 200, {"Content-Length": "50"}),
            (b"", 200, {}),
            (IncompleteRead(b"partial"), 200, {}),
        ):
            with self.subTest(data=data, status=status), patch.object(
                updater, "urlopen", return_value=self.response(data, status, headers),
            ):
                with self.assertRaises((ValueError, IncompleteRead)):
                    updater.download(updater.ADGUARD_URL)


if __name__ == "__main__":
    unittest.main()
