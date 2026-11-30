"""Offline acceptance tests. Run from ru: python3 -m unittest -v test_ad_update."""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from http.client import IncompleteRead
import io
import os
from pathlib import Path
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


class RefreshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "adlists"
        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.multiple(updater, ADGUARD_MIN_RULES=10, STEVENBLACK_MIN_RULES=2))
        if os.name != "posix":
            patches.enter_context(patch.object(updater, "update_lock", lambda _: nullcontext()))
            patches.enter_context(patch.object(updater, "sync_directory"))
        self.live = []
        self.output = io.StringIO()

    def lists(self):
        return {name: updater.existing_file(self.directory / name) for name in (ADGUARD, HOSTS)}

    def restart(self):
        self.live.append(self.lists())

    def update(self, adguard_data, hosts_data, restart=None):
        inputs = dict(zip((updater.ADGUARD_URL, updater.STEVENBLACK_URL), (adguard_data, hosts_data)))

        def download(url):
            result = inputs[url]
            if isinstance(result, Exception):
                raise result
            return result

        with patch.object(updater, "download", side_effect=download) as fetch:
            with redirect_stdout(self.output), redirect_stderr(self.output):
                status = updater.run(self.directory, restart)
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

    def test_only_the_valid_source_advances(self):
        for bad_source in (ADGUARD, HOSTS):
            with self.subTest(bad_source=bad_source):
                self.live.clear()
                old = self.bootstrap()
                incoming = {ADGUARD: adguard(2), HOSTS: stevenblack(2)}
                incoming[bad_source] = OSError("unavailable")
                self.assertEqual(self.update(incoming[ADGUARD], incoming[HOSTS], self.restart), 1)
                new = self.lists()
                self.assertEqual(new[bad_source], old[bad_source])
                good_source = HOSTS if bad_source == ADGUARD else ADGUARD
                self.assertNotEqual(new[good_source], old[good_source])
                self.assertEqual(self.live, [new])

    def test_invalid_large_shrink_and_incomplete_hosts_keep_both_versions(self):
        old = self.bootstrap()
        self.assertEqual(self.update(adguard(2, count=15), stevenblack(2, declared=4), self.restart), 1)
        self.assertEqual(self.lists(), old)
        self.assertEqual(self.live, [])
        self.assertIn("shrank by more than 20%", self.output.getvalue())
        self.assertIn("3 of 4", self.output.getvalue())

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

    def test_failed_dns_health_check_rolls_back_and_rechecks(self):
        old = self.bootstrap()

        def failed_once():
            self.restart()
            if len(self.live) == 1:
                raise subprocess.CalledProcessError(1, "apply-data")

        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(2), stevenblack(2), failed_once)
        self.assertNotEqual(self.live[0], old)
        self.assertEqual(self.live[1], old)
        self.assertEqual(self.lists(), old)
        self.assertFalse((self.directory / updater.PENDING).exists())

    def test_rollback_of_failed_first_live_install_restores_absence(self):
        def failed_start():
            self.restart()
            raise subprocess.CalledProcessError(1, "apply-data")

        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(), stevenblack(), failed_start)
        self.assertEqual(len(self.live), 1)
        self.assertEqual(self.lists(), {ADGUARD: None, HOSTS: None})
        self.assertFalse((self.directory / updater.PENDING).exists())

    def test_retry_recovers_journal_before_fetch(self):
        old = self.bootstrap()
        self.restart = MagicMock(side_effect=subprocess.CalledProcessError(1, "apply-data"))
        with self.assertRaises(subprocess.CalledProcessError):
            self.update(adguard(2), stevenblack(2), self.restart)
        self.assertEqual(self.lists(), old)
        self.assertTrue((self.directory / updater.PENDING).exists())
        self.restart.side_effect = None
        self.restart.reset_mock()
        self.assertEqual(self.update(OSError("offline"), OSError("offline"), self.restart), 1)
        self.restart.assert_called_once_with()
        self.assertFalse((self.directory / updater.PENDING).exists())
        self.assertEqual(self.lists(), old)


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
