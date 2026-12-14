"""Offline DNS fallback and journal tests for the worker run by systemd."""
import base64
import contextlib
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

loader = SourceFileLoader("recover_wgcf", str(Path(__file__).with_name("recover-wgcf-profile")))
worker = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(worker)


class DNSRecoveryTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.state = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.active = self.state / "exit-warp.conf"
        self.source = self.state / "wgcf-profile.conf"
        self.cfg = dict(private=base64.b64encode(b"a" * 32).decode(), peer=base64.b64encode(b"b" * 32).decode(),
                        ip="198.18.8.2", port=2408)
        self.active.write_bytes(worker.active_text(self.cfg, "192.0.2.21"))
        self.original = worker.active_text(dict(self.cfg, port=443), "warp.example").replace(b"Table = off\n", b"")
        self.source.write_bytes(self.original)
        self.endpoint = "192.0.2.21:2408"
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.object(worker, "run", side_effect=self.command))
        stack.enter_context(patch.object(worker, "trial_lock", lambda iface: (self.state / "trial").open("ab")))
        stack.enter_context(patch.object(worker, "link", return_value={"mtu": 1280, "ifindex": 2}))
        stack.enter_context(patch.object(worker, "addresses", return_value={self.cfg["ip"] + "/32"}))

    def command(self, args, **kwargs):
        if args[:2] == ["wgcf", "generate"]:
            raise subprocess.CalledProcessError(1, args)
        if args == ["getent", "ahostsv4", "warp.example"]:
            return b"192.0.2.21 STREAM\n192.0.2.77 STREAM\n"
        if args[0] == "curl":
            if self.endpoint == "192.0.2.77:2408":
                return b"warp=on\n198.18.8.2\n"
            return b"warp=off\n198.18.8.2\n"
        if args in (["wg", "pubkey"], ["wg", "show", "exit-warp", "public-key"]):
            return b"identity\n"
        if args == ["wg", "showconf", "exit-warp"]:
            return b"[Interface]\n" + worker.peer_text(self.cfg, self.endpoint.split(":")[0])
        if args == ["wg", "show", "exit-warp", "endpoints"]:
            return f"{self.cfg['peer']}\t{self.endpoint}\n".encode()
        if args[:-1] == ["wg", "set", "exit-warp", "peer", self.cfg["peer"], "endpoint"]:
            self.endpoint = args[-1]
            return b""
        self.fail(f"Unexpected command: {args[0]}")

    def repair(self):
        with tempfile.TemporaryDirectory(dir=self.state) as work:
            worker.repair("exit-warp", self.active, self.source, "wgcf", "account", self.state, Path(work))

    def test_numeric_endpoint_survives_reload_without_changing_dns_source(self):
        self.repair()
        self.assertEqual(self.endpoint, "192.0.2.77:2408")
        reloaded = worker.settings(self.active.read_bytes(), active=True)
        self.assertEqual(f"{reloaded['host']}:{reloaded['port']}", self.endpoint)
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertFalse((self.state / "pending").exists())

    def test_dns_name_in_active_profile_is_retained(self):
        named = worker.active_text(self.cfg, "warp.example")
        self.active.write_bytes(named)
        self.repair()
        self.assertEqual(self.endpoint, "192.0.2.77:2408")
        self.assertEqual(self.active.read_bytes(), named)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_failure_after_dns_profile_write_rolls_back_disk_and_peer(self):
        old = self.active.read_bytes()
        save = worker.save

        def fail_commit(path, content):
            if path.name == "committed":
                self.assertIn(b"Endpoint = 192.0.2.77:2408", self.active.read_bytes())
                raise OSError("simulated commit failure")
            save(path, content)

        with patch.object(worker, "save", side_effect=fail_commit):
            with self.assertRaisesRegex(OSError, "simulated commit failure"):
                self.repair()
        self.assertEqual(self.endpoint, "192.0.2.21:2408")
        self.assertEqual(self.active.read_bytes(), old)
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertFalse((self.state / "pending").exists())


if __name__ == "__main__":
    unittest.main()
