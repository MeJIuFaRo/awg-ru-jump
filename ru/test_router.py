"""Offline tests of the rendered ingress router. No network privileges needed."""
import contextlib
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import io
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import render


ROOT = Path(__file__).resolve().parent
DNS_READY = ["/usr/local/lib/awg-geo/apply-data", "dns-ready"]


class RouterTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        path = Path(work.name)
        render.render(ROOT / "site.example.json", path)
        loader = SourceFileLoader("router", str(path / "router"))
        self.router = module_from_spec(spec_from_loader(loader.name, loader))
        loader.exec_module(self.router)
        self.router.RUN = path
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.stack.enter_context(patch.object(self.router, "call", side_effect=self.command))
        self.stack.enter_context(patch.object(self.router, "container_netns",
                                              side_effect=self.namespace))
        self.stack.enter_context(patch.object(self.router, "rpfilter"))
        self.commands = []
        self.ready = False
        self.has_table = True
        self.nat = [["POSTROUTING", "-s", self.router.NET, "-j", "MASQUERADE"]]
        self.chain = False

    @contextlib.contextmanager
    def namespace(self, optional=False):
        yield ["ns"], "172.29.172.2", "02:00:00:00:00:01", "eth0"

    def command(self, args, *, check=True, data=None):
        self.commands.append(args)
        rc, output = 0, ""
        if args == DNS_READY:
            rc = int(not self.ready)
        elif args == ["nft", "-j", "list", "tables"]:
            tables = [{"table": {"family": "inet", "name": "awg_geo"}}] if self.has_table else []
            output = json.dumps({"nftables": tables})
        elif args[:4] == ["nft", "-j", "list", "set"]:
            if not self.has_table:
                raise RuntimeError("no such table")
            output = json.dumps({"nftables": [{"set": {"name": args[-1], "elem": []}}]})
        elif args[:3] == ["nft", "list", "set"]:
            rc = 1
        elif args[:3] == ["nft", "-f", "-"]:
            self.assertTrue(self.has_table)
        elif args[0] == "iptables":
            rc = int("-C" in args)
        elif args[0] == "ip" or args[:2] == ["ns", "ip"]:
            output = "[]"
        elif args[:2] == ["ns", "iptables-legacy"]:
            rc = 127
        elif args[:2] == ["ns", "iptables"]:
            op, *rest = args[args.index("nat") + 1:]
            if op == "-S":
                rc = int(rest == [self.router.NAT_CHAIN] and not self.chain)
                lines = [["-A", *r] for r in self.nat if not rest or r[0] == rest[0]]
                if self.chain and (not rest or rest == [self.router.NAT_CHAIN]):
                    lines.insert(0, ["-N", self.router.NAT_CHAIN])
                output = "\n".join(map(shlex.join, lines))
            elif op == "-N":
                self.chain = True
            elif op == "-X":
                self.assertFalse(any(rest[0] in r for r in self.nat))
                self.chain = False
            elif op == "-C":
                rc = int(rest not in self.nat)
            elif op == "-D":
                self.nat.remove(rest)
            elif op == "-I":
                self.nat.insert(0, [rest[0], *rest[2:]])
            elif op == "-A":
                self.nat.append(rest)
            else:
                self.fail(args)
        else:
            self.fail(args)
        if check and rc:
            raise RuntimeError(str(args))
        return subprocess.CompletedProcess(args, rc, output, "unavailable" if rc else "")

    def dnats(self):
        return [r for r in self.nat if "DNAT" in r and self.router.TAG in r]

    def test_dns_initial_failure_then_reconcile_and_partial_loss(self):
        self.router.reconcile()
        self.assertEqual(self.dnats(), [])
        self.assertTrue((self.router.RUN / "enabled").exists())
        self.ready = True
        self.router.reconcile()
        self.assertEqual({r[r.index("-p") + 1] for r in self.dnats()}, {"tcp", "udp"})
        self.ready = False
        self.router.reconcile()
        self.assertEqual(len(self.dnats()), 2)
        self.assertEqual(self.commands.count(DNS_READY), 2)
        self.nat.remove(self.dnats()[0])
        self.router.reconcile()
        self.assertEqual(len(self.dnats()), 1)
        self.ready = True
        self.router.reconcile()
        self.assertEqual(len(self.dnats()), 2)
        self.assertEqual(self.commands.count(DNS_READY), 4)

    def test_stop_after_table_loss_is_repeatable_and_preserves_foreign_rules(self):
        self.ready = True
        foreign = ["PREROUTING", "-m", "comment", "--comment", "other", "-j", "DNAT"]
        self.nat.append(foreign)
        original = self.nat.copy()
        self.router.reconcile()
        self.assertEqual(len(self.dnats()), 2)
        self.has_table = False
        self.commands.clear()
        self.router.stop()
        self.router.stop()
        self.assertEqual(original, self.nat)
        self.assertFalse(self.chain)
        self.assertNotIn(DNS_READY, self.commands)
        self.assertFalse(any("reserved" in args for args in self.commands))
        self.assertTrue(any("9164" in args for args in self.commands))

    def test_stop_leaves_foreign_chain_contents_intact(self):
        self.ready = True
        self.router.reconcile()
        foreign = [self.router.NAT_CHAIN, "-m", "comment", "--comment", "other", "-j", "RETURN"]
        self.nat.append(foreign)
        self.router.stop()
        self.assertTrue(self.chain)
        self.assertIn(foreign, self.nat)
        self.assertFalse(any(self.router.TAG in r for r in self.nat))

    def test_failed_nat_inspection_cannot_look_like_a_successful_rollback(self):
        def locked_backend(args, **kwargs):
            if args[:2] == ["ns", "iptables"]:
                return subprocess.CompletedProcess(args, 4, "", "xtables lock busy")
            return subprocess.CompletedProcess(args, 0, "", "")

        with patch.object(self.router, "call", side_effect=locked_backend), \
                self.assertRaisesRegex(RuntimeError, "xtables lock busy"):
            self.router.remove_container_rules(["ns"])

    def test_two_successes_and_two_failures_switch_both_paths(self):
        router = self.router
        (router.RUN / "enabled").touch()
        with patch.object(router, "probe") as probe:
            for passed, expected in ((True, None), (True, 65100), (False, 65100), (False, None)):
                probe.return_value = (passed, "probe")
                router.health()
                self.assertEqual(router.load("health.json")["new_flow_nhid"], expected)

    def test_failed_install_keeps_probe_history_for_switch_to_gre(self):
        router = self.router
        (router.RUN / "enabled").touch()
        router.save("health.json", {"paths": {
            "rn-ipip": {"up": True, "passed": True, "streak": 2},
            "rn-gre": {"up": False, "passed": False, "streak": 2}
        }, "new_flow_nhid": 65101, "timestamp": 1})
        with patch.object(router, "probe", side_effect=lambda dev: (dev == "rn-gre", dev)), \
                patch.object(router, "nextroute", side_effect=[RuntimeError("gone"), None]) as route, \
                patch.object(router, "advertise_exit") as advertise:
            with self.assertRaisesRegex(RuntimeError, "gone"):
                router.health()
            advertise.assert_called_once_with(False)
            self.assertIsNone(router.load("health.json")["new_flow_nhid"])
            self.assertEqual(router.load("health.json")["apply_error"], "gone")
            router.health()
            route.assert_called_with("61570", "default", 65102)
            advertise.assert_called_with(True)
        self.assertEqual(router.load("health.json")["new_flow_nhid"], 65102)
        self.assertNotIn("apply_error", router.load("health.json"))
