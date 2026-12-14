"""Shutdown snapshots must survive loss of the project's nftables table."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.snapshot = runpy.run_path(str(Path(__file__).with_name("templates") / "apply-data.in"))["shutdown_snapshot"]
        self.snapshot.__globals__["ROOT"] = Path(temp.name)
        self.saved = Path(temp.name) / "dns-sets.json"
        self.saved.write_text('{"a":["192.0.2.1"],"b":[]}')

    def test_missing_table_keeps_last_checkpoint(self):
        tables = {"nftables": [{"table": {"family": "ip", "name": "awg_geo"}}]}
        before = self.saved.read_bytes()
        with patch.object(subprocess, "check_output", return_value=json.dumps(tables)) as query:
            self.snapshot()
        query.assert_called_once()
        self.assertEqual(self.saved.read_bytes(), before)

    def test_table_lookup_error_is_reported(self):
        with patch.object(subprocess, "check_output", side_effect=subprocess.CalledProcessError(1, "nft")):
            with self.assertRaises(subprocess.CalledProcessError):
                self.snapshot()

    def test_existing_table_is_saved(self):
        tables = {"nftables": [{"table": {"family": "inet", "name": "awg_geo"}}]}
        data = {"nftables": [{"set": {"elem": ["192.0.2.2"]}}]}
        with patch.object(subprocess, "check_output", side_effect=[json.dumps(x) for x in (tables, data, data)]):
            self.snapshot()
        self.assertEqual(json.loads(self.saved.read_text()), {"a": ["192.0.2.2"], "b": ["192.0.2.2"]})
