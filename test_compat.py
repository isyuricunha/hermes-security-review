"""Offline regression checks for the installed Hermes plugin contract."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import tempfile
import os

spec = importlib.util.spec_from_file_location("compat_plugin", Path(__file__).with_name("__init__.py"), submodule_search_locations=[str(Path(__file__).parent)])
plugin = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = plugin
spec.loader.exec_module(plugin)

class CompatibilityTests(unittest.TestCase):
    def test_native_path_and_egress_helpers(self):
        from compat_plugin import host, core
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.py"
            self.assertEqual(host.resolve_tool_path(str(path), "fixture"), str(path))
        self.assertEqual(host.egress_redactor()("Plain review"), "Plain review")
        self.assertNotIn("synthetic-fixture-secret", host.egress_redactor()("Bearer synthetic-fixture-secret"))
        self.assertEqual(core.classify_git("git commit -m fixture"), "commit")
        self.assertEqual(core.classify_git("git push"), "push")
