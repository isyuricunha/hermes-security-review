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
    def test_distributed_plugin_passes_native_install_scan(self):
        from hermes_cli.plugins_install_scan import scan_plugin
        from shutil import copy2, copytree
        source = Path(__file__).parent
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp)
            for path in source.glob("*.py"):
                copy2(path, candidate)
            copy2(source / "plugin.yaml", candidate)
            copytree(source / "skills", candidate / "skills")
            report = scan_plugin(candidate, "community/security-review")
            self.assertEqual(report.verdict, "safe", [item.pattern_id for item in report.findings])

    def test_native_path_and_egress_helpers(self):
        from compat_plugin import host, core
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.py"
            self.assertEqual(host.resolve_tool_path(str(path), "fixture"), str(path))
        self.assertEqual(host.egress_redactor()("Plain review"), "Plain review")
        self.assertNotIn("synthetic-fixture-secret", host.egress_redactor()("Bearer synthetic-fixture-secret"))
        self.assertEqual(core.classify_git("git commit -m fixture"), "commit")
        self.assertEqual(core.classify_git("git push"), "push")

    def test_zero_hook_budget_disables_only_the_turn_end_layer(self):
        from compat_plugin import core
        base = core.Settings()
        with patch.object(plugin, "_verify_budget", return_value=0):
            current = plugin._effective_settings(base)
        self.assertTrue(base.stop_review)
        self.assertFalse(current.stop_review)
        self.assertTrue(current.commit_review and current.push_review and current.project_patterns)
        guide = plugin._guide(current)
        self.assertIn("Turn-end diff review is off", guide)
        self.assertIn("commit", guide)
        self.assertIn("push", guide)

    def test_guide_reflects_settings_without_promising_success(self):
        from compat_plugin import core
        with patch.object(plugin, "_verify_budget", return_value=2):
            current = plugin._effective_settings(core.Settings(commit_review=False, push_review=False))
            self.assertTrue(current.stop_review)
            self.assertFalse(plugin._effective_settings(core.Settings(stop_review=False)).stop_review)
        self.assertIn("eligible", plugin._guide(current))
        self.assertNotIn("commit", plugin._guide(current))
        self.assertNotIn("push", plugin._guide(current))
        self.assertEqual(plugin._guide(core.Settings(enabled=False)), "")
        self.assertIn("evidence", plugin._guide(current))

    def test_missing_runtime_metadata_preserves_configured_reviews(self):
        from compat_plugin import core
        with patch.object(plugin, "_verify_budget", return_value=None):
            self.assertTrue(plugin._effective_settings(core.Settings()).stop_review)
            self.assertFalse(plugin._effective_settings(core.Settings(stop_review=False)).stop_review)

class ProfileFallbackTests(unittest.TestCase):
    def test_registration_keeps_findings_prefix_local(self):
        from unittest.mock import Mock
        ctx = Mock()
        ctx.get_config.side_effect = lambda key, default: "Local note. " if key == "reminder_prefix" else default
        with patch.object(plugin.core, "Coordinator") as ctor:
            plugin.register(ctx)
        self.assertEqual(ctor.call_args.kwargs["reminder_prefix"], "Local note. ")
        self.assertIsNotNone(ctx.register_hook.call_args)
