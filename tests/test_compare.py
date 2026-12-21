"""Tests for bounded, read-only DriverLens baseline comparison."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from driverlens.compare import BaselineError, compare_reports, load_baseline
from driverlens.cli import main
from driverlens.core import build_report, render_html, render_text
from unittest.mock import patch


def report():
    return {
        "application": "DriverLens", "version": "0.7.0", "schema_version": 6,
        "generated_at": "2026-01-01T00:00:00+00:00",
        "system": {"kernel": "6.12.0"},
        "pci": [{"id": "0000:00:02.0", "vendor_id": "8086", "device_id": "1234", "driver": "i915", "driver_module": "i915"}],
        "usb": {"device_details": [{"id": "1-1", "vendor_id": "1234", "product_id": "5678"}],
                "interface_details": [{"id": "1-1:1.0", "driver": "usbhid"}]},
        "module_audit": {"modules": [{"name": "i915"}, {"name": "usbhid"}]},
    }


class CompareTests(unittest.TestCase):
    def test_unchanged_reports_have_no_drift(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["generated_at"] = "2026-01-02T00:00:00+00:00"
        result = compare_reports(old, current)
        self.assertEqual(result["status"], "UNCHANGED")
        self.assertEqual(result["summary"]["total_changes"], 0)

    def test_pci_usb_driver_and_kernel_changes_are_reported(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["pci"][0]["driver"] = "nouveau"
        current["pci"].append({"id": "0000:03:00.0", "vendor_id": "10de", "device_id": "1c82", "driver": "nouveau"})
        current["usb"]["device_details"] = []
        current["usb"]["interface_details"][0]["driver"] = "hid_generic"
        current["system"]["kernel"] = "6.13.0"
        current["module_audit"]["modules"].append({"name": "nouveau"})
        result = compare_reports(old, current)
        self.assertEqual(result["status"], "CHANGED")
        self.assertEqual(result["summary"]["pci_added"], 1)
        self.assertEqual(result["summary"]["pci_driver_changed"], 1)
        self.assertEqual(result["summary"]["usb_removed"], 1)
        self.assertEqual(result["summary"]["usb_interface_driver_changed"], 1)
        self.assertEqual(result["summary"]["kernel_changed"], 1)
        self.assertEqual(result["summary"]["modules_added"], 1)

    def test_module_changes_are_skipped_if_module_audit_missing(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["module_audit"] = None
        result = compare_reports(old, current)
        self.assertFalse(result["modules_compared"])

    def test_change_output_is_bounded(self):
        old = report()
        current = json.loads(json.dumps(old))
        old["pci"] = []
        current["pci"] = [{"id": f"0000:{i:02x}:00.0"} for i in range(130)]
        result = compare_reports(old, current)
        self.assertEqual(result["summary"]["reported_changes"], 100)
        self.assertEqual(result["summary"]["omitted_changes"], 30)
        self.assertEqual(result["summary"]["pci_added"], 130)

    def test_load_valid_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps(report()), encoding="utf-8")
            self.assertEqual(load_baseline(path)["version"], "0.7.0")

    def test_reject_non_driverlens_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps({"application": "Other"}), encoding="utf-8")
            with self.assertRaises(BaselineError):
                load_baseline(path)

    def test_reject_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(BaselineError):
                load_baseline(path)

    def test_reject_oversized_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_bytes(b" " * (5 * 1024 * 1024 + 1))
            with self.assertRaises(BaselineError):
                load_baseline(path)

    def test_reject_malformed_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = report()
            data["pci"] = {}
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(BaselineError):
                load_baseline(path)


    def test_cli_compare_fail_on_change_returns_one(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["pci"][0]["driver"] = "nouveau"
        current["summary"] = {"status": "OK"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps(old), encoding="utf-8")
            with patch("driverlens.cli.build_report", return_value=current), patch("sys.stdout.isatty", return_value=False):
                code = main(["--compare-report", str(path), "--fail-on-change", "--json"])
        self.assertEqual(code, 1)

    def test_cli_compare_saves_comparison_in_current_report(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["summary"] = {"status": "OK"}
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            output = Path(tmp) / "current.json"
            baseline.write_text(json.dumps(old), encoding="utf-8")
            with patch("driverlens.cli.build_report", return_value=current), patch("sys.stdout.isatty", return_value=False):
                code = main(["--compare-report", str(baseline), "--save-report", str(output), "--json"])
            self.assertEqual(code, 0)
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved["comparison"]["status"], "UNCHANGED")

    def test_cli_rejects_invalid_baseline_with_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("not json", encoding="utf-8")
            with patch("driverlens.cli.build_report", return_value=report()):
                code = main(["--compare-report", str(path), "--json"])
        self.assertEqual(code, 2)

    def test_change_counts_include_identity_changes(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["pci"][0]["device_id"] = "9999"
        current["usb"]["device_details"][0]["product_id"] = "abcd"
        result = compare_reports(old, current)
        self.assertEqual(result["summary"]["pci_identity_changed"], 1)
        self.assertEqual(result["summary"]["usb_identity_changed"], 1)
        self.assertEqual(result["summary"]["total_changes"], 2)



    def test_html_and_text_reports_render_comparison_and_escape_untrusted_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sysfs = root / "sys"
            proc = root / "proc"
            (sysfs / "bus/pci/devices").mkdir(parents=True)
            (sysfs / "bus/usb/devices").mkdir(parents=True)
            proc.mkdir()
            (proc / "modules").write_text("", encoding="utf-8")
            baseline = build_report(sysfs, proc, kernel_lines=[], modules_root=root / "modules")
            current = json.loads(json.dumps(baseline))
            current["pci"] = [{"id": "<script>alert(1)</script>", "vendor_id": "1234", "device_id": "5678", "class_name": "test", "driver": None, "driver_module": None}]
            current["comparison"] = compare_reports(baseline, current)
            html_report = render_html(current)
            text_report = render_text(current, color=False)
            self.assertIn("Baseline comparison", html_report)
            self.assertNotIn("<script>alert(1)</script>", html_report)
            self.assertIn("&lt;script&gt;", html_report)
            self.assertIn("BASELINE COMPARISON — CHANGED", text_report)


    def test_control_characters_are_removed_from_comparison_labels(self):
        old = report()
        current = json.loads(json.dumps(old))
        current["pci"][0]["driver"] = "evil\x1b[31m-driver"
        result = compare_reports(old, current)
        change = result["changes"][0]
        self.assertNotIn("\x1b", change["after"])
        self.assertIn("evil[31m-driver", change["after"])

if __name__ == "__main__":
    unittest.main()
