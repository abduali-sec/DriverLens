import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from driverlens import __version__
from driverlens.core import analyse_kernel_log, build_report, render_html, resolve_modalias, scan_pci, scan_usb
from driverlens.cli import _write_report, _write_html, main
from driverlens.compatibility import analyse_compatibility, inspect_module_vermagic


class DriverLensTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.sysfs = self.root / "sys"
        self.proc = self.root / "proc"
        (self.sysfs / "bus/pci/devices").mkdir(parents=True)
        (self.sysfs / "bus/usb/devices").mkdir(parents=True)
        (self.sysfs / "bus/pci/drivers").mkdir(parents=True)
        self.proc.mkdir()
        (self.proc / "modules").write_text("test_module 1 0 - Live 0x0\n")

    def tearDown(self):
        self.tmp.cleanup()

    def add_pci(self, name="0000:00:02.0", bound=True, class_id="0x030000"):
        target = self.sysfs / "devices/pci0000:00" / name
        target.mkdir(parents=True)
        (target / "vendor").write_text("0x8086")
        (target / "device").write_text("0x1234")
        (target / "subsystem_vendor").write_text("0x1abc")
        (target / "subsystem_device").write_text("0x5678")
        (target / "revision").write_text("0x02")
        (target / "class").write_text(class_id)
        (target / "modalias").write_text("pci:v00008086d00001234")
        if bound:
            driver = self.sysfs / "bus/pci/drivers/test_driver"
            driver.mkdir(parents=True, exist_ok=True)
            (target / "driver").symlink_to(driver)
        (self.sysfs / "bus/pci/devices" / name).symlink_to(target)
        return target

    def test_pci_bound_device_detected(self):
        self.add_pci()
        items = scan_pci(self.sysfs)
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["bound"])
        self.assertEqual(items[0]["driver"], "test_driver")

    def test_pci_unbound_device_is_not_called_broken(self):
        self.add_pci(bound=False)
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        self.assertEqual(report["summary"]["status"], "INFO")
        self.assertEqual(report["summary"]["pci_unbound"], 1)

    def test_pci_class_label(self):
        self.add_pci(class_id="0x020000")
        self.assertEqual(scan_pci(self.sysfs)[0]["class_name"], "Network controller")

    def test_pci_subsystem_ids_and_revision_are_reported(self):
        self.add_pci()
        item = scan_pci(self.sysfs)[0]
        self.assertEqual(item["subsystem_vendor_id"], "1abc")
        self.assertEqual(item["subsystem_device_id"], "5678")
        self.assertEqual(item["revision"], "0x02")

    def test_pci_invalid_hardware_ids_are_omitted(self):
        target = self.add_pci()
        (target / "vendor").write_text("not-hex")
        self.assertIsNone(scan_pci(self.sysfs)[0]["vendor_id"])

    def test_usb_parent_device_and_interface_are_separate(self):
        parent = self.sysfs / "devices/usb1/1-1"
        parent.mkdir(parents=True)
        (parent / "idVendor").write_text("1234")
        (parent / "idProduct").write_text("5678")
        (parent / "manufacturer").write_text("Example")
        (parent / "product").write_text("Test device")
        (self.sysfs / "bus/usb/devices/1-1").symlink_to(parent)
        interface = self.sysfs / "devices/usb1/1-1/1-1:1.0"
        interface.mkdir(parents=True)
        (interface / "modalias").write_text("usb:v1234p5678")
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        result = scan_usb(self.sysfs)
        self.assertEqual(result["devices"], 1)
        self.assertEqual(result["interfaces"], 1)
        self.assertEqual(result["unbound_interfaces"], 1)
        self.assertEqual(result["device_details"][0]["product"], "Test device")
        self.assertEqual(result["interface_details"][0]["parent_id"], "1-1")

    def test_usb_bound_interface(self):
        interface = self.sysfs / "devices/usb1/1-1/1-1:1.0"
        interface.mkdir(parents=True)
        driver = self.sysfs / "bus/usb/drivers/usbhid"
        driver.mkdir(parents=True)
        (interface / "driver").symlink_to(driver)
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        self.assertEqual(scan_usb(self.sysfs)["bound_interfaces"], 1)

    def test_deep_mode_resolves_modalias_candidates(self):
        self.add_pci(bound=False)
        with patch("driverlens.core.resolve_modalias", return_value=["i915"]):
            items = scan_pci(self.sysfs, deep=True)
        self.assertEqual(items[0]["candidate_modules"], ["i915"])

    def test_modalias_resolution_can_report_no_candidates(self):
        self.add_pci(bound=False)
        with patch("driverlens.core.resolve_modalias", return_value=[]):
            items = scan_pci(self.sysfs, deep=True)
        self.assertEqual(items[0]["candidate_modules"], [])

    def test_driver_module_name_is_reported_when_sysfs_exposes_it(self):
        target = self.add_pci()
        module = self.sysfs / "module/test_module"
        module.mkdir(parents=True)
        driver = self.sysfs / "bus/pci/drivers/test_driver"
        (driver / "module").symlink_to(module)
        self.assertEqual(scan_pci(self.sysfs)[0]["driver_module"], "test_module")

    def test_kernel_firmware_warning_is_detected(self):
        result = analyse_kernel_log(["iwlwifi: failed to load firmware iwlwifi-test.ucode"])
        self.assertEqual(result["firmware_failure_count"], 1)

    def test_driver_probe_warning_is_detected(self):
        result = analyse_kernel_log(["device 0000:00:02.0: probe failed with error -22"])
        self.assertEqual(result["driver_probe_warning_count"], 1)

    def test_clean_log_has_no_warnings(self):
        result = analyse_kernel_log(["Linux version booted", "system ready"])
        self.assertEqual(result["firmware_failure_count"], 0)
        self.assertEqual(result["driver_probe_warning_count"], 0)

    def test_missing_sysfs_is_fail(self):
        missing = self.root / "missing"
        report = build_report(missing, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        self.assertEqual(report["summary"]["status"], "FAIL")

    def test_report_is_json_serializable(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        encoded = json.dumps(report)
        self.assertIn("DriverLens", encoded)
        self.assertEqual(report["schema_version"], 3)

    def test_save_report_has_private_permissions(self):
        destination = self.root / "report.json"
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        _write_report(report, destination)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        json.loads(destination.read_text())

    def test_html_report_has_private_permissions_and_valid_content(self):
        destination = self.root / "report.html"
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        _write_html(report, destination)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertIn("DriverLens 0.3.0", destination.read_text())

    def test_html_renderer_escapes_hardware_labels(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        report["usb"]["device_details"] = [{
            "id": "1-1", "vendor_id": "1234", "product_id": "5678",
            "product": "<script>alert(1)</script>",
        }]
        rendered = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_save_report_does_not_change_parent_permissions(self):
        parent = self.root / "existing"
        parent.mkdir(mode=0o755)
        os.chmod(parent, 0o755)
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        _write_report(report, parent / "report.json")
        self.assertEqual(parent.stat().st_mode & 0o777, 0o755)

    def test_default_status_for_empty_mock_sysfs_is_info(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        self.assertEqual(report["summary"]["status"], "INFO")

    def test_unsupported_usb_interface_is_informational(self):
        interface = self.sysfs / "devices/usb1/1-1:1.0"
        interface.mkdir(parents=True)
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        self.assertEqual(report["summary"]["status"], "INFO")
        self.assertTrue(any("USB interface" in item for item in report["info"]))

    def test_report_contains_no_hostname_or_network_addresses(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        encoded = json.dumps(report).lower()
        self.assertNotIn('"hostname"', encoded)
        self.assertNotIn('"mac_address"', encoded)
        self.assertNotIn('"ip_address"', encoded)


    def test_modalias_rejects_whitespace(self):
        self.assertIsNone(resolve_modalias("pci: bad alias"))

    def test_modalias_returns_none_when_modprobe_missing(self):
        with patch("driverlens.core.shutil.which", return_value=None):
            self.assertIsNone(resolve_modalias("pci:v00008086d00001234"))

    def test_modalias_parses_candidate_module_names(self):
        fake = type("Result", (), {"returncode": 0, "stdout": "i915\nxe\n"})()
        with patch("driverlens.core.shutil.which", return_value="/sbin/modprobe"), \
             patch("driverlens.core.subprocess.run", return_value=fake):
            self.assertEqual(resolve_modalias("pci:v00008086d00001234"), ["i915", "xe"])

    def test_modalias_timeout_is_nonfatal(self):
        import subprocess
        with patch("driverlens.core.shutil.which", return_value="/sbin/modprobe"), \
             patch("driverlens.core.subprocess.run", side_effect=subprocess.TimeoutExpired("modprobe", 3)):
            self.assertIsNone(resolve_modalias("pci:v00008086d00001234"))

    def test_kernel_module_tree_presence_is_reported(self):
        modules_root = self.root / "modules"
        (modules_root / __import__("platform").release()).mkdir(parents=True)
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=modules_root)
        self.assertTrue(report["system"]["kernel_modules_directory_found"])

    def test_deep_report_records_alias_resolution_mode(self):
        self.add_pci(bound=False)
        with patch("driverlens.core.resolve_modalias", return_value=["i915"]), \
             patch("driverlens.core.shutil.which", return_value="/sbin/modprobe"):
            report = build_report(self.sysfs, self.proc, kernel_lines=[], deep=True, modules_root=self.root / "modules")
        self.assertEqual(report["diagnostics"]["deep_alias_resolution"], "enabled")
        self.assertEqual(report["pci"][0]["candidate_modules"], ["i915"])

    def test_html_report_cli_writes_file(self):
        destination = self.root / "cli-report.html"
        with patch("driverlens.cli.build_report", return_value=build_report(
            self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules"
        )), patch("sys.stdout.isatty", return_value=False):
            code = main(["--html-report", str(destination), "--no-color"])
        self.assertTrue(destination.exists())
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertIn("<!doctype html>", destination.read_text().lower())
        self.assertEqual(code, 0)

    def test_version_is_0_3_0(self):
        self.assertEqual(__version__, "0.3.0")

    def test_empty_inventory_is_info_not_false_clean_compatibility(self):
        result = analyse_compatibility([], {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["status"], "INFO")
        self.assertIn("No PCI/USB", result["recommendations"][0])

    def test_report_contains_compatibility_schema(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        self.assertIn("compatibility", report)
        self.assertEqual(report["compatibility"]["mode"], "basic")
        self.assertIn("compatibility_status", report["summary"])

    def test_bound_device_is_reported_as_driver_bound(self):
        pci = [{
            "id": "0000:00:02.0", "driver": "i915", "driver_module": "i915",
            "modalias_present": True, "candidate_modules": None, "class_name": "Display controller",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=False)
        self.assertEqual(result["devices"][0]["status"], "DRIVER_BOUND")
        self.assertEqual(result["status"], "OK")

    def test_unbound_pci_bridge_is_informational_without_external_driver(self):
        pci = [{
            "id": "0000:00:00.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": [], "class_name": "Bridge",
            "class_id": "0x060000",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "NO_SEPARATE_DRIVER_EXPECTED")
        self.assertEqual(result["status"], "INFO")

    def test_unbound_device_without_alias_is_not_called_broken(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": False, "candidate_modules": None, "class_name": "System peripheral",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "NO_MODALIAS")
        self.assertEqual(result["devices"][0]["severity"], "INFO")

    def test_basic_mode_marks_unbound_device_not_assessed(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": None, "class_name": "Display controller",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=False)
        self.assertEqual(result["devices"][0]["status"], "NOT_ASSESSED")
        self.assertEqual(result["status"], "INFO")

    def test_deep_mode_alias_resolution_unavailable_is_informational(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": None, "class_name": "Display controller",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "ALIAS_UNAVAILABLE")
        self.assertEqual(result["status"], "INFO")

    def test_deep_mode_without_alias_match_returns_warning_not_failure(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": [], "class_name": "Display controller",
        }]
        result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "NO_ALIAS_MATCH")
        self.assertEqual(result["status"], "WARN")

    def test_matching_vermagic_candidate_is_informational(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": ["i915"], "class_name": "Display controller",
        }]
        with patch("driverlens.compatibility.inspect_module_vermagic", return_value={
            "module": "i915", "status": "MATCH", "vermagic": "6.12.0", "reason": None,
        }):
            result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "CANDIDATE_MATCH")
        self.assertEqual(result["status"], "INFO")
        self.assertIn("does not prove", " ".join(result["limitations"]))

    def test_vermagic_mismatch_is_warning(self):
        pci = [{
            "id": "0000:00:02.0", "driver": None, "driver_module": None,
            "modalias_present": True, "candidate_modules": ["bad_module"], "class_name": "Display controller",
        }]
        with patch("driverlens.compatibility.inspect_module_vermagic", return_value={
            "module": "bad_module", "status": "MISMATCH", "vermagic": "6.11.0", "reason": None,
        }):
            result = analyse_compatibility(pci, {"interface_details": []}, "6.12.0", deep=True)
        self.assertEqual(result["devices"][0]["status"], "KERNEL_MISMATCH")
        self.assertEqual(result["status"], "WARN")

    def test_missing_modinfo_is_unverified(self):
        with patch("driverlens.compatibility.shutil.which", return_value=None):
            result = inspect_module_vermagic("i915", "6.12.0")
        self.assertEqual(result["status"], "UNVERIFIED")
        self.assertIsNone(result["vermagic"])

    def test_modinfo_vermagic_is_compared_with_kernel(self):
        fake = type("Result", (), {"returncode": 0, "stdout": "6.12.0 SMP preempt mod_unload\n"})()
        with patch("driverlens.compatibility.shutil.which", return_value="/usr/bin/modinfo"), \
             patch("driverlens.compatibility.subprocess.run", return_value=fake):
            result = inspect_module_vermagic("i915", "6.12.0")
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["vermagic"], "6.12.0")

    def test_modinfo_timeout_is_unverified(self):
        import subprocess
        with patch("driverlens.compatibility.shutil.which", return_value="/usr/bin/modinfo"), \
             patch("driverlens.compatibility.subprocess.run", side_effect=subprocess.TimeoutExpired("modinfo", 3)):
            result = inspect_module_vermagic("i915", "6.12.0")
        self.assertEqual(result["status"], "UNVERIFIED")

    def test_compatibility_flag_requests_deep_analysis(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        with patch("driverlens.cli.build_report", return_value=report) as mocked, \
             patch("sys.stdout.isatty", return_value=False):
            code = main(["--compatibility", "--no-color"])
        mocked.assert_called_once_with(deep=True)
        self.assertEqual(code, 0)

    def test_compatibility_cli_returns_one_for_compatibility_warning(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        report["compatibility"]["status"] = "WARN"
        with patch("driverlens.cli.build_report", return_value=report), \
             patch("sys.stdout.isatty", return_value=False):
            code = main(["--compatibility", "--no-color"])
        self.assertEqual(code, 1)

    def test_html_report_contains_compatibility_section(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        rendered = render_html(report)
        self.assertIn("Driver compatibility", rendered)
        self.assertIn("Candidate matches are evidence only", rendered)


if __name__ == "__main__":
    unittest.main()
