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
from driverlens.module_audit import audit_loaded_modules
from driverlens.kernel_security import audit_kernel_security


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
        self.assertEqual(report["schema_version"], 7)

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
        self.assertIn("DriverLens 0.8.0", destination.read_text())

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

    def test_version_is_0_8_0(self):
        self.assertEqual(__version__, "0.8.0")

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
        mocked.assert_called_once_with(deep=True, module_audit=False, kernel_security=False, telemetry=False)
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


    def add_module(self, name="test_module", taint=None, version="1.2.3", holders=()):
        module_dir = self.sysfs / "module" / name
        module_dir.mkdir(parents=True, exist_ok=True)
        if taint is not None:
            (module_dir / "taint").write_text(taint)
        if version is not None:
            (module_dir / "version").write_text(version)
        (module_dir / "srcversion").write_text("a1b2c3d4")
        if holders:
            holders_dir = module_dir / "holders"
            holders_dir.mkdir()
            for holder in holders:
                (holders_dir / holder).mkdir()
        return module_dir

    def test_module_audit_reads_version_state_and_holders(self):
        self.add_module(holders=("consumer_a", "consumer_b"))
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["total"], 1)
        self.assertEqual(result["modules"][0]["name"], "test_module")
        self.assertEqual(result["modules"][0]["version"], "1.2.3")
        self.assertEqual(result["modules"][0]["srcversion"], "a1b2c3d4")
        self.assertEqual(result["modules"][0]["holders"], ["consumer_a", "consumer_b"])
        self.assertEqual(result["modules"][0]["state"], "Live")

    def test_module_audit_counts_out_of_tree_marker_as_info(self):
        self.add_module(taint="O")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["out_of_tree"], 1)
        self.assertEqual(result["status"], "INFO")
        self.assertIn("OUT_OF_TREE", result["modules"][0]["taint_markers"])

    def test_module_audit_unsigned_marker_is_warning(self):
        self.add_module(taint="E")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["unsigned"], 1)
        self.assertEqual(result["status"], "WARN")
        self.assertIn("UNSIGNED", result["modules"][0]["taint_markers"])

    def test_module_audit_combines_unsigned_and_out_of_tree_markers(self):
        self.add_module(taint="OE")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["out_of_tree"], 1)
        self.assertEqual(result["summary"]["unsigned"], 1)
        self.assertEqual(result["status"], "WARN")

    def test_module_audit_uses_proc_holders_when_sysfs_holders_missing(self):
        self.add_module()
        (self.proc / "modules").write_text("test_module 4096 2 consumer_a,consumer_b Live 0x0\n")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["modules"][0]["holders"], ["consumer_a", "consumer_b"])

    def test_module_audit_ignores_malformed_and_unsafe_module_names(self):
        (self.proc / "modules").write_text(
            "../bad 1024 1 - Live 0x0\ninvalid_size nope 0 - Live 0x0\ntest_module 1 0 - Live 0x0\n"
        )
        self.add_module()
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual([item["name"] for item in result["modules"]], ["test_module"])

    def test_module_audit_missing_proc_modules_is_informational(self):
        empty_proc = self.root / "no-proc"
        empty_proc.mkdir()
        result = audit_loaded_modules(empty_proc, self.sysfs)
        self.assertEqual(result["status"], "INFO")
        self.assertEqual(result["summary"]["total"], 0)

    def test_module_audit_unknown_sysfs_metadata_is_not_clean(self):
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["sysfs_unavailable"], 1)
        self.assertEqual(result["status"], "INFO")

    def test_build_report_includes_module_audit_only_when_requested(self):
        plain = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        audited = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True)
        self.assertIsNone(plain["module_audit"])
        self.assertIsNotNone(audited["module_audit"])
        self.assertEqual(audited["schema_version"], 7)

    def test_unsigned_module_audit_promotes_overall_report_status_to_warn(self):
        self.add_module(taint="E")
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True)
        self.assertEqual(report["summary"]["status"], "WARN")
        self.assertTrue(any("unsigned or force-loaded" in warning for warning in report["warnings"]))

    def test_module_audit_cli_requests_and_renders_audit(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True)
        with patch("driverlens.cli.build_report", return_value=report) as mocked, \
             patch("sys.stdout.isatty", return_value=False):
            code = main(["--module-audit", "--no-color"])
        mocked.assert_called_once_with(deep=False, module_audit=True, kernel_security=False, telemetry=False)
        self.assertEqual(code, 0)

    def test_module_audit_cli_returns_one_for_unsigned_marker(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True)
        report["module_audit"]["status"] = "WARN"
        with patch("driverlens.cli.build_report", return_value=report), \
             patch("sys.stdout.isatty", return_value=False):
            code = main(["--module-audit", "--no-color"])
        self.assertEqual(code, 1)

    def test_html_report_contains_module_audit_and_escapes_module_names(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True)
        report["module_audit"]["modules"] = [{
            "name": "<module>", "state": "Live", "size_bytes": 12, "version": "1",
            "taint_flags": "E", "holders": [], "taint_markers": ["UNSIGNED"],
        }]
        rendered = render_html(report)
        self.assertIn("Loaded module audit", rendered)
        self.assertNotIn("<td><module></td>", rendered)
        self.assertIn("&lt;module&gt;", rendered)


    def test_module_audit_force_loaded_marker_is_a_warning(self):
        self.add_module(taint="F")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["force_loaded"], 1)
        self.assertEqual(result["status"], "WARN")
        self.assertIn("FORCE_LOADED", result["modules"][0]["taint_markers"])

    def test_module_audit_labels_proprietary_and_staging_markers(self):
        self.add_module(taint="PC")
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["proprietary_license"], 1)
        self.assertEqual(result["summary"]["staging_driver"], 1)
        self.assertEqual(result["status"], "INFO")

    def test_module_audit_missing_taint_attribute_is_unknown_not_clean(self):
        self.add_module(taint=None)
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["taint_metadata_missing"], 1)
        self.assertEqual(result["status"], "INFO")
        self.assertTrue(any("could not be ruled out" in item for item in result["recommendations"]))

    def test_module_audit_limits_large_module_lists(self):
        (self.proc / "modules").write_text("".join(
            f"module_{index} 1024 0 - Live 0x0\n" for index in range(520)
        ))
        result = audit_loaded_modules(self.proc, self.sysfs)
        self.assertEqual(result["summary"]["total"], 520)
        self.assertEqual(result["summary"]["inspected"], 512)
        self.assertTrue(result["truncated"])


    def _prepare_security_fixture(self, taint="0", secure_boot=1, lockdown="[integrity] none confidentiality", sig_enforce="1", modules_disabled="0"):
        kernel_sysctl = self.proc / "sys/kernel"
        kernel_sysctl.mkdir(parents=True, exist_ok=True)
        (kernel_sysctl / "tainted").write_text(str(taint))
        (kernel_sysctl / "module_sig_enforce").write_text(str(sig_enforce))
        (kernel_sysctl / "modules_disabled").write_text(str(modules_disabled))
        lockdown_file = self.sysfs / "kernel/security/lockdown"
        lockdown_file.parent.mkdir(parents=True, exist_ok=True)
        lockdown_file.write_text(lockdown)
        efivars = self.sysfs / "firmware/efi/efivars"
        efivars.mkdir(parents=True, exist_ok=True)
        secure_var = efivars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        secure_var.write_bytes(b"\x07\x00\x00\x00" + bytes([secure_boot]))
        return secure_var

    def test_kernel_security_audit_reports_hardened_fixture(self):
        self._prepare_security_fixture()
        result = audit_kernel_security(self.proc, self.sysfs)
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["secure_boot"]["status"], "ENABLED")
        self.assertEqual(result["lockdown"]["mode"], "integrity")
        self.assertTrue(result["module_signature_enforcement"]["value"])
        self.assertEqual(result["kernel_taint"]["value"], 0)

    def test_kernel_security_decodes_warning_unsigned_and_out_of_tree_taint(self):
        # bit 1 force-load, bit 12 out-of-tree, bit 13 unsigned, bit 9 kernel warning
        taint_value = (1 << 1) | (1 << 12) | (1 << 13) | (1 << 9)
        self._prepare_security_fixture(taint=taint_value)
        result = audit_kernel_security(self.proc, self.sysfs)
        names = {flag["name"] for flag in result["kernel_taint"]["flags"]}
        self.assertEqual(result["status"], "WARN")
        self.assertTrue({"FORCE_LOADED", "OUT_OF_TREE_MODULE", "UNSIGNED_MODULE", "KERNEL_WARNING"}.issubset(names))
        self.assertEqual(result["summary"]["warning_taint_flags"], 3)

    def test_kernel_security_treats_missing_secure_boot_as_unknown(self):
        kernel_sysctl = self.proc / "sys/kernel"
        kernel_sysctl.mkdir(parents=True, exist_ok=True)
        (kernel_sysctl / "tainted").write_text("0")
        (kernel_sysctl / "module_sig_enforce").write_text("0")
        (kernel_sysctl / "modules_disabled").write_text("0")
        lockdown_file = self.sysfs / "kernel/security/lockdown"
        lockdown_file.parent.mkdir(parents=True, exist_ok=True)
        lockdown_file.write_text("[none] integrity confidentiality")
        efivars = self.sysfs / "firmware/efi/efivars"
        efivars.mkdir(parents=True, exist_ok=True)
        result = audit_kernel_security(self.proc, self.sysfs)
        self.assertEqual(result["secure_boot"]["status"], "UNKNOWN")
        self.assertEqual(result["status"], "INFO")
        self.assertTrue(any("SecureBoot EFI variable" in item for item in result["recommendations"]))

    def test_kernel_security_distinguishes_legacy_boot_from_disabled_secure_boot(self):
        kernel_sysctl = self.proc / "sys/kernel"
        kernel_sysctl.mkdir(parents=True, exist_ok=True)
        (kernel_sysctl / "tainted").write_text("0")
        result = audit_kernel_security(self.proc, self.root / "no-sysfs")
        self.assertEqual(result["secure_boot"]["status"], "NOT_APPLICABLE")
        self.assertIsNone(result["secure_boot"]["enabled"])

    def test_kernel_security_unknown_taint_bits_are_preserved(self):
        self._prepare_security_fixture(taint=(1 << 25))
        result = audit_kernel_security(self.proc, self.sysfs)
        self.assertEqual(result["kernel_taint"]["unknown_bits"], 1 << 25)
        self.assertEqual(result["status"], "INFO")

    def test_build_report_includes_kernel_security_only_when_requested(self):
        plain = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules")
        audited = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", kernel_security=True)
        self.assertIsNone(plain["kernel_security"])
        self.assertIsNotNone(audited["kernel_security"])
        self.assertEqual(audited["schema_version"], 7)

    def test_kernel_security_cli_requests_audit_and_returns_warning_code(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", kernel_security=True)
        report["kernel_security"]["status"] = "WARN"
        with patch("driverlens.cli.build_report", return_value=report) as mocked, patch("sys.stdout.isatty", return_value=False):
            code = main(["--kernel-security", "--no-color"])
        mocked.assert_called_once_with(deep=False, module_audit=False, kernel_security=True, telemetry=False)
        self.assertEqual(code, 1)

    def test_security_audit_runs_both_sections(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", module_audit=True, kernel_security=True)
        with patch("driverlens.cli.build_report", return_value=report) as mocked, patch("sys.stdout.isatty", return_value=False):
            main(["--security-audit", "--no-color"])
        mocked.assert_called_once_with(deep=False, module_audit=True, kernel_security=True, telemetry=False)

    def test_html_report_contains_kernel_security_section_and_escapes_values(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[], modules_root=self.root / "modules", kernel_security=True)
        report["kernel_security"]["kernel_taint"]["flags"] = [{
            "letter": "W", "name": "<warning>", "description": "<script>alert(1)</script>", "severity": "WARN"
        }]
        rendered = render_html(report)
        self.assertIn("Kernel security audit", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertNotIn("<script>alert(1)</script>", rendered)



if __name__ == "__main__":
    unittest.main()
