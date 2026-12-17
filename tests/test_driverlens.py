import json
import os
import tempfile
import unittest
from pathlib import Path

from driverlens.core import analyse_kernel_log, build_report, scan_pci, scan_usb
from driverlens.cli import _write_report, main


class DriverLensTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.sysfs = self.root / "sys"
        self.proc = self.root / "proc"
        (self.sysfs / "bus/pci/devices").mkdir(parents=True)
        (self.sysfs / "bus/usb/devices").mkdir(parents=True)
        self.proc.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def add_pci(self, name="0000:00:02.0", bound=True, class_id="0x030000"):
        target = self.sysfs / "devices/pci0000:00" / name
        target.mkdir(parents=True)
        (target / "vendor").write_text("0x8086")
        (target / "device").write_text("0x1234")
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
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        self.assertEqual(report["summary"]["status"], "INFO")
        self.assertEqual(report["summary"]["pci_unbound"], 1)

    def test_pci_class_label(self):
        self.add_pci(class_id="0x020000")
        self.assertEqual(scan_pci(self.sysfs)[0]["class_name"], "Network controller")

    def test_usb_parent_device_and_interface_are_separate(self):
        parent = self.sysfs / "devices/usb1/1-1"
        parent.mkdir(parents=True)
        (parent / "idVendor").write_text("1234")
        (parent / "idProduct").write_text("5678")
        (self.sysfs / "bus/usb/devices/1-1").symlink_to(parent)
        interface = self.sysfs / "devices/usb1/1-1/1-1:1.0"
        interface.mkdir(parents=True)
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        result = scan_usb(self.sysfs)
        self.assertEqual(result["devices"], 1)
        self.assertEqual(result["interfaces"], 1)
        self.assertEqual(result["unbound_interfaces"], 1)

    def test_usb_bound_interface(self):
        interface = self.sysfs / "devices/usb1/1-1:1.0"
        interface.mkdir(parents=True)
        driver = self.sysfs / "bus/usb/drivers/usbhid"
        driver.mkdir(parents=True)
        (interface / "driver").symlink_to(driver)
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        self.assertEqual(scan_usb(self.sysfs)["bound_interfaces"], 1)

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
        report = build_report(missing, self.proc, kernel_lines=[])
        self.assertEqual(report["summary"]["status"], "FAIL")

    def test_report_is_json_serializable(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        encoded = json.dumps(report)
        self.assertIn("DriverLens", encoded)

    def test_save_report_has_private_permissions(self):
        destination = self.root / "report.json"
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        _write_report(report, destination)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        json.loads(destination.read_text())

    def test_save_report_does_not_change_parent_permissions(self):
        parent = self.root / "existing"
        parent.mkdir(mode=0o755)
        os.chmod(parent, 0o755)
        _write_report(build_report(self.sysfs, self.proc, kernel_lines=[]), parent / "report.json")
        self.assertEqual(parent.stat().st_mode & 0o777, 0o755)

    def test_default_status_for_empty_mock_sysfs_is_info(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        self.assertEqual(report["summary"]["status"], "INFO")

    def test_unsupported_usb_interface_is_informational(self):
        interface = self.sysfs / "devices/usb1/1-1:1.0"
        interface.mkdir(parents=True)
        (self.sysfs / "bus/usb/devices/1-1:1.0").symlink_to(interface)
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        self.assertEqual(report["summary"]["status"], "INFO")
        self.assertTrue(any("USB interface" in item for item in report["info"]))

    def test_report_contains_no_hostname_or_network_addresses(self):
        report = build_report(self.sysfs, self.proc, kernel_lines=[])
        encoded = json.dumps(report).lower()
        self.assertNotIn("hostname", encoded)
        self.assertNotIn("mac_address", encoded)
        self.assertNotIn("ip_address", encoded)

    def test_version_is_0_1_0(self):
        from driverlens import __version__
        self.assertEqual(__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()
