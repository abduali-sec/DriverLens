"""Synthetic sysfs tests for the one-shot telemetry snapshot."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from driverlens.telemetry import collect_telemetry
from driverlens.core import build_report, render_html, render_text
from driverlens.cli import main


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "sys"
        (self.root / "class/hwmon/hwmon0").mkdir(parents=True)
        (self.root / "class/net").mkdir(parents=True)
        (self.root / "class/drm").mkdir(parents=True)
        (self.root / "bus/pci/devices").mkdir(parents=True)
        (self.root / "bus/usb/devices").mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, relative: str, value: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def test_hwmon_temperature_fan_and_power_are_parsed(self):
        self.write("class/hwmon/hwmon0/name", "coretemp")
        self.write("class/hwmon/hwmon0/temp1_input", "52000")
        self.write("class/hwmon/hwmon0/temp1_label", "Package id 0")
        self.write("class/hwmon/hwmon0/fan1_input", "1450")
        self.write("class/hwmon/hwmon0/fan1_label", "CPU fan")
        self.write("class/hwmon/hwmon0/power1_average", "65000000")
        result = collect_telemetry(self.root)
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["temperatures"][0]["celsius"], 52.0)
        self.assertEqual(result["temperatures"][0]["label"], "Package id 0")
        self.assertEqual(result["fans"][0]["rpm"], 1450)
        self.assertEqual(result["power"][0]["watts"], 65.0)

    def test_out_of_range_or_malformed_sensor_values_are_ignored(self):
        self.write("class/hwmon/hwmon0/name", "testhw")
        self.write("class/hwmon/hwmon0/temp1_input", "999999")
        self.write("class/hwmon/hwmon0/fan1_input", "-25")
        self.write("class/hwmon/hwmon0/power1_input", "not-a-number")
        result = collect_telemetry(self.root)
        self.assertEqual(result["temperatures"], [])
        self.assertEqual(result["fans"], [])
        self.assertEqual(result["power"], [])

    def test_network_snapshot_excludes_loopback_and_never_collects_addresses(self):
        self.write("class/net/lo/operstate", "unknown")
        self.write("class/net/enp3s0/operstate", "up")
        self.write("class/net/enp3s0/carrier", "1")
        self.write("class/net/enp3s0/speed", "1000")
        self.write("class/net/enp3s0/duplex", "full")
        self.write("class/net/enp3s0/address", "aa:bb:cc:dd:ee:ff")
        self.write("class/net/enp3s0/ip_address", "192.0.2.10")
        result = collect_telemetry(self.root)
        self.assertEqual(len(result["network"]), 1)
        self.assertEqual(result["network"][0]["interface"], "enp3s0")
        self.assertTrue(result["network"][0]["carrier"])
        self.assertEqual(result["network"][0]["speed_mbps"], 1000)
        encoded = json.dumps(result).lower()
        self.assertNotIn("aa:bb:cc:dd:ee:ff", encoded)
        self.assertNotIn("192.0.2.10", encoded)
        self.assertNotIn("ip_address", encoded)
        self.assertNotIn("mac_address", encoded)

    def test_gpu_utilization_and_vram_are_read_from_sysfs(self):
        device = self.root / "devices/pci0000:00/0000:00:02.0"
        device.mkdir(parents=True)
        (device / "vendor").write_text("0x1002")
        (device / "device").write_text("0x73ff")
        (device / "gpu_busy_percent").write_text("37")
        (device / "mem_info_vram_total").write_text("8589934592")
        (device / "mem_info_vram_used").write_text("2147483648")
        drm_card = self.root / "class/drm/card0"
        drm_card.mkdir(parents=True)
        (drm_card / "device").symlink_to(device)
        result = collect_telemetry(self.root)
        self.assertEqual(len(result["gpus"]), 1)
        self.assertEqual(result["gpus"][0]["vendor_id"], "1002")
        self.assertEqual(result["gpus"][0]["busy_percent"], 37)
        self.assertEqual(result["gpus"][0]["vram_total_bytes"], 8589934592)

    def test_vram_used_above_total_is_not_reported(self):
        device = self.root / "devices/pci0000:00/0000:00:02.0"
        device.mkdir(parents=True)
        (device / "vendor").write_text("0x8086")
        (device / "device").write_text("0x1234")
        (device / "mem_info_vram_total").write_text("100")
        (device / "mem_info_vram_used").write_text("200")
        card = self.root / "class/drm/card1"
        card.mkdir(parents=True)
        (card / "device").symlink_to(device)
        result = collect_telemetry(self.root)
        self.assertIsNone(result["gpus"][0]["vram_used_bytes"])

    def test_missing_metrics_are_info_not_failure(self):
        result = collect_telemetry(self.root)
        self.assertEqual(result["status"], "INFO")
        self.assertEqual(result["summary"]["metrics_available"], 0)
        self.assertTrue(any("No hwmon" in note for note in result["notes"]))

    def test_build_report_telemetry_is_opt_in(self):
        proc = Path(self.temp.name) / "proc"
        proc.mkdir()
        (proc / "modules").write_text("")
        plain = build_report(self.root, proc, kernel_lines=[], modules_root=Path(self.temp.name) / "modules")
        measured = build_report(self.root, proc, kernel_lines=[], modules_root=Path(self.temp.name) / "modules", telemetry=True)
        self.assertIsNone(plain["telemetry"])
        self.assertIsNotNone(measured["telemetry"])
        self.assertEqual(measured["schema_version"], 6)
        self.assertEqual(measured["version"], "0.7.0")

    def test_text_renderer_displays_snapshot_values(self):
        self.write("class/hwmon/hwmon0/name", "coretemp")
        self.write("class/hwmon/hwmon0/temp1_input", "61000")
        self.write("class/hwmon/hwmon0/temp1_label", "Package")
        result = collect_telemetry(self.root)
        report = {
            "version": "0.7.0", "summary": {"status": "INFO", "pci_bound": 0, "pci_devices": 0,
            "usb_devices": 0, "usb_interfaces_bound": 0, "usb_interfaces": 0, "loaded_modules": 0,
            "firmware_warnings": 0, "driver_probe_warnings": 0},
            "system": {"distribution": "Linux", "architecture": "x86_64", "kernel": "test", "kernel_modules_directory_found": True},
            "warnings": [], "info": [], "compatibility": None, "module_audit": None, "kernel_security": None,
            "telemetry": result, "pci": [], "usb": {"device_details": [], "interface_details": []},
            "kernel_log": {"firmware_events": [], "driver_events": []}}
        rendered = render_text(report, color=False)
        self.assertIn("HARDWARE TELEMETRY SNAPSHOT", rendered)
        self.assertIn("61.0 °C", rendered)

    def test_html_renderer_escapes_sensor_labels(self):
        self.write("class/hwmon/hwmon0/name", "coretemp")
        self.write("class/hwmon/hwmon0/temp1_input", "61000")
        self.write("class/hwmon/hwmon0/temp1_label", "<script>alert(1)</script>")
        result = collect_telemetry(self.root)
        proc = Path(self.temp.name) / "proc"
        proc.mkdir()
        (proc / "modules").write_text("")
        report = build_report(self.root, proc, kernel_lines=[], modules_root=Path(self.temp.name) / "modules", telemetry=True)
        rendered = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("Hardware telemetry snapshot", rendered)

    def test_cli_telemetry_switch_requests_snapshot(self):
        proc = Path(self.temp.name) / "proc"
        proc.mkdir()
        (proc / "modules").write_text("")
        with patch("driverlens.cli.build_report", return_value=build_report(
            self.root, proc, kernel_lines=[], modules_root=Path(self.temp.name) / "modules", telemetry=True,
        )) as mocked:
            code = main(["--telemetry", "--no-color"])
        self.assertIn(code, (0, 1))
        self.assertEqual(mocked.call_args.kwargs["telemetry"], True)


if __name__ == "__main__":
    unittest.main()
