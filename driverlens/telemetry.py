"""Read-only, one-shot hardware telemetry from Linux sysfs."""
from __future__ import annotations

import datetime as _dt
import re
from pathlib import Path
from typing import Any

_SAFE_INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,32}\Z")
_SAFE_SENSOR = re.compile(r"(?:temp|fan|power)\d+_(?:input|average)\Z")
_SAFE_LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,80}\Z")
_HEX_ID = re.compile(r"(?:0x)?[0-9a-fA-F]{4}\Z")


def _read(path: Path) -> str | None:
    try:
        value = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    return value[:160] if value else None


def _integer(path: Path, minimum: int, maximum: int) -> int | None:
    raw = _read(path)
    if raw is None or not re.fullmatch(r"-?\d{1,19}", raw):
        return None
    try:
        value = int(raw, 10)
    except ValueError:
        return None
    return value if minimum <= value <= maximum else None


def _label(path: Path, fallback: str) -> str:
    raw = _read(path)
    return raw if raw and _SAFE_LABEL.fullmatch(raw) else fallback


def _scan_hwmon(sysfs_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    temperatures: list[dict[str, Any]] = []
    fans: list[dict[str, Any]] = []
    power: list[dict[str, Any]] = []
    directory = sysfs_root / "class/hwmon"
    try:
        devices = sorted(directory.glob("hwmon[0-9]*"), key=lambda item: item.name)
    except OSError:
        devices = []

    for device in devices[:32]:
        name = _label(device / "name", device.name)
        try:
            inputs = sorted(device.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for item in inputs:
            if len(temperatures) + len(fans) + len(power) >= 64:
                break
            if not _SAFE_SENSOR.fullmatch(item.name):
                continue
            prefix = item.name.rsplit("_", 1)[0]
            sensor_label = _label(device / f"{prefix}_label", prefix)
            if item.name.startswith("temp") and item.name.endswith("_input"):
                raw = _integer(item, -100_000, 200_000)
                if raw is not None:
                    temperatures.append({
                        "source": name, "label": sensor_label,
                        "milli_celsius": raw, "celsius": round(raw / 1000.0, 1),
                    })
            elif item.name.startswith("fan") and item.name.endswith("_input"):
                raw = _integer(item, 0, 100_000)
                if raw is not None:
                    fans.append({"source": name, "label": sensor_label, "rpm": raw})
            elif item.name.startswith("power") and item.name.endswith(("_input", "_average")):
                raw = _integer(item, 0, 1_000_000_000_000)
                if raw is not None:
                    power.append({"source": name, "label": sensor_label,
                                  "microwatts": raw, "watts": round(raw / 1_000_000.0, 3)})
    return temperatures, fans, power


def _scan_gpus(sysfs_root: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    drm = sysfs_root / "class/drm"
    try:
        cards = sorted((item for item in drm.iterdir() if re.fullmatch(r"card\d+", item.name)), key=lambda p: p.name)
    except OSError:
        cards = []
    for card in cards[:16]:
        device = card / "device"
        if not device.exists():
            continue
        vendor = _read(device / "vendor")
        product = _read(device / "device")
        if not (vendor and product and _HEX_ID.fullmatch(vendor) and _HEX_ID.fullmatch(product)):
            continue
        driver = None
        try:
            link = device / "driver"
            if link.is_symlink():
                driver = link.resolve(strict=True).name[:80]
        except OSError:
            driver = None
        busy = _integer(device / "gpu_busy_percent", 0, 100)
        vram_total = _integer(device / "mem_info_vram_total", 0, 2**63 - 1)
        vram_used = _integer(device / "mem_info_vram_used", 0, 2**63 - 1)
        if vram_total is not None and vram_used is not None and vram_used > vram_total:
            vram_used = None
        results.append({
            "id": card.name, "vendor_id": vendor.lower().removeprefix("0x"),
            "device_id": product.lower().removeprefix("0x"), "driver": driver,
            "busy_percent": busy, "vram_total_bytes": vram_total,
            "vram_used_bytes": vram_used,
        })
    return results


def _scan_network(sysfs_root: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    directory = sysfs_root / "class/net"
    try:
        interfaces = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        interfaces = []
    for interface in interfaces[:64]:
        name = interface.name
        if name == "lo" or not _SAFE_INTERFACE.fullmatch(name):
            continue
        operstate = _read(interface / "operstate")
        if operstate not in {"up", "down", "dormant", "lowerlayerdown", "unknown", "notpresent"}:
            operstate = None
        carrier_raw = _integer(interface / "carrier", 0, 1)
        speed = _integer(interface / "speed", 0, 10_000_000)
        duplex = _read(interface / "duplex")
        if duplex not in {"full", "half", "unknown"}:
            duplex = None
        results.append({
            "interface": name, "operstate": operstate,
            "carrier": bool(carrier_raw) if carrier_raw is not None else None,
            "speed_mbps": speed, "duplex": duplex,
        })
    return results


def collect_telemetry(sysfs_root: Path = Path("/sys")) -> dict[str, Any]:
    """Collect a single read-only snapshot; no continuous polling or address collection."""
    temperatures, fans, power = _scan_hwmon(sysfs_root)
    gpus = _scan_gpus(sysfs_root)
    network = _scan_network(sysfs_root)
    gpu_metrics = sum(value is not None for gpu in gpus for value in (
        gpu["busy_percent"], gpu["vram_total_bytes"], gpu["vram_used_bytes"],
    ))
    network_metrics = sum(value is not None for item in network for value in (
        item["operstate"], item["carrier"], item["speed_mbps"], item["duplex"],
    ))
    metric_count = len(temperatures) + len(fans) + len(power) + gpu_metrics + network_metrics
    status = "OK" if metric_count else "INFO"
    notes = [
        "This is a one-time snapshot, not continuous monitoring or a benchmark.",
        "Only sysfs telemetry is read; IP addresses and MAC addresses are never collected.",
        "Sensor availability depends on the kernel driver and hardware. Missing metrics do not mean a device is faulty.",
        "Temperature and power readings should be compared with the device manufacturer's specifications; no universal safe threshold is assumed.",
    ]
    if not temperatures and not fans and not power:
        notes.append("No hwmon temperature, fan or power sensors were exposed by sysfs.")
    if not gpus:
        notes.append("No DRM GPU device with readable PCI vendor/device IDs was exposed by sysfs.")
    if not network:
        notes.append("No non-loopback network interfaces were exposed by sysfs.")
    return {
        "mode": "one-shot-snapshot", "status": status,
        "sampled_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "temperature_sensors": len(temperatures), "fan_sensors": len(fans),
            "power_sensors": len(power), "gpus": len(gpus),
            "network_interfaces": len(network), "metrics_available": metric_count,
        },
        "temperatures": temperatures, "fans": fans, "power": power,
        "gpus": gpus, "network": network, "notes": notes,
    }
