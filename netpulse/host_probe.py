"""Workstation telemetry collector using psutil and standard platform APIs."""

from __future__ import annotations

import platform
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import psutil

BYTES_PER_GB = 1024 ** 3


@dataclass(frozen=True)
class DiskStatus:
    """Represents capacity and threshold status for a mounted disk partition."""

    mountpoint: str
    fstype: str
    total_gb: float
    used_gb: float
    free_gb: float
    percent_used: float
    status: str


@dataclass(frozen=True)
class HostHealthSnapshot:
    """Aggregated host resource and uptime metrics."""

    hostname: str
    os_info: str
    architecture: str
    cpu_cores_logical: int
    cpu_percent: float
    memory_total_gb: float
    memory_used_gb: float
    memory_percent: float
    uptime_hours: float
    disks: list[DiskStatus]
    captured_at: str


def _evaluate_disk_status(percent_used: float, warn_pct: float, crit_pct: float) -> str:
    if percent_used >= crit_pct:
        return "CRITICAL"
    if percent_used >= warn_pct:
        return "WARNING"
    return "OK"


def collect_host_health(
    disk_warn_percent: float = 85.0,
    disk_crit_percent: float = 95.0,
) -> HostHealthSnapshot:
    """Collect CPU, memory, uptime, and mounted disk partition metrics."""
    cpu_percent = psutil.cpu_percent(interval=0.2)
    cpu_cores = psutil.cpu_count(logical=True) or 1
    mem = psutil.virtual_memory()
    uptime_seconds = max(0.0, time.time() - psutil.boot_time())

    disks: list[DiskStatus] = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts.lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue

        disks.append(
            DiskStatus(
                mountpoint=part.mountpoint,
                fstype=part.fstype,
                total_gb=round(usage.total / BYTES_PER_GB, 2),
                used_gb=round(usage.used / BYTES_PER_GB, 2),
                free_gb=round(usage.free / BYTES_PER_GB, 2),
                percent_used=round(usage.percent, 1),
                status=_evaluate_disk_status(usage.percent, disk_warn_percent, disk_crit_percent),
            )
        )

    return HostHealthSnapshot(
        hostname=socket.gethostname(),
        os_info=f"{platform.system()} {platform.release()}",
        architecture=platform.machine(),
        cpu_cores_logical=cpu_cores,
        cpu_percent=round(cpu_percent, 1),
        memory_total_gb=round(mem.total / BYTES_PER_GB, 2),
        memory_used_gb=round(mem.used / BYTES_PER_GB, 2),
        memory_percent=round(mem.percent, 1),
        uptime_hours=round(uptime_seconds / 3600, 2),
        disks=disks,
        captured_at=datetime.now(timezone.utc).isoformat(),
    )
