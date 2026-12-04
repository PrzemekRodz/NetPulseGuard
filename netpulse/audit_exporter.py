"""Rich console renderer and JSON audit exporter for NetPulseGuard."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netpulse.host_probe import HostHealthSnapshot
from netpulse.port_scanner import NetworkScanSummary

RISK_STYLES = {
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "green",
}

DISK_STYLES = {
    "CRITICAL": "bold red",
    "WARNING": "yellow",
    "OK": "green",
}


def render_console_report(
    console: Console,
    host_health: HostHealthSnapshot | None,
    scan_summary: NetworkScanSummary | None,
) -> None:
    """Render workstation telemetry and TCP port audit tables to the terminal."""
    console.print(
        Panel.fit(
            "[bold cyan]NetPulseGuard[/bold cyan] - Workstation & Network Audit",
            border_style="cyan",
        )
    )

    if host_health is not None:
        sys_table = Table(title="Workstation Health", show_header=True, header_style="bold blue")
        sys_table.add_column("Metric", style="bold")
        sys_table.add_column("Value")
        sys_table.add_row("Hostname", host_health.hostname)
        sys_table.add_row("OS / Arch", f"{host_health.os_info} ({host_health.architecture})")
        sys_table.add_row("CPU", f"{host_health.cpu_percent}% ({host_health.cpu_cores_logical} logical cores)")
        sys_table.add_row(
            "Memory",
            f"{host_health.memory_used_gb} / {host_health.memory_total_gb} GB ({host_health.memory_percent}%)",
        )
        sys_table.add_row("Uptime", f"{host_health.uptime_hours} hours")
        console.print(sys_table)

        if host_health.disks:
            disk_table = Table(title="Disk Partitions", show_header=True, header_style="bold blue")
            disk_table.add_column("Mount")
            disk_table.add_column("FS")
            disk_table.add_column("Used / Total", justify="right")
            disk_table.add_column("Usage %", justify="right")
            disk_table.add_column("Status")
            for disk in host_health.disks:
                style = DISK_STYLES.get(disk.status, "white")
                disk_table.add_row(
                    disk.mountpoint,
                    disk.fstype,
                    f"{disk.used_gb} / {disk.total_gb} GB",
                    f"{disk.percent_used}%",
                    f"[{style}]{disk.status}[/{style}]",
                )
            console.print(disk_table)

    if scan_summary is not None:
        port_table = Table(
            title=f"Open TCP Ports on {scan_summary.target} ({scan_summary.resolved_ip})",
            show_header=True,
            header_style="bold magenta",
        )
        port_table.add_column("Port", justify="right")
        port_table.add_column("Service")
        port_table.add_column("Latency", justify="right")
        port_table.add_column("Risk")
        port_table.add_column("Security Note")

        if not scan_summary.open_ports:
            console.print(
                f"[green]No open ports detected[/green] across {scan_summary.total_scanned} probed ports "
                f"in {scan_summary.duration_ms} ms."
            )
        else:
            for item in scan_summary.open_ports:
                style = RISK_STYLES.get(item.risk, "white")
                latency_text = f"{item.latency_ms} ms" if item.latency_ms is not None else "-"
                port_table.add_row(
                    str(item.port),
                    item.service,
                    latency_text,
                    f"[{style}]{item.risk}[/{style}]",
                    item.note,
                )
            console.print(port_table)
            console.print(
                f"Scanned {scan_summary.total_scanned} ports in {scan_summary.duration_ms} ms "
                f"({len(scan_summary.open_ports)} open)."
            )


def save_audit_json(
    output_path: str | Path,
    host_health: HostHealthSnapshot | None,
    scan_summary: NetworkScanSummary | None,
) -> Path:
    """Serialize host health and network scan results to a JSON file."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": "NetPulseGuard",
        "host_health": asdict(host_health) if host_health is not None else None,
        "network_scan": asdict(scan_summary) if scan_summary is not None else None,
    }
    destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return destination
