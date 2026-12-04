"""CLI entry point for NetPulseGuard."""

from __future__ import annotations

import argparse
import asyncio
import socket
import sys

from rich.console import Console

from netpulse.audit_exporter import render_console_report, save_audit_json
from netpulse.host_probe import collect_host_health
from netpulse.port_scanner import PORT_PRESETS, parse_port_spec, scan_target_ports


def _configure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """Build command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="netpulse",
        description="Workstation health monitor and asynchronous TCP port auditor.",
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Target hostname or IPv4 address to scan (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--ports",
        default=None,
        help="Comma-separated ports and ranges, e.g. '22,80,443,8000-8010'. Overrides --preset.",
    )
    parser.add_argument(
        "--preset",
        choices=sorted(PORT_PRESETS.keys()),
        default="common",
        help="Built-in port preset to scan when --ports is omitted (default: common).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.5,
        help="TCP connection timeout per port in seconds (default: 1.5).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=100,
        help="Maximum concurrent TCP probes (default: 100).",
    )
    parser.add_argument(
        "--export",
        default=None,
        help="Optional path to save audit results as JSON.",
    )
    parser.add_argument(
        "--skip-system",
        action="store_true",
        help="Skip local workstation telemetry and run only the TCP port scan.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run NetPulseGuard CLI."""
    _configure_utf8_streams()
    console = Console()
    args = build_parser().parse_args(argv)

    try:
        ports = parse_port_spec(args.ports) if args.ports else PORT_PRESETS[args.preset]
    except ValueError as exc:
        console.print(f"[bold red]Invalid port configuration:[/bold red] {exc}")
        return 2

    host_health = None if args.skip_system else collect_host_health()

    try:
        scan_summary = asyncio.run(
            scan_target_ports(
                target=args.target,
                ports=ports,
                timeout=args.timeout,
                concurrency=args.concurrency,
            )
        )
    except socket.gaierror as exc:
        console.print(f"[bold red]DNS resolution failed for '{args.target}':[/bold red] {exc}")
        return 1

    render_console_report(console, host_health, scan_summary)

    if args.export:
        saved_path = save_audit_json(args.export, host_health, scan_summary)
        console.print(f"\n[cyan]JSON report saved to:[/cyan] {saved_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
