"""Asynchronous TCP port scanner with service risk classification."""

from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass

SERVICE_CATALOG: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "HIGH", "Unencrypted file transfer protocol"),
    22: ("SSH", "LOW", "Encrypted remote administration"),
    23: ("Telnet", "HIGH", "Legacy plaintext remote shell"),
    25: ("SMTP", "MEDIUM", "Mail transfer agent"),
    53: ("DNS", "LOW", "Domain name resolution"),
    80: ("HTTP", "MEDIUM", "Unencrypted web traffic"),
    110: ("POP3", "HIGH", "Unencrypted mail retrieval"),
    135: ("MS-RPC", "MEDIUM", "Windows RPC endpoint mapper"),
    139: ("NetBIOS", "HIGH", "Legacy SMB/NetBIOS session service"),
    143: ("IMAP", "MEDIUM", "Unencrypted mail access"),
    443: ("HTTPS", "LOW", "TLS-encrypted web traffic"),
    445: ("SMB", "HIGH", "File sharing — restrict outside LAN"),
    587: ("SMTP-Submission", "LOW", "Authenticated mail submission"),
    993: ("IMAPS", "LOW", "TLS-encrypted IMAP"),
    1433: ("MSSQL", "HIGH", "Database port should not be public"),
    3306: ("MySQL", "HIGH", "Database port should not be public"),
    3389: ("RDP", "HIGH", "Remote Desktop — restrict behind VPN"),
    5432: ("PostgreSQL", "HIGH", "Database port should not be public"),
    6379: ("Redis", "HIGH", "In-memory store — enforce auth/firewall"),
    8080: ("HTTP-Alt", "MEDIUM", "Alternative web/proxy port"),
    8443: ("HTTPS-Alt", "LOW", "Alternative TLS web port"),
}

PORT_PRESETS: dict[str, list[int]] = {
    "common": [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8080],
    "web": [80, 443, 3000, 5000, 8000, 8080, 8443],
    "infra": [21, 22, 23, 53, 135, 139, 445, 1433, 3306, 3389, 5432, 6379],
}


@dataclass(frozen=True)
class PortCheckResult:
    """Result for a single probed TCP port."""

    port: int
    state: str
    latency_ms: float | None
    service: str
    risk: str
    note: str


@dataclass(frozen=True)
class NetworkScanSummary:
    """Aggregated summary of a TCP scan against a target host."""

    target: str
    resolved_ip: str
    total_scanned: int
    open_ports: list[PortCheckResult]
    duration_ms: float


def classify_port_risk(port: int) -> tuple[str, str, str]:
    """Return (service_name, risk_level, note) for a TCP port."""
    return SERVICE_CATALOG.get(port, ("Unknown", "LOW", "Custom or unregistered service"))


def parse_port_spec(spec: str) -> list[int]:
    """Parse comma-separated ports and inclusive ranges (e.g. '22,80,8000-8005')."""
    if not spec or not spec.strip():
        raise ValueError("Port specification cannot be empty.")

    ports: set[int] = set()
    for token in spec.split(","):
        item = token.strip()
        if not item:
            continue
        if "-" in item:
            parts = item.split("-", maxsplit=1)
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ValueError(f"Invalid port range: '{item}'")
            start, end = int(parts[0]), int(parts[1])
            if start > end or start < 1 or end > 65535:
                raise ValueError(f"Port range out of bounds (1-65535): '{item}'")
            ports.update(range(start, end + 1))
        else:
            if not item.isdigit():
                raise ValueError(f"Invalid port number: '{item}'")
            port = int(item)
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports parsed from specification.")
    return sorted(ports)


async def _probe_single_port(
    host: str,
    port: int,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> PortCheckResult:
    service, risk, note = classify_port_risk(port)
    async with semaphore:
        started = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            writer.close()
            await writer.wait_closed()
            return PortCheckResult(
                port=port,
                state="OPEN",
                latency_ms=elapsed_ms,
                service=service,
                risk=risk,
                note=note,
            )
        except (asyncio.TimeoutError, OSError):
            return PortCheckResult(
                port=port,
                state="CLOSED",
                latency_ms=None,
                service=service,
                risk=risk,
                note=note,
            )


async def scan_target_ports(
    target: str,
    ports: list[int],
    timeout: float = 1.5,
    concurrency: int = 100,
) -> NetworkScanSummary:
    """Resolve target hostname and asynchronously probe the given TCP ports."""
    started = time.perf_counter()
    resolved_ip = socket.gethostbyname(target)
    semaphore = asyncio.Semaphore(max(1, concurrency))

    tasks = [_probe_single_port(resolved_ip, port, timeout, semaphore) for port in ports]
    results = await asyncio.gather(*tasks)
    open_ports = [res for res in results if res.state == "OPEN"]
    duration_ms = round((time.perf_counter() - started) * 1000, 2)

    return NetworkScanSummary(
        target=target,
        resolved_ip=resolved_ip,
        total_scanned=len(ports),
        open_ports=open_ports,
        duration_ms=duration_ms,
    )
