"""Unit tests for NetPulseGuard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netpulse.audit_exporter import save_audit_json
from netpulse.host_probe import collect_host_health
from netpulse.port_scanner import NetworkScanSummary, PortCheckResult, classify_port_risk, parse_port_spec


def test_parse_port_spec_mixed_and_sorted() -> None:
    assert parse_port_spec("443, 22, 8000-8002, 22") == [22, 443, 8000, 8001, 8002]


@pytest.mark.parametrize("bad_spec", ["", "   ", "0", "70000", "100-50", "abc", "80-abc"])
def test_parse_port_spec_invalid_inputs(bad_spec: str) -> None:
    with pytest.raises(ValueError):
        parse_port_spec(bad_spec)


def test_classify_port_risk_known_and_unknown() -> None:
    service, risk, _ = classify_port_risk(23)
    assert service == "Telnet"
    assert risk == "HIGH"

    service_tls, risk_tls, _ = classify_port_risk(443)
    assert service_tls == "HTTPS"
    assert risk_tls == "LOW"

    service_unk, risk_unk, _ = classify_port_risk(59999)
    assert service_unk == "Unknown"
    assert risk_unk == "LOW"


def test_collect_host_health_returns_valid_metrics() -> None:
    snapshot = collect_host_health()
    assert snapshot.hostname
    assert snapshot.cpu_cores_logical >= 1
    assert snapshot.memory_total_gb > 0
    assert 0.0 <= snapshot.memory_percent <= 100.0


def test_save_audit_json_writes_expected_structure(tmp_path: Path) -> None:
    snapshot = collect_host_health()
    scan = NetworkScanSummary(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
        total_scanned=2,
        open_ports=[PortCheckResult(port=22, state="OPEN", latency_ms=1.2, service="SSH", risk="LOW", note="Encrypted")],
        duration_ms=5.4,
    )
    out_file = save_audit_json(tmp_path / "nested" / "audit.json", snapshot, scan)
    assert out_file.exists()

    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["tool"] == "NetPulseGuard"
    assert parsed["host_health"]["hostname"] == snapshot.hostname
    assert parsed["network_scan"]["open_ports"][0]["port"] == 22
