# NetPulseGuard

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Asyncio](https://img.shields.io/badge/Asyncio-TCP_Scanner-2B5B84?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

**NetPulseGuard** is a lightweight, asynchronous CLI diagnostic tool for **workstation health monitoring** and **TCP port security auditing**. Built for **IT Support Specialists**, **System Administrators**, and **Junior SOC Analysts** to quickly inspect host telemetry and identify exposed services.

---

## Key Features

- **Workstation Telemetry (`host_probe.py`)**
  - Collects OS version, architecture, logical CPU cores, CPU utilization, RAM consumption, and system uptime via `psutil`.
  - Evaluates mounted disk partitions against configurable warning (`85%`) and critical (`95%`) capacity thresholds.
- **Asynchronous Port & Risk Scanner (`port_scanner.py`)**
  - Uses `asyncio` with bounded concurrency (`asyncio.Semaphore`) for fast non-blocking TCP connection probes and latency measurements.
  - Supports flexible port expressions (`22,80,443,8000-8010`) and built-in presets (`common`, `web`, `infra`).
  - Annotates detected services with baseline risk levels (`LOW`, `MEDIUM`, `HIGH`), flagging legacy unencrypted protocols like Telnet (`23`) or FTP (`21`).
- **Rich Terminal Dashboard & JSON Export (`audit_exporter.py`)**
  - Displays structured status tables and alerts directly in the terminal using `rich`.
  - Exports machine-readable JSON audit snapshots for incident tickets or automated checks.

---

## Project Structure

```text
NetPulseGuard/
├── main.py                  # CLI entry point and argument parser
├── requirements.txt         # Runtime and test dependencies
├── netpulse/
│   ├── __init__.py          # Package metadata
│   ├── host_probe.py        # CPU, RAM, uptime, and disk health checks
│   ├── port_scanner.py      # Asyncio TCP scanner and risk classifier
│   └── audit_exporter.py    # Rich console output and JSON export
└── tests/
    └── test_netpulse.py     # Unit tests (pytest)
```

---

## Installation

```bash
git clone https://github.com/CBDxSitz/NetPulseGuard.git
cd NetPulseGuard
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

---

## Usage Examples

```bash
# Run full workstation health check + common port scan on localhost
python main.py

# Scan a target host using the web preset and export findings to JSON
python main.py --target 127.0.0.1 --preset web --export report.json

# Scan custom ports and ranges without local host telemetry
python main.py --target 192.168.1.1 --ports 22,53,80,443,8000-8010 --skip-system
```

---

## Running Tests

```bash
pytest -v
```

---

## Author

**Przemysław Rodziewicz** — [GitHub](https://github.com/CBDxSitz)  
Licensed under the [MIT License](LICENSE).
