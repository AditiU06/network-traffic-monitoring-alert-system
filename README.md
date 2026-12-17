# Network Traffic Monitoring and Alert System

**Team 14 – Integrated Security & Performance Monitoring Platform**

This repository hosts the source code, multi-engine architecture, datasets, tests, and documentation for the Network Traffic Monitoring and Alert System.

---

## Repository Structure

```
network-traffic-monitoring-alert-system/
├── version2/                          # Pure Python E1–E4 architecture
│   ├── e1_log_processing/             # Python concurrent log parser (19 Zeek log types)
│   │   ├── processor.py               # Multi-format parser, ThreadPoolExecutor pool, psutil benchmark
│   │   ├── models.py                  # ParseErrorRecord, BenchmarkResult models
│   │   └── tests/                     # 29 E1 parser, ICMP, and equivalence tests
│   ├── e2_threat_detection/           # Rule-based threat detection (44 L3/L4 rules: 38 Excel + 6 supplementary)
│   │   ├── e2_engine/                 # Detectors, rules loader, sliding windows, cooldown, E3 adapter
│   │   └── tests/                     # 52 E2 unit & E3 integration tests
│   ├── e3_e4_backend/                 # SQLite WAL persistence (13 tables) & Flask REST API / Dashboard
│   │   ├── app/                       # Database schema/migrations, E3 service, E4 routes/UI
│   │   └── tests/                     # 48 E3/E4 unit & API tests
│   ├── integration/                   # Canonical contracts & PipelineCoordinator orchestrator
│   │   ├── contracts/                 # JSON schemas, canonical event contracts, ports (6 tests)
│   │   └── orchestration/             # PipelineCoordinator (4 tests)
│   ├── logs/                          # Sample Zeek logs
│   ├── scripts/
│   │   └── verify_live_system.py      # Live end-to-end verification script
│   ├── run_dashboard.bat              # Windows dashboard launcher (:8000)
│   ├── run_dashboard.ps1              # PowerShell dashboard launcher
│   ├── run_dashboard.sh               # Linux/macOS dashboard launcher
│   ├── run_tests.bat                  # Windows test suite runner (139 tests)
│   ├── run_tests.sh                   # Linux/macOS test suite runner (139 tests)
│   ├── seed_demo.sh                   # Demo database seeder
│   ├── PROJECT_REVIEW_GUIDE.md        # Architecture, algorithms, schema, and review guide
│   └── README.md                      # Version 2 documentation
└── .gitignore                         # Repository-wide ignore rules
```

### Version 2 (`version2/`)
- **Python E1 Log Processing (`e1_log_processing/`):** Concurrent log parser using `concurrent.futures.ThreadPoolExecutor` with no JVM or Maven dependencies.
- **Zeek Format Support (19 Types):** `conn`, `weird`, `notice`, `tunnel`, `dns`, `http`, `ssl`, `tls`, `x509`, `files`, `ssh`, `ftp`, `smtp`, `dhcp`, `arp`, `dpd`, `capture_loss`, `known_hosts`, and `known_services`.
- **Threat Detection (44 L3/L4 Rules):** 38 Zeek Excel transport/network rules plus 6 supplementary heuristics (`S01`–`S04`, `S06`–`S07`; no `S05` TLS rule), sliding-window aggregation, cooldown key `(rule_id, key)`, and max-heap severity prioritization.
- **SQLite WAL Persistence (13 Tables):** Normalized 3NF schema with foreign keys, keyset cursor pagination, retry buffer, and alert states `OPEN`, `ACKNOWLEDGED`, and `RESOLVED`.
- **Genuine Benchmarking & NFR Targets:** Real `psutil` CPU/memory telemetry and sequential vs. multithreaded equivalence checks targeting `>= 1.2x` speedup on `>= 50,000` records, `>= 5,000` rec/s throughput, and `<= 512 MB` memory.
- **Test Pass Rate:** **139 / 139 unit and integration tests passing**.

---

## Quickstart

### 1. Run Complete Test Suite (139 tests)
```cmd
cd version2
run_tests.bat
```
Or on Linux/macOS:
```bash
cd version2
./run_tests.sh
```

### 2. Launch the Web Dashboard
```cmd
cd version2
run_dashboard.bat
```
Or on Linux/macOS:
```bash
cd version2
./run_dashboard.sh
```
Navigate to: **`http://127.0.0.1:8000`**
- **Admin Login:** `admin` / `Demo@12345`
- **Analyst Login:** `analyst` / `Demo@12345`
- **NetOps Login:** `netops` / `Demo@12345`
