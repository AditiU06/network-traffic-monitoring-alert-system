# Network Traffic Monitoring and Alert System — Version 2

**Team 14 – Integrated Security & Performance Monitoring Platform (Pure Python Architecture)**

A modular Python application designed to ingest, process, persist, analyze, and alert on multi-format Zeek network logs. Version 2 features a Python multithreaded log processing engine (E1), rule-based L3/L4 threat detection (44 rules: 38 Zeek Excel rules + 6 supplementary heuristics), transactional SQLite persistence with Write-Ahead Logging (WAL) across 13 tables, `psutil`-based benchmarking, and an interactive administrative dashboard with role-based access control.

---

## 1. System Architecture & Engine Interaction Workflow

The platform follows a decoupled pipeline (`E1 -> E3 -> E2 -> E3 -> E4`):

```
  ┌────────────────────────────────────────────────────────┐
  │                E4: Web Dashboard & REST API            │
  │               (Flask / Port 8000 / RBAC Guard)         │
  └───────────────────────────┬────────────────────────────┘
                              │ Run Request (POST /api/v1/runs)
                              ▼
  ┌────────────────────────────────────────────────────────┐
  │           integration: PipelineCoordinator             │
  │            (Direct In-Memory Orchestrator)             │
  └───────┬───────────────────┬────────────────────┬───────┘
          │ 1. Process Log    │ 2. Persist Events  │ 3. Evaluate Run
          ▼                   ▼                    ▼
  ┌───────────────┐   ┌───────────────┐    ┌───────────────┐
  │      E1       │   │      E3       │    │      E2       │
  │  Concurrent   │==>│  Data Mgmt &  │<==>│  Rule Threat  │
  │  Log Engine   │   │  Persistence  │    │   Detection   │
  │(ThreadPool)   │   │(13 WAL Tables)│    │ (44 L3/L4)    │
  └───────────────┘   └───────────────┘    └───────────────┘
                              ▲
                              │ 4. Telemetry & Alerts Query
  ┌───────────────────────────┴────────────────────────────┐
  │                 E4: UI Telemetry & Visuals             │
  │           (Logs, Prioritized Alerts, Speedup Curves)   │
  └────────────────────────────────────────────────────────┘
```

### Component Roles & Responsibilities

1. **E1 – Concurrent Log Processing Engine (`e1_log_processing/`)**
   - **Pure Python Implementation:** Standalone module (`processor.py`, `models.py`) using `concurrent.futures.ThreadPoolExecutor`.
   - **Multi-Format Zeek Parsing (19 Types):** `conn`, `weird`, `notice`, `tunnel`, `dns`, `http`, `ssl`, `tls`, `x509`, `files`, `ssh`, `ftp`, `smtp`, `dhcp`, `arp`, `dpd`, `capture_loss`, `known_hosts`, and `known_services`.
   - **Header Directives & Delimiters:** Full support for Zeek `#separator` (hex `\x09`, `\x20`, escapes), `#fields`, `#types`, and `#path`.
   - **Strict Data Integrity:**
     - Preserves fractional microsecond timestamp precision without timestamp fabrication.
     - Preserves missing IP addresses as `None` (never replaces with `0.0.0.0`).
     - Decouples boolean `notice` (weird.log) from `notice_type` (notice.log).
     - Captures and records parsing errors (`ParseErrorRecord`) with original line numbers.
   - **Genuine Benchmarking & NFR Targets:** Measures wall-clock elapsed time, records/second throughput, and host CPU/memory consumption via `psutil`, verifying sequential vs. multithreaded content equivalence. Targets `>= 1.2x` speedup on `>= 50,000` records, `>= 5,000` rec/s throughput, and `<= 512 MB` memory.

2. **E2 – Rule-Based Threat Detection Engine (`e2_threat_detection/`)**
   - **Rules Implementation:** Implements **44 L3/L4 rules** — all **38 Zeek Excel rules** (`R01`–`R38`) plus **6 supplementary heuristics** (`S01`–`S04`, `S06`–`S07`; no `S05` TLS rule).
   - **Sliding-Window Aggregation & State Tracking:** Tracks connection counts, unique target IPs/ports, ICMP sweeps, and payload thresholds across dynamic time windows.
   - **Alert Prioritization & Cooldown Suppression:** Max-heap priority ordering (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`) with sliding cooldown intervals keyed by `(rule_id, key)` to suppress redundant alert storms.
   - **E3 Keyset Pagination:** Fetches unevaluated events using keyset cursors `(event_timestamp, event_id)` to process arbitrarily large datasets (>5,000 events) without duplicate evaluations.
   - **Reliable Persistence Adapter:** Queued/busy SQLite retries ensure zero alerts are dropped.

3. **E3 – Network Event & Alert Data Management (`e3_e4_backend/app/engines/e3_data_management/`)**
   - **Database:** SQLite 3 in 3NF across **13 tables** with Write-Ahead Logging (WAL) and foreign key enforcement (`network_monitor.db`).
   - **Dynamic Schema Migration:** Schema supports multi-log columns (`log_source`, `weird_name`, `notice_type`, `percent_lost`, `acks`, canonical contract fields) and a dedicated `parse_error` table.
   - **Batch Transactions:** High-throughput batch insertion for ingested events and alert persistence, with alert states `OPEN`, `ACKNOWLEDGED`, and `RESOLVED`.
   - **Data Access:** Fast keyset cursor pagination, filtered search by IP, severity, time range, status, or run ID.

4. **E4 – REST API & Web Dashboard (`e3_e4_backend/app/engines/e4_api_dashboard/`)**
   - **Backend:** Flask 3 REST API with JSON response serializers and custom exception handling.
   - **Explicit Processor Dispatch:** Normal operation directly dispatches through `PipelineCoordinator` without silent demo fallbacks.
   - **Role-Based Access Control (RBAC):** Token-based authentication enforcing granular permissions for `System Admin`, `Security Analyst`, and `NetOps Admin`.
   - **Interactive Frontend:** Responsive web interface providing overview metric cards, alert triage (`OPEN` / `ACKNOWLEDGED` / `RESOLVED`), log search with query filters, run management, and benchmark speedup charts.

---

## 2. Directory Structure

```
version2/
├── e1_log_processing/                 # Python log-processing engine
│   ├── processor.py                   # Multi-format parser, ThreadPoolExecutor pool, psutil benchmark
│   ├── models.py                      # ParseErrorRecord, BenchmarkResult models
│   └── tests/                         # 29 E1 parser, ICMP, and equivalence tests
├── e2_threat_detection/               # E2 rule-based detection engine
│   ├── e2_engine/                     # Detectors, rules loader, sliding windows, cooldown, E3 adapter
│   │   └── rules/                     # zeek_network_transport_alerts.xlsx, rules.json, blacklist.txt
│   └── tests/                         # 52 unit & E3 integration tests
├── e3_e4_backend/                     # Backend & Web Interface
│   ├── app/
│   │   ├── database/                  # SQLite schema (schema.sql, 13 tables) and db.py
│   │   └── engines/
│   │       ├── e3_data_management/    # Validation, batch writer, reader, monitor, service
│   │       └── e4_api_dashboard/      # Flask blueprint, routes, security, static web assets
│   ├── tests/                         # 48 backend unit & API tests
│   ├── main.py                        # Application launcher
│   ├── seed_demo.py                   # Demo database seeder
│   ├── create_user.py                 # CLI user creation utility
│   └── demo.py                        # Standalone pipeline demo
├── integration/                       # Orchestration & Cross-Engine Contracts
│   ├── contracts/                     # Formal JSON schemas, event/pipeline contracts, ports (6 tests)
│   └── orchestration/                 # PipelineCoordinator (coordinator.py, tests/test_coordinator.py, 4 tests)
├── logs/                              # Supported Zeek test logs
├── scripts/
│   └── verify_live_system.py          # Live end-to-end verification script
├── run_dashboard.bat                  # Windows batch application launcher (:8000)
├── run_dashboard.ps1                  # PowerShell application launcher
├── run_dashboard.sh                   # Linux/macOS application launcher
├── run_tests.bat                      # Runs all 139 unit and integration tests (Windows)
├── run_tests.sh                       # Runs all 139 unit and integration tests (Linux/macOS)
├── seed_demo.sh                       # Demo database seeder wrapper
├── PROJECT_REVIEW_GUIDE.md            # Technical architecture and review guide
└── README.md
```

---

## 3. Technology Stack

- **Core Runtime:** Python 3.10+ (tested on Python 3.12).
- **Concurrency:** `concurrent.futures.ThreadPoolExecutor` (bounded multithreaded worker pool).
- **Benchmarking & Telemetry:** `psutil` (CPU and RSS memory telemetry).
- **Web & REST API:** Flask, Werkzeug, Pydantic.
- **Persistence:** SQLite 3 (WAL mode, foreign keys, 13-table 3NF schema).
- **Security:** `scrypt` password hashing, SHA-256 hashed Bearer session tokens, RBAC authorization.

---

## 4. Running the Tests

To run the complete test suite across all engines (139 tests total):

### On Windows
```cmd
cd version2
run_tests.bat
```

### On Linux / macOS
```bash
cd version2
chmod +x run_tests.sh
./run_tests.sh
```

Or run directly with `pytest`:
```bash
cd version2
PYTHONPATH="e1_log_processing:e3_e4_backend:e2_threat_detection:integration/contracts" pytest e1_log_processing/tests e2_threat_detection/tests e3_e4_backend/tests integration
```

### Test Breakdown:
1. **E1 Log Processing Engine:** 29 tests (`e1_log_processing/tests/test_e1_processor.py`)
2. **E2 Threat Detection Engine:** 52 tests (`e2_threat_detection/tests/test_e2.py`, `test_e3_real_integration.py`)
3. **E3 & E4 Backend Engines:** 48 tests (`e3_e4_backend/tests/`)
4. **Integration Layer:** 10 tests (`integration/contracts/tests/test_contracts.py` — 6, `integration/orchestration/tests/test_coordinator.py` — 4)
**Total: 139 / 139 tests passing.**

---

## 5. Launching the Web Dashboard

### On Windows
```cmd
cd version2
run_dashboard.bat
```

### On Linux / macOS
```bash
cd version2
chmod +x run_dashboard.sh
./run_dashboard.sh
```

Open your browser to: **`http://127.0.0.1:8000`**

### Pre-configured Accounts:
- **System Admin:** `admin` / `Demo@12345`
- **Security Analyst:** `analyst` / `Demo@12345`
- **Network Operator:** `netops` / `Demo@12345`
