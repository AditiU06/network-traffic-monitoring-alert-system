# E2 – Rule-Based Threat Detection & Alert Prioritization Engine

Language: **Python 3.10+**. No third-party packages at runtime
(`openpyxl` only for `tools/build_rules_from_excel.py` and Excel verification tests).

> **Integration Overview:** E2 communicates with E3 through `e2_engine/e3_interface.py` (`E3Interface`),
> implemented for production SQLite persistence by `E3ServiceAdapter` (`e2_engine/e3_adapter.py`)
> and for isolated tests by `InMemoryE3`.

## 1. Workflow

```
E1 parses logs ──► E3 stores events ──► E2.run(run_id) ──► E3 stores alerts ──► E4 shows them
                                          │
   get_run_status == COMPLETED ◄──────────┤ 1 fetch pages of events via E3Interface
                                          │ 2 normalise each record (bad record -> skipped, counted)
                                          │ 3 sort by (timestamp, event_id)   <- same order in every E1 mode
                                          │ 4 rules: single-event + time-window detectors (hash-map dispatch)
                                          │ 5 cooldown check per (rule, key)  -> suppress or keep
                                          │ 6 push kept alerts into AlertMaxHeap
                                          │ 7 pop heap (CRITICAL first) and send to E3 in batches, retry on failure
                                          └ 8 return DetectionSummary
```

## 2. Rules (from Excel) → Event Fields

Rules live in `e2_engine/rules/rules.json`, generated from `zeek_network_transport_alerts.xlsx` by `tools/build_rules_from_excel.py`.
Severity/name/trigger text are copied from the Excel; the script **stops** if an Excel row has no machine condition,
and a test checks all 38 rows (name + severity) against the Excel.

| Excel rows | Severity | How E2 detects it | Fields needed in the E3 event |
|---|---|---|---|
| R01 Address_Scan | CRITICAL | window 300 s: failed TCP conns, per (src_ip, dst_port), **> 25** unique dst_ip | proto, conn_state, src_ip, dst_ip, dst_port |
| R02 Port_Scan | CRITICAL | window 300 s: failed TCP conns, per (src_ip, dst_ip), **≥ 15** unique dst_port | same |
| R03–R06 fragment_* | CRITICAL | single event: weird name | `weird_name` (or `name` when log_source=weird) |
| R07 Retransmission_Inconsistency | CRITICAL | notice/weird name **or** conn.log `history` contains `'r'` (responder retransmission) | `history`, `notice_type` / `weird_name` |
| R08 FIN_storm, R09 SYN_after_partial, R11 SYN_with_data, R12 RST_storm | HIGH | weird name | `weird_name` |
| R10 TCP_christmas | HIGH | weird name **or** flags ⊇ {FIN,URG,PSH} | `tcp_flags` |
| R13 Content_Gap | HIGH | notice/weird name **or** conn.log `history` contains `'c'` (bad checksum/sequence gap) | `history`, `notice_type` |
| R14 Traceroute | HIGH | window 180 s: packet with TTL < 10 **and** ≥ 3 ICMP Time-Exceeded to the same host | `ttl`, `icmp_type`, src_ip, dst_ip |
| R15–R25 weirds | MEDIUM | weird name | `weird_name` |
| R26/R27 DPD | MEDIUM | notice name | `notice_type` |
| R28 Tunnel | MEDIUM | any record from tunnel.log | `log_source` |
| R29 Too_Much_Loss | LOW | capture_loss record, `percent_lost > 10` | `log_source`, `percent_lost` |
| R30 Too_Little_Traffic | LOW | capture_loss record, `acks < 1` | `log_source`, `acks` |
| R31–R34 checksums | LOW | weird name **or** checksum flag invalid (IP / TCP / UDP / ICMP) | `checksum_valid`, `ip_checksum_valid`, proto |
| R35–R37 weirds | LOW | weird name | `weird_name` |
| R38 new host/service | LOW | any record from known_hosts / known_services | `log_source` |

**Severity / priority:** severity = the Excel "Priority" column (CRITICAL/HIGH/MEDIUM/LOW). Numeric priority =
4/3/2/1 (higher = more urgent, used by `AlertMaxHeap`). The Excel has one column, so priority is derived from it; a
rule may override `priority` in `rules.json`.

### Supplementary Rules (FR-04, proposed defaults — `S01`–`S04`, `S06`–`S07`)
| ID | Rule | Proposed condition | Sev. |
|---|---|---|---|
| S01 | SYN flood | ≥ 100 SYN-only (or conn_state S0) from one src to one dst:port in 10 s | HIGH |
| S02 | ICMP sweep | ICMP echo to ≥ 10 unique hosts from one src in 60 s | MEDIUM |
| S03 | Ping flood | ≥ 100 ICMP echo from one src to one dst in 10 s | HIGH |
| S04 | Abnormal TCP flags | NULL, SYN+FIN, SYN+RST (Xmas is R10) | HIGH |
| S06 | Blacklisted IP | src or dst in `rules/blacklist.txt` (IPv4+IPv6, hash set) | HIGH |
| S07 | High Volume / DoS Anomaly | `orig_bytes > 50,000` or `orig_pkts > 1,000` with 0 responder bytes/packets | HIGH |

These threshold defaults are configurable in `tools/build_rules_from_excel.py` (then re-run it). Set `include_supplementary_rules=False` in `E2Config` to switch them off.

## 3. Configurable Defaults (`E2Config` & `rules.json`)
1. **Cooldown length** – default **300 s** (`E2Config.cooldown_sec`), per-rule override possible.
2. **Supplementary rule thresholds/severities** – table above.
3. **Blacklist content** – `rules/blacklist.txt` contains placeholder addresses (`203.0.113.66`, `2001:db8::bad`).
4. **"Failed connection" states** for R01/R02 – includes `S0`, `REJ`, `RSTOS0` (`FAILED` in `build_rules_from_excel.py`).
5. **R29 boundary** – uses `percent_lost > 10`.
6. **R30 boundary** – uses `acks < 1`.
7. **Priority vs severity** – numeric priority (`4..1`) derived from severity unless overridden in `rules.json`.

## 4. Folder Structure
```
e2_threat_detection/
├─ run_e2.py                       command-line runner
├─ e2_engine/
│  ├─ config.py       E2Config (cooldown, batch sizes, retries ...)
│  ├─ models.py       Severity, NetEvent, Rule, Hit, Alert, DetectionSummary
│  ├─ normalizer.py   raw E3 record -> NetEvent (field-name ALIASES live here)
│  ├─ rules_loader.py rules.json + blacklist loader/validator
│  ├─ detectors.py    single-event + window detectors, hash-map DetectorSet
│  ├─ cooldown.py     CooldownManager: (rule, key) -> last alert time
│  ├─ heap.py         AlertMaxHeap: custom binary priority max-heap
│  ├─ engine.py       E2Engine.process_events() / run()
│  ├─ e3_interface.py E3Interface ABC + InMemoryE3 test stand-in
│  ├─ e3_adapter.py   E3ServiceAdapter bridging E2 to E3 DataManagementService
│  └─ rules/          rules.json, blacklist.txt, zeek_network_transport_alerts.xlsx
├─ tools/             build_rules_from_excel.py, make_sample_data.py
├─ sample_data/       sample_events.jsonl
└─ tests/             test_e2.py, test_e3_real_integration.py
```

## 5. How the Code Works
* **normalizer** – Maps field aliases (`id.orig_h`, `src_ip`, `source_ip`, etc.) to `NetEvent`. Missing/invalid core fields (`event_id`, timestamp, malformed IP/port) raise `EventValidationError`; the engine catches it, counts an error, and moves on. Optional fields become `None`.
* **rules.json** – Each rule has a list of detectors: `label`, `log_source`, `match`, `blacklist`, `window_unique`, `window_combo`.
* **DetectorSet** – Builds hash maps `label → detectors`, `log_source → detectors`, `proto → detectors`, so an event only evaluates applicable detectors.
* **Window detectors** – Per key (e.g. `(src_ip, dst_ip)`), maintain a `deque` of recent events plus a count map; old entries evict when `now − ts > window`.
* **CooldownManager** – Tracks `(rule_id, key) → last_alert_ts` in event time via `check_and_record()`.
* **AlertMaxHeap** – Binary max-heap ordered by priority (`4..1`) with deterministic tie-breakers (`event_time`, `rule_id`, `source_ip`, `alert_id`).
* **Alert ID** – SHA-1 hash of `(run_id, rule_id, src_ip, trigger_event_id)` for idempotent persistence across retries/re-runs.
* **Consistency (NFR-03)** – Events are sorted by `(ts, event_id)` before detection so input order does not alter alerts.

## 6. Run & Verify
```bash
python -m unittest discover -s tests -v
python run_e2.py --events sample_data/sample_events.jsonl --run-id RUN1
python tools/build_rules_from_excel.py           # only after editing the Excel/specs
```

## 7. Connecting E2 to E3 and E1
E2 connects to E3 via `E3Interface` (`e2_engine/e3_interface.py`) or `E3ServiceAdapter` (`e2_engine/e3_adapter.py`) speaking directly to `DataManagementService`:

```bash
python run_e2.py --e3-db ../network_monitor.db --run-id <run_id>
```

1. **E3 Integration:** `E3ServiceAdapter` maps `get_run(run_id)`, `get_events_for_detection(run_id)` (keyset pagination), `save_alerts(...)` (with `QUEUED` retry/flush protection), and `mark_events_evaluated(event_ids)`.
2. **E1 Integration:** `e1_log_processing/processor.py` (`E1LogProcessor`) emits deterministic `record_ordinal` values and supports 18+ Zeek log types (`conn`, `weird`, `notice`, `tunnel`, `capture_loss`, `known_hosts`, `known_services`, etc.), which `PipelineCoordinator` persists into E3 before invoking `E2Engine`.

## 8. Known Limitations
* S01 SYN flood is per source; spoofed-source floods need a per-victim rule.
* R14 traceroute simplifies Zeek's src-dst pair to originator IP.
* All events of a run are loaded and sorted in memory inside `E2Engine.process_events`.
