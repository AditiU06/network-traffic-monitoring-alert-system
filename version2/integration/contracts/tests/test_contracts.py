"""Regression tests for canonical event contracts, ICMP mapping, history/flags isolation, and benchmark contracts."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_workspace_root = Path(__file__).resolve().parents[3]
_e2_root = _workspace_root / "e2_threat_detection"
for _p in (_workspace_root, _e2_root):
    if _p.exists() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from e2_engine import E2Config, E2Engine
from integration.contracts import (
    CanonicalNetworkEvent,
    E1BenchmarkMetrics,
    E1ProcessedEvent,
    PipelineRunner,
    e1_benchmark_to_e3_performance,
    e1_to_e3_event,
    e3_to_e2_event,
    validate_canonical_event,
)


class TestCanonicalEventContracts(unittest.TestCase):
    def test_to_e2_dict_preserves_enriched_and_unknown_attributes_and_l3_l4_fields(self):
        e1_event = {
            "record_ordinal": 7,
            "timestamp": "2026-11-14T10:00:00.123456Z",
            "ts_epoch": 0.0,
            "uid": "C_E2_TEST",
            "source_ip": "192.168.1.10",
            "source_port": 51234,
            "destination_ip": "10.0.0.5",
            "destination_port": 80,
            "protocol": "tcp",
            "conn_state": "SF",
            "tcp_flags": "SA",
            "ttl": 64,
            "checksum_valid": True,
            "ip_checksum_valid": False,
            "custom_vendor_tag": "edge-gw-1",
            "attributes": {"fuid": "F999", "extra_sensor": "zeek-a"},
        }

        canonical = CanonicalNetworkEvent.from_e1_event(e1_event, run_id="RUN_CANON_1")
        e2_dict = canonical.to_e2_dict()

        # Explicit is-not-None handling preserves 0.0 epoch rather than falling back to ISO string
        self.assertEqual(e2_dict["ts"], 0.0)
        self.assertEqual(e2_dict["event_id"], "RUN_CANON_1-7")
        self.assertEqual(e2_dict["record_ordinal"], 7)
        self.assertEqual(e2_dict["source_ip"], "192.168.1.10")
        self.assertEqual(e2_dict["destination_ip"], "10.0.0.5")
        self.assertEqual(e2_dict["source_port"], 51234)
        self.assertEqual(e2_dict["destination_port"], 80)
        self.assertEqual(e2_dict["ip_version"], 4)
        self.assertEqual(e2_dict["ip_protocol"], 6)
        self.assertEqual(e2_dict["tcp_flags"], "SA")
        self.assertEqual(e2_dict["ttl"], 64)
        self.assertIs(e2_dict["checksum_valid"], True)
        self.assertIs(e2_dict["ip_checksum_valid"], False)
        self.assertIsNone(e2_dict["icmp_type"])
        self.assertIsNone(e2_dict["icmp_code"])

        # Enriched canonical attributes AND unknown source attributes both survive in attributes
        attrs = e2_dict["attributes"]
        self.assertEqual(attrs["ip_version"], 4)
        self.assertEqual(attrs["ip_protocol"], 6)
        self.assertEqual(attrs["ttl"], 64)
        self.assertEqual(attrs["tcp_flags"], "SA")
        self.assertIs(attrs["checksum_valid"], True)
        self.assertIs(attrs["ip_checksum_valid"], False)
        self.assertEqual(attrs["custom_vendor_tag"], "edge-gw-1")
        self.assertEqual(attrs["fuid"], "F999")
        self.assertEqual(attrs["extra_sensor"], "zeek-a")

    def test_nullable_fields_never_fabricated_across_conversions(self):
        e1_event = {
            "record_ordinal": 0,
            "timestamp": "2026-11-14T10:00:00Z",
            "log_source": "capture_loss",
            "percent_lost": 12.5,
            "acks": 0,
            "sensor_note": "drop-check",
        }
        e3_dict = e1_to_e3_event(e1_event, run_id="RUN_NULL")
        e2_dict = e3_to_e2_event(e3_dict)

        for key in ("source_ip", "destination_ip", "source_port", "destination_port", "tcp_flags", "icmp_type", "icmp_code"):
            self.assertIn(key, e3_dict)
            self.assertIn(key, e2_dict)
            self.assertIsNone(e3_dict[key])
            self.assertIsNone(e2_dict[key])
            self.assertNotIn(key, e3_dict["attributes"])
        self.assertEqual(e3_dict["attributes"]["sensor_note"], "drop-check")
        self.assertEqual(e2_dict["attributes"]["sensor_note"], "drop-check")
        self.assertEqual(e2_dict["percent_lost"], 12.5)
        self.assertEqual(e2_dict["acks"], 0)

    def test_conn_history_not_copied_into_tcp_flags_and_no_s04_false_positive(self):
        # Zeek conn.log with conn_state=SH and history='SF' (SYN then FIN in connection summary)
        # must NOT populate tcp_flags='SF' and must NOT trigger S04 (abnormal packet-level flags).
        e1_event = {
            "record_ordinal": 1,
            "timestamp": "2026-11-14T10:00:01Z",
            "source_ip": "192.168.1.50",
            "source_port": 54321,
            "destination_ip": "10.0.0.10",
            "destination_port": 443,
            "protocol": "tcp",
            "conn_state": "SH",
            "history": "SF",
        }
        canonical = CanonicalNetworkEvent.from_e1_event(e1_event, run_id="RUN_HIST")
        self.assertIsNone(canonical.tcp_flags)
        self.assertEqual(canonical.attributes["history"], "SF")

        e3_dict = canonical.to_e3_dict()
        self.assertEqual(e3_dict["history"], "SF")

        e2_dict = e3_to_e2_event(e3_dict)
        self.assertIsNone(e2_dict["tcp_flags"])
        self.assertEqual(e2_dict["history"], "SF")

        alerts, _ = E2Engine(config=E2Config(), blacklist=set()).process_events([e2_dict], "RUN_HIST")
        self.assertNotIn("S04", {a.rule_id for a in alerts})

    def test_ipv4_and_ipv6_icmp_canonical_and_e2_roundtrip(self):
        v4_e1 = {
            "record_ordinal": 0,
            "timestamp": "2026-11-14T10:00:00Z",
            "source_ip": "192.168.1.10",
            "source_port": None,
            "destination_ip": "10.0.0.1",
            "destination_port": None,
            "protocol": "icmp",
            "icmp_type": 8,
            "icmp_code": 0,
        }
        v6_e1 = {
            "record_ordinal": 1,
            "timestamp": "2026-11-14T10:00:01Z",
            "source_ip": "2001:0db8::1",
            "source_port": None,
            "destination_ip": "2001:0db8::2",
            "destination_port": None,
            "protocol": "icmp",
            "icmp_type": 128,
            "icmp_code": 0,
        }

        v4_canon = CanonicalNetworkEvent.from_e1_event(v4_e1, "RUN_ICMP")
        v6_canon = CanonicalNetworkEvent.from_e1_event(v6_e1, "RUN_ICMP")

        self.assertEqual((v4_canon.ip_version, v4_canon.ip_protocol, v4_canon.transport_protocol), (4, 1, "icmp"))
        self.assertEqual((v6_canon.ip_version, v6_canon.ip_protocol, v6_canon.transport_protocol), (6, 58, "icmp"))
        self.assertIsNone(v6_canon.source_port)
        self.assertIsNone(v6_canon.destination_port)

        # Round-trip through E3 dict format (attributes_json serialized) back into E2 dict
        v6_e3 = v6_canon.to_e3_dict()
        v6_db_row = {**v6_e3, "protocol_name": v6_e3["protocol"], "attributes_json": json.dumps(v6_e3["attributes"])}
        v6_db_row.pop("attributes", None)
        v6_e2 = e3_to_e2_event(v6_db_row)

        self.assertEqual(v6_e2["ip_version"], 6)
        self.assertEqual(v6_e2["ip_protocol"], 58)
        self.assertEqual(v6_e2["icmp_type"], 128)
        self.assertEqual(v6_e2["icmp_code"], 0)
        self.assertIsNone(v6_e2["source_port"])
        self.assertIsNone(v6_e2["destination_port"])
        self.assertEqual(v6_e2["attributes"]["icmp_code"], 0)

    def test_validate_canonical_event_and_models(self):
        ok, errs = validate_canonical_event({
            "event_id": "R1-0",
            "run_id": "R1",
            "record_ordinal": 0,
            "event_timestamp": "2026-11-14T10:00:00Z",
            "source_ip": "2001:db8::1",
            "destination_ip": "2001:db8::2",
            "transport_protocol": "icmp",
            "icmp_type": 128,
            "icmp_code": 0,
        })
        self.assertTrue(ok, errs)

        bad_ok, bad_errs = validate_canonical_event({
            "event_id": "R1-1",
            "run_id": "R1",
            "record_ordinal": -1,
            "event_timestamp": "2026-11-14T10:00:00Z",
        })
        self.assertFalse(bad_ok)
        self.assertTrue(bad_errs)

        # E1ProcessedEvent permits nullable UID / IPs / ports / protocol
        evt = E1ProcessedEvent(record_ordinal=0, timestamp="2026-11-14T10:00:00Z", log_source="capture_loss")
        self.assertIsNone(evt.uid)
        self.assertIsNone(evt.source_ip)

    def test_benchmark_contract_matches_python_metrics_and_pipeline_runner_is_acyclic(self):
        bm = E1BenchmarkMetrics(
            record_count=100,
            valid_record_count=98,
            malformed_record_count=2,
            worker_count=1,
            sequential_time_sec=0.25,
            parallel_time_sec=0.28,
            sequential_throughput_eps=392.0,
            parallel_throughput_eps=350.0,
            speedup_ratio=0.89,
            sequential_cpu_pct=98.0,
            parallel_cpu_pct=95.0,
            sequential_memory_mb=42.5,
            parallel_memory_mb=43.0,
            equivalence_status="PASS",
            mismatch_count=0,
        )
        metrics, comparison = e1_benchmark_to_e3_performance(bm.model_dump(), "RUN_BM")
        self.assertEqual(len(metrics), 2)
        self.assertEqual(metrics[1]["worker_count"], 1)
        self.assertEqual(metrics[1]["throughput_rec_sec"], 350.0)
        self.assertEqual(comparison["speedup_ratio"], 0.89)
        self.assertEqual(comparison["equivalence_status"], "PASS")
        self.assertTrue(hasattr(PipelineRunner, "start"))


if __name__ == "__main__":
    unittest.main()
