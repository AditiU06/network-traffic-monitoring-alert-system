"""Comprehensive unit and integration test suite for E1 Concurrent Log Processing Engine."""
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from e1_log_processing.processor import (
    E1LogProcessor,
    SUPPORTED_LOG_TYPES,
    parse_zeek_record,
    parse_zeek_separator,
)
from integration.contracts.event_contract import CanonicalNetworkEvent


class TestE1LogParser(unittest.TestCase):
    def setUp(self):
        self.processor = E1LogProcessor(max_workers=4)

    def test_parse_zeek_separator_hex_and_escapes(self):
        """Verifies correct decoding of Zeek #separator directives."""
        self.assertEqual(parse_zeek_separator("\\x09"), "\t")
        self.assertEqual(parse_zeek_separator("\\x20"), " ")
        self.assertEqual(parse_zeek_separator("\\t"), "\t")
        self.assertEqual(parse_zeek_separator(","), ",")

    def test_timestamp_fractional_precision_and_no_fabrication(self):
        """Verifies fractional timestamp precision is preserved and no timestamps are fabricated."""
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
        
        # 1. Valid fractional timestamp
        parts = ["1526763439.123456", "C101", "192.168.1.1", "54321", "10.0.0.1", "80"]
        ev, err = parse_zeek_record(parts, fields, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertIsNotNone(ev)
        self.assertIn("2018-05-19", ev["timestamp"])
        self.assertIn("123456", ev["timestamp"])
        self.assertAlmostEqual(ev["ts_epoch"], 1526763439.123456, places=5)

        # 2. Missing/invalid timestamp -> must record error, NOT fabricate fake timestamp
        bad_parts = ["-", "C102", "192.168.1.1", "54321", "10.0.0.1", "80"]
        ev_bad, err_bad = parse_zeek_record(bad_parts, fields, 1, "conn", 2, "\t".join(bad_parts))
        self.assertIsNone(ev_bad)
        self.assertIsNotNone(err_bad)
        self.assertEqual(err_bad.error_category, "INVALID_TIMESTAMP")

        corrupt_parts = ["not_a_time", "C103", "192.168.1.1", "54321", "10.0.0.1", "80"]
        ev_corrupt, err_corrupt = parse_zeek_record(corrupt_parts, fields, 2, "conn", 3, "\t".join(corrupt_parts))
        self.assertIsNone(ev_corrupt)
        self.assertIsNotNone(err_corrupt)
        self.assertEqual(err_corrupt.error_category, "INVALID_TIMESTAMP")

    def test_ip_validation_no_zero_substitution(self):
        """Verifies valid IPs pass and missing IPs are not replaced with 0.0.0.0."""
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
        
        # Valid IPv4 and IPv6
        parts = ["1526763439.0", "C104", "2001:db8::1", "54321", "10.0.0.1", "80"]
        ev, err = parse_zeek_record(parts, fields, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["source_ip"], "2001:db8::1")
        self.assertEqual(ev["destination_ip"], "10.0.0.1")

        # Invalid IP -> Parse error
        bad_ip_parts = ["1526763439.0", "C105", "999.999.999.999", "54321", "10.0.0.1", "80"]
        ev_bad, err_bad = parse_zeek_record(bad_ip_parts, fields, 1, "conn", 2, "\t".join(bad_ip_parts))
        self.assertIsNone(ev_bad)
        self.assertEqual(err_bad.error_category, "INVALID_SOURCE_IP")

        # Missing IP -> preserved as None, NOT 0.0.0.0
        missing_ip_parts = ["1526763439.0", "C106", "-", "54321", "-", "80"]
        ev_miss, err_miss = parse_zeek_record(missing_ip_parts, fields, 2, "conn", 3, "\t".join(missing_ip_parts))
        self.assertIsNone(err_miss)
        self.assertIsNone(ev_miss["source_ip"])
        self.assertIsNone(ev_miss["destination_ip"])

    def test_port_validation(self):
        """Verifies port range validation (0-65535)."""
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
        
        # Port out of range
        bad_port_parts = ["1526763439.0", "C107", "10.0.0.1", "70000", "10.0.0.2", "80"]
        ev, err = parse_zeek_record(bad_port_parts, fields, 0, "conn", 1, "\t".join(bad_port_parts))
        self.assertIsNone(ev)
        self.assertEqual(err.error_category, "INVALID_SOURCE_PORT")

        # Non-numeric ports must raise parse errors rather than becoming None (D-04)
        alpha_src = ["1526763439.0", "C107B", "10.0.0.1", "abc", "10.0.0.2", "80"]
        ev_s, err_s = parse_zeek_record(alpha_src, fields, 1, "conn", 2, "\t".join(alpha_src))
        self.assertIsNone(ev_s)
        self.assertEqual(err_s.error_category, "INVALID_SOURCE_PORT")

        alpha_dst = ["1526763439.0", "C107C", "10.0.0.1", "5000", "10.0.0.2", "xyz"]
        ev_d, err_d = parse_zeek_record(alpha_dst, fields, 2, "conn", 3, "\t".join(alpha_dst))
        self.assertIsNone(ev_d)
        self.assertEqual(err_d.error_category, "INVALID_DEST_PORT")

    def test_field_count_mismatch(self):
        """Verifies row truncation or overflow is flagged as FIELD_COUNT_MISMATCH."""
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
        parts = ["1526763439.0", "C108", "10.0.0.1"]
        ev, err = parse_zeek_record(parts, fields, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(ev)
        self.assertEqual(err.error_category, "FIELD_COUNT_MISMATCH")

    def test_supported_log_types_coverage(self):
        """Tests field mapping and anomaly preservation for all 18 supported Zeek log types."""
        self.assertGreaterEqual(len(SUPPORTED_LOG_TYPES), 18)

        # 1. Weird log: name -> weird_name, notice -> notice_flag (boolean, not notice_type!)
        w_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "name", "addl", "notice", "peer"]
        w_parts = ["1526763439.0", "W101", "192.168.1.10", "4444", "10.0.0.1", "80", "fragment_overlap", "-", "T", "zeek"]
        ev, err = parse_zeek_record(w_parts, w_fields, 0, "weird", 1, "\t".join(w_parts))
        self.assertIsNone(err)
        self.assertEqual(ev["weird_name"], "fragment_overlap")
        self.assertTrue(ev["notice_flag"])
        self.assertIsNone(ev["notice_type"])  # Notice flag must NOT be converted to notice_type!

        # 2. Notice log: note -> notice_type
        n_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "note", "msg", "sub", "action"]
        n_parts = ["1526763439.0", "N101", "192.168.1.11", "5555", "10.0.0.1", "22", "Scan::Port_Scan", "Port scan seen", "sub-info", "Notice::ACTION_LOG"]
        ev_n, err_n = parse_zeek_record(n_parts, n_fields, 1, "notice", 2, "\t".join(n_parts))
        self.assertIsNone(err_n)
        self.assertEqual(ev_n["notice_type"], "Scan::Port_Scan")
        self.assertEqual(ev_n["action"], "Notice::ACTION_LOG")
        self.assertEqual(ev_n["addl"], "sub-info")

        # 3. Tunnel log: tunnel_type
        t_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "tunnel_type", "action"]
        t_parts = ["1526763439.0", "T101", "192.168.1.12", "6666", "10.0.0.1", "0", "Tunnel::GRE", "Tunnel::DISCOVER"]
        ev_t, err_t = parse_zeek_record(t_parts, t_fields, 2, "tunnel", 3, "\t".join(t_parts))
        self.assertIsNone(err_t)
        self.assertEqual(ev_t["tunnel_type"], "Tunnel::GRE")

        # 4. Capture loss log: percent_lost, acks, gaps
        c_fields = ["ts", "ts_delta", "peer", "gaps", "acks", "percent_lost"]
        c_parts = ["1526763439.0", "0.0", "zeek-worker-1", "12", "150", "12.5"]
        ev_c, err_c = parse_zeek_record(c_parts, c_fields, 3, "capture_loss", 4, "\t".join(c_parts))
        self.assertIsNone(err_c)
        self.assertEqual(ev_c["percent_lost"], 12.5)
        self.assertEqual(ev_c["acks"], 150)
        self.assertEqual(ev_c["gaps"], 12)

        # 5. DNS log: query
        d_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query"]
        d_parts = ["1526763439.0", "D101", "192.168.1.13", "5353", "8.8.8.8", "53", "udp", "malicious.example.com"]
        ev_d, err_d = parse_zeek_record(d_parts, d_fields, 4, "dns", 5, "\t".join(d_parts))
        self.assertIsNone(err_d)
        self.assertEqual(ev_d["query"], "malicious.example.com")
        self.assertEqual(ev_d["protocol"], "udp")

        # 6. HTTP log: method, uri, host, status_code
        h_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri", "status_code"]
        h_parts = ["1526763439.0", "H101", "192.168.1.14", "45678", "10.0.0.1", "80", "POST", "example.com", "/login", "200"]
        ev_h, err_h = parse_zeek_record(h_parts, h_fields, 5, "http", 6, "\t".join(h_parts))
        self.assertIsNone(err_h)
        self.assertEqual(ev_h["method"], "POST")
        self.assertEqual(ev_h["host"], "example.com")
        self.assertEqual(ev_h["uri"], "/login")
        self.assertEqual(ev_h["status_code"], 200)

    def test_complete_content_sequential_vs_parallel_equivalence(self):
        """Verifies complete field-by-field output equivalence between sequential and parallel workers."""
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".log") as tmp:
            tmp.write("#separator \\x09\n")
            tmp.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n")
            t0 = 1526763400
            for i in range(120):
                tmp.write(f"{t0 + i}.123456\tC_{i:04d}\t192.168.1.{10 + (i % 20)}\t{40000 + i}\t10.0.0.1\t{80 + (i % 5)}\ttcp\thttp\t0.05\t{100 + i}\t{500 + i}\tSF\n")
            tmp_path = Path(tmp.name)

        try:
            # Run sequential
            seq_events, seq_perf, _, _, seq_errs = self.processor.process(tmp_path, mode="SEQUENTIAL")
            # Run parallel with 4 workers
            par_events, par_perf, comp, _, par_errs = self.processor.process(tmp_path, mode="MULTITHREADED", workers=4)

            self.assertEqual(len(seq_errs), 0)
            self.assertEqual(len(par_errs), 0)
            self.assertEqual(len(seq_events), 120)
            self.assertEqual(len(par_events), 120)

            # Complete dictionary content equivalence check
            for se, pe in zip(seq_events, par_events):
                self.assertEqual(se, pe)

            # Check benchmark mode equivalence evaluation
            _, _, bench_comp, _, _ = self.processor.process(tmp_path, mode="BENCHMARK", workers=4)
            self.assertEqual(bench_comp["equivalence_status"], "PASS")
            self.assertEqual(bench_comp["mismatch_count"], 0)
        finally:
            tmp_path.unlink(missing_ok=True)

    def _write_temp_log(self, content: str, name: str = "conn.log") -> Path:
        tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        path = Path(tmp_dir) / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_streaming_multiple_batches_and_final_incomplete_batch(self):
        """Verifies bounded-batch streaming processes full and final partial batches without loss or duplication."""
        lines = [
            "#separator \\x09",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
        ]
        for i in range(10):
            lines.append(f"152676340{i}.5\tU{i}\t192.168.1.{10 + i}\t{1000 + i}\t10.0.0.1\t80\ttcp")
        log_path = self._write_temp_log("\n".join(lines) + "\n")

        proc = E1LogProcessor(max_workers=3, batch_size=4)
        streamed_sizes = [len(b[0]) for b in proc._stream_batches(log_path)]
        self.assertEqual(streamed_sizes, [4, 4, 2])

        seq_events, _, _, _, seq_errs = proc.process(log_path, mode="SEQUENTIAL")
        mt_events, _, _, _, mt_errs = proc.process(log_path, mode="MULTITHREADED", workers=3)

        self.assertEqual(seq_errs, [])
        self.assertEqual(mt_errs, [])
        self.assertEqual([e["record_ordinal"] for e in seq_events], list(range(10)))
        self.assertEqual([e["record_ordinal"] for e in mt_events], list(range(10)))
        self.assertEqual(seq_events, mt_events)

    def test_multithreaded_matches_sequential_with_errors_and_ordering(self):
        """Verifies sequential and multithreaded outputs and errors match deterministically across batches."""
        content = "\n".join([
            "#separator \\x09",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
            "1526763400.1\tU0\t192.168.1.1\t1000\t10.0.0.1\t80\ttcp",
            "bad_ts\tU1\t192.168.1.2\t1001\t10.0.0.1\t80\ttcp",
            "1526763402.1\tU2\t192.168.1.3\t1002\t10.0.0.1\t80\ttcp",
            "1526763403.1\tU3\tbad_ip\t1003\t10.0.0.1\t80\ttcp",
            "1526763404.1\tU4\t192.168.1.5",
            "1526763405.1\tU5\t192.168.1.6\t1005\t10.0.0.1\t443\ttcp",
            "1526763406.1\tU6\t192.168.1.7\t1006\t10.0.0.1\t53\tudp",
        ]) + "\n"
        log_path = self._write_temp_log(content)

        proc = E1LogProcessor(max_workers=3, batch_size=2)
        seq_events, _, _, _, seq_errs = proc.process(log_path, mode="SEQUENTIAL")
        mt_events, _, _, _, mt_errs = proc.process(log_path, mode="MULTITHREADED", workers=3)

        self.assertEqual(seq_events, mt_events)
        self.assertEqual(seq_errs, mt_errs)
        self.assertEqual([e["record_ordinal"] for e in mt_events], [0, 2, 5, 6])
        self.assertEqual([err["line_number"] for err in mt_errs], [4, 6, 7])

    def test_directive_changes_fields_separator_and_path(self):
        """Verifies mid-file #fields, #separator, and #path changes in streaming and benchmark modes."""
        content = "\n".join([
            "#separator \\x09",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
            "1526763400.1\tC1\t192.168.1.10\t1234\t10.0.0.1\t80\ttcp",
            "1526763401.1\tC2\t192.168.1.11\t1235\t10.0.0.1\t443\ttcp",
            "#separator ,",
            "#path,dns",
            "#fields,ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,query",
            "1526763402.1,D1,192.168.1.12,5353,8.8.8.8,53,udp,example.org",
            "1526763403.1,D2,192.168.1.13,5354,8.8.4.4,53,udp,test.org",
        ]) + "\n"
        log_path = self._write_temp_log(content, name="mixed.log")

        proc = E1LogProcessor(max_workers=2, batch_size=10)
        for mode_kwargs in ({"mode": "SEQUENTIAL"}, {"mode": "MULTITHREADED", "workers": 2}, {"mode": "BENCHMARK", "workers": 2}):
            events, _, _, _, errs = proc.process(log_path, **mode_kwargs)
            self.assertEqual(errs, [])
            self.assertEqual(len(events), 4)
            self.assertEqual(events[0]["log_source"], "conn")
            self.assertEqual(events[1]["log_source"], "conn")
            self.assertEqual(events[2]["log_source"], "dns")
            self.assertEqual(events[2]["query"], "example.org")
            self.assertEqual(events[3]["log_source"], "dns")
            self.assertEqual(events[3]["query"], "test.org")
            self.assertTrue(all(e["source_format"] == "zeek" for e in events))

    def test_record_ordinal_and_physical_line_numbers_across_comments_and_blanks(self):
        """Verifies record ordinals and physical 1-based line numbers across comments, blank lines, and batches."""
        content = "\n".join([
            "#separator \\x09",                                                    # line 1
            "",                                                                     # line 2
            "# comment line",                                                       # line 3
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto", # line 4
            "#types\ttime\tstring\taddr\tport\taddr\tport\tstring",                 # line 5
            "1526763400.1\tU0\t192.168.1.1\t1000\t10.0.0.1\t80\ttcp",               # line 6, ordinal 0
            "",                                                                     # line 7
            "bad_ts\tU1\t192.168.1.2\t1001\t10.0.0.1\t80\ttcp",                     # line 8, ordinal 1 (error)
            "# another comment",                                                    # line 9
            "1526763402.1\tU2\t192.168.1.3\t1002\t10.0.0.1\t80\ttcp",               # line 10, ordinal 2
        ]) + "\n"
        log_path = self._write_temp_log(content)

        proc = E1LogProcessor(max_workers=2, batch_size=2)
        events, _, _, _, errs = proc.process(log_path, mode="MULTITHREADED", workers=2)

        self.assertEqual([(e["record_ordinal"], e["line_number"]) for e in events], [(0, 6), (2, 10)])
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["line_number"], 8)

    def test_unmapped_zeek_fields_preserved_and_canonical_mapping(self):
        """Verifies unmapped Zeek fields reach CanonicalNetworkEvent.attributes without nesting."""
        fields = [
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "proto", "fuid", "mime_type", "sha256", "custom_tag", "empty_col",
        ]
        parts = [
            "1526763439.5", "F1", "2001:0db8:0000::1", "443", "10.0.0.5", "55555",
            "tcp", "FUID123", "application/pdf", "deadbeef", "zeek-extra", "null",
        ]
        ev, err = parse_zeek_record(parts, fields, 0, "files", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["source_ip"], "2001:db8::1")
        self.assertEqual(ev["source_format"], "zeek")
        self.assertEqual(ev["attributes"]["fuid"], "FUID123")
        self.assertEqual(ev["attributes"]["mime_type"], "application/pdf")
        self.assertEqual(ev["attributes"]["sha256"], "deadbeef")
        self.assertEqual(ev["attributes"]["custom_tag"], "zeek-extra")
        self.assertNotIn("empty_col", ev["attributes"])
        self.assertNotIn("id.orig_h", ev["attributes"])

        canonical = CanonicalNetworkEvent.from_e1_event(ev, run_id="run-1")
        self.assertEqual(canonical.source_ip, "2001:db8::1")
        self.assertEqual(canonical.destination_ip, "10.0.0.5")
        self.assertEqual(canonical.source_port, 443)
        self.assertEqual(canonical.destination_port, 55555)
        self.assertNotIn("attributes", canonical.attributes)
        self.assertEqual(canonical.attributes["fuid"], "FUID123")
        self.assertEqual(canonical.attributes["sha256"], "deadbeef")

        # known_services: port_num maps only to destination_port
        ks_fields = ["ts", "host", "port_num", "port_proto", "service"]
        ks_parts = ["1526763439.5", "10.0.0.10", "22", "tcp", "ssh"]
        ks_ev, ks_err = parse_zeek_record(ks_parts, ks_fields, 0, "known_services", 1, "\t".join(ks_parts))
        self.assertIsNone(ks_err)
        self.assertEqual(ks_ev["source_ip"], "10.0.0.10")
        self.assertIsNone(ks_ev["source_port"])
        self.assertEqual(ks_ev["destination_port"], 22)

    def test_benchmark_statistics_mapping_and_parity_enforcement(self):
        """Verifies BenchmarkResult stats mapping and parity FAIL behavior."""
        lines = [
            "#separator \\x09",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto",
        ]
        for i in range(9):
            lines.append(f"152676340{i}.5\tU{i}\t192.168.1.{10 + i}\t{2000 + i}\t10.0.0.1\t80\ttcp")
        lines.append("bad_ts\tU9\t192.168.1.19\t2009\t10.0.0.1\t80\ttcp")
        log_path = self._write_temp_log("\n".join(lines) + "\n")

        proc = E1LogProcessor(max_workers=2, batch_size=3)
        result = proc.benchmark(log_path, workers=2)

        self.assertEqual(result.record_count, 10)
        self.assertEqual(result.valid_record_count, 9)
        self.assertEqual(result.malformed_record_count, 1)
        self.assertEqual(result.worker_count, 2)
        self.assertEqual(result.warmup_runs, 2)
        self.assertEqual(result.measured_runs, 5)
        self.assertEqual(result.benchmark_scope, "parsing_preloaded_records")
        self.assertEqual(result.cpu_metric_scope, "process_cpu_pct")
        self.assertEqual(result.memory_metric_scope, "total_process_peak_rss_mb")
        self.assertEqual(result.equivalence_status, "PASS")
        self.assertEqual(result.mismatch_count, 0)
        self.assertAlmostEqual(
            result.sequential_throughput_eps,
            round(9 / result.sequential_time_sec, 2),
            places=2,
        )
        self.assertAlmostEqual(
            result.parallel_throughput_eps,
            round(9 / result.parallel_time_sec, 2),
            places=2,
        )
        self.assertIsNotNone(result.sequential_min_sec)
        self.assertIsNotNone(result.sequential_max_sec)
        self.assertIsNotNone(result.sequential_std_dev_sec)
        self.assertIsNotNone(result.parallel_min_sec)
        self.assertIsNotNone(result.parallel_max_sec)
        self.assertIsNotNone(result.parallel_std_dev_sec)
        self.assertLessEqual(result.sequential_min_sec, result.sequential_time_sec)
        self.assertLessEqual(result.sequential_time_sec, result.sequential_max_sec)
        self.assertLessEqual(result.parallel_min_sec, result.parallel_time_sec)
        self.assertLessEqual(result.parallel_time_sec, result.parallel_max_sec)

        # Force parity mismatch -> BENCHMARK must report FAIL and return no production events/errors
        with patch.object(proc, "_run_parallel_batches", return_value=([], [])):
            events, _, comp, _, errs = proc.process(log_path, mode="BENCHMARK", workers=2)
            self.assertEqual(comp["equivalence_status"], "FAIL")
            self.assertGreater(comp["mismatch_count"], 0)
            self.assertEqual(events, [])
            self.assertEqual(errs, [])

    def test_invalid_workers_modes_and_batch_sizes(self):
        """Verifies 1-16 worker contract and strict rejection of invalid worker counts, batch sizes, and modes."""
        for valid_workers in (1, 16):
            proc_ok = E1LogProcessor(max_workers=valid_workers)
            self.assertEqual(proc_ok.max_workers, valid_workers)

        for bad_workers in (0, -1, 17, True, False, "4", 2.5):
            with self.assertRaises(ValueError):
                E1LogProcessor(max_workers=bad_workers)

        for bad_batch in (0, -5, True, "10"):
            with self.assertRaises(ValueError):
                E1LogProcessor(batch_size=bad_batch)

        log_path = self._write_temp_log("#separator \\x09\n#fields\tts\n1526763400.1\n1526763401.1\n")
        proc = E1LogProcessor(max_workers=2)
        with self.assertRaises(ValueError):
            proc.process(log_path, mode="INVALID_MODE")
        with self.assertRaises(ValueError):
            proc.process(log_path, mode="PARALLEL")
        with self.assertRaises(ValueError):
            proc.process(log_path, mode="SEQUENTIAL", workers=2)
        for bad_mt_workers in (0, 17, True, "2"):
            with self.assertRaises(ValueError):
                proc.process(log_path, mode="MULTITHREADED", workers=bad_mt_workers)

        # 1-worker and 16-worker multithreaded execution are valid
        ev_1, perf_1, _, _, err_1 = proc.process(log_path, mode="MULTITHREADED", workers=1)
        self.assertEqual(len(ev_1), 2)
        self.assertEqual(err_1, [])
        self.assertEqual(perf_1[0]["worker_count"], 1)

        ev_16, perf_16, _, _, err_16 = proc.process(log_path, mode="MULTITHREADED", workers=16)
        self.assertEqual(len(ev_16), 2)
        self.assertEqual(err_16, [])
        self.assertEqual(perf_16[0]["worker_count"], 16)

        # 1-worker benchmark runs honestly and computes measured speedup without forcing 1.0
        bm_1 = proc.benchmark(log_path, workers=1)
        self.assertEqual(bm_1.worker_count, 1)
        self.assertEqual(bm_1.equivalence_status, "PASS")
        self.assertAlmostEqual(bm_1.actual_speedup, round(bm_1.sequential_time_sec / bm_1.parallel_time_sec, 2), places=2)


class TestIcmpParsing(unittest.TestCase):
    """Regression tests for correct standard Zeek conn.log ICMP field interpretation.

    Standard Zeek encoding:
      id.orig_p = ICMP type (0-255)
      id.resp_p = ICMP code (0-255)
      proto     = "icmp" (for both IPv4 and IPv6 ICMP flows)
    Transport ports (source_port / destination_port) MUST be None for all ICMP records.
    Explicit icmp_type / icmp_code columns take precedence over id.orig_p / id.resp_p.
    """

    # Standard 15-field Zeek conn header (matches sample_conn.log)
    CONN_FIELDS = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes",
        "conn_state", "history", "orig_pkts", "resp_pkts",
    ]

    def _make_icmp_parts(
        self,
        src_ip: str = "192.168.1.10",
        orig_p: str = "8",
        dst_ip: str = "10.0.0.1",
        resp_p: str = "0",
        proto: str = "icmp",
        service: str = "-",
        duration: str = "0.001",
        orig_bytes: str = "64",
        resp_bytes: str = "64",
        conn_state: str = "OTH",
        history: str = "-",
        orig_pkts: str = "1",
        resp_pkts: str = "1",
    ) -> list:
        return [
            "1526763439.5",  # ts
            "CICMP001",      # uid
            src_ip,          # id.orig_h
            orig_p,          # id.orig_p  → ICMP type
            dst_ip,          # id.resp_h
            resp_p,          # id.resp_p  → ICMP code
            proto,
            service,
            duration,
            orig_bytes,
            resp_bytes,
            conn_state,
            history,
            orig_pkts,
            resp_pkts,
        ]

    # ------------------------------------------------------------------
    # Case 1: IPv4 ICMP Echo Request (type=8, code=0)
    # ------------------------------------------------------------------
    def test_icmp_ipv4_echo_request(self):
        """IPv4 ICMP Echo Request → icmp_type=8, icmp_code=0, ports None."""
        parts = self._make_icmp_parts(orig_p="8", resp_p="0")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["icmp_type"], 8)
        self.assertEqual(ev["icmp_code"], 0)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])
        self.assertEqual(ev["protocol"], "icmp")

    # ------------------------------------------------------------------
    # Case 2: IPv4 ICMP Echo Reply (type=0, code=0)
    # ------------------------------------------------------------------
    def test_icmp_ipv4_echo_reply(self):
        """IPv4 ICMP Echo Reply → icmp_type=0, icmp_code=0, ports None."""
        parts = self._make_icmp_parts(orig_p="0", resp_p="0")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 1, "conn", 2, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["icmp_type"], 0)
        self.assertEqual(ev["icmp_code"], 0)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])

    # ------------------------------------------------------------------
    # Case 3a: IPv6 ICMP Echo Request (type=128, code=0) — IPv6 addresses
    # ------------------------------------------------------------------
    def test_icmp_ipv6_echo_request(self):
        """IPv6 ICMP Echo Request → icmp_type=128, icmp_code=0, ports None."""
        parts = self._make_icmp_parts(
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            orig_p="128",
            resp_p="0",
            proto="icmp",
        )
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 2, "conn", 3, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["icmp_type"], 128)
        self.assertEqual(ev["icmp_code"], 0)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])
        self.assertEqual(ev["source_ip"], "2001:db8::1")

    # ------------------------------------------------------------------
    # Case 3b: IPv6 ICMP Echo Reply (type=129, code=0)
    # ------------------------------------------------------------------
    def test_icmp_ipv6_echo_reply(self):
        """IPv6 ICMP Echo Reply → icmp_type=129, icmp_code=0, ports None."""
        parts = self._make_icmp_parts(
            src_ip="2001:db8::2",
            dst_ip="2001:db8::1",
            orig_p="129",
            resp_p="0",
            proto="icmp",
        )
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 3, "conn", 4, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["icmp_type"], 129)
        self.assertEqual(ev["icmp_code"], 0)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])

    # ------------------------------------------------------------------
    # Case 4: Unset ICMP type/code ("-") → None, not an error
    # ------------------------------------------------------------------
    def test_icmp_unset_type_and_code(self):
        """ICMP with id.orig_p='-' and id.resp_p='-' → icmp_type=None, icmp_code=None, no error."""
        parts = self._make_icmp_parts(orig_p="-", resp_p="-")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 4, "conn", 5, "\t".join(parts))
        self.assertIsNone(err, f"Expected no error but got: {err}")
        self.assertIsNone(ev["icmp_type"])
        self.assertIsNone(ev["icmp_code"])
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])

    # ------------------------------------------------------------------
    # Case 5 & 6: Explicit icmp_type/icmp_code columns — parsed and
    #             take precedence over id.orig_p / id.resp_p
    # ------------------------------------------------------------------
    def test_explicit_icmp_columns_parsed(self):
        """Explicit icmp_type/icmp_code columns are parsed correctly."""
        fields = self.CONN_FIELDS + ["icmp_type", "icmp_code"]
        # id.orig_p=11, id.resp_p=0 would give type=11 from fallback,
        # but explicit icmp_type=3 and icmp_code=1 must take precedence.
        parts = self._make_icmp_parts(orig_p="11", resp_p="0") + ["3", "1"]
        self.assertEqual(len(parts), len(fields))  # sanity check
        ev, err = parse_zeek_record(parts, fields, 5, "conn", 6, "\t".join(parts))
        self.assertIsNone(err)
        # Explicit columns win: type=3, code=1 (not 11/0 from id.orig_p/id.resp_p)
        self.assertEqual(ev["icmp_type"], 3)
        self.assertEqual(ev["icmp_code"], 1)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])

    def test_explicit_icmp_columns_unset_falls_back_to_id_ports(self):
        """When explicit icmp_type/icmp_code columns are '-', fall back to id.orig_p/id.resp_p."""
        fields = self.CONN_FIELDS + ["icmp_type", "icmp_code"]
        # Explicit columns unset → fallback to id.orig_p=8, id.resp_p=0
        parts = self._make_icmp_parts(orig_p="8", resp_p="0") + ["-", "-"]
        self.assertEqual(len(parts), len(fields))
        ev, err = parse_zeek_record(parts, fields, 6, "conn", 7, "\t".join(parts))
        self.assertIsNone(err)
        # Fallback to id.orig_p/id.resp_p: type=8, code=0
        self.assertEqual(ev["icmp_type"], 8)
        self.assertEqual(ev["icmp_code"], 0)

    # ------------------------------------------------------------------
    # Case 7a: Invalid ICMP type — out of range (> 255)
    # ------------------------------------------------------------------
    def test_icmp_type_out_of_range_returns_error(self):
        """ICMP with id.orig_p=300 → ParseErrorRecord with INVALID_ICMP_TYPE."""
        parts = self._make_icmp_parts(orig_p="300", resp_p="0")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 7, "conn", 8, "\t".join(parts))
        self.assertIsNone(ev)
        self.assertIsNotNone(err)
        self.assertEqual(err.error_category, "INVALID_ICMP_TYPE")

    # ------------------------------------------------------------------
    # Case 7b: Invalid ICMP type — non-integer string
    # ------------------------------------------------------------------
    def test_icmp_type_non_integer_returns_error(self):
        """ICMP with id.orig_p='abc' → ParseErrorRecord with INVALID_ICMP_TYPE."""
        parts = self._make_icmp_parts(orig_p="abc", resp_p="0")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 8, "conn", 9, "\t".join(parts))
        self.assertIsNone(ev)
        self.assertIsNotNone(err)
        self.assertEqual(err.error_category, "INVALID_ICMP_TYPE")

    # ------------------------------------------------------------------
    # Case 7c: Invalid ICMP code — out of range
    # ------------------------------------------------------------------
    def test_icmp_code_out_of_range_returns_error(self):
        """ICMP with id.resp_p=256 → ParseErrorRecord with INVALID_ICMP_CODE."""
        parts = self._make_icmp_parts(orig_p="8", resp_p="256")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 9, "conn", 10, "\t".join(parts))
        self.assertIsNone(ev)
        self.assertIsNotNone(err)
        self.assertEqual(err.error_category, "INVALID_ICMP_CODE")

    # ------------------------------------------------------------------
    # Case 8: Ports are explicitly None for ICMP (reinforced)
    # ------------------------------------------------------------------
    def test_icmp_ports_are_none_all_types(self):
        """source_port and destination_port are None for all ICMP type/code variants."""
        test_cases = [
            ("3", "3"),   # Destination Unreachable / Port Unreachable
            ("11", "0"),  # Time Exceeded
            ("0", "0"),   # Echo Reply
        ]
        for i, (orig_p, resp_p) in enumerate(test_cases):
            with self.subTest(icmp_type=orig_p, icmp_code=resp_p):
                parts = self._make_icmp_parts(orig_p=orig_p, resp_p=resp_p)
                ev, err = parse_zeek_record(
                    parts, self.CONN_FIELDS, i, "conn", i + 1, "\t".join(parts)
                )
                self.assertIsNone(err)
                self.assertIsNone(ev["source_port"])
                self.assertIsNone(ev["destination_port"])

    # ------------------------------------------------------------------
    # Case 9: TCP records unaffected — ports parsed, icmp fields None
    # ------------------------------------------------------------------
    def test_tcp_ports_unaffected_by_icmp_changes(self):
        """TCP records still produce source_port/destination_port; icmp_type/code remain None."""
        fields = [
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "proto", "service", "duration", "orig_bytes", "resp_bytes",
            "conn_state", "history", "orig_pkts", "resp_pkts",
        ]
        parts = [
            "1526763440.0", "CTCP001",
            "10.0.0.5", "54321",   # source port 54321
            "10.0.0.1", "80",      # destination port 80
            "tcp", "http", "0.3", "1500", "800", "SF", "ShADadFf", "10", "8",
        ]
        ev, err = parse_zeek_record(parts, fields, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["source_port"], 54321)
        self.assertEqual(ev["destination_port"], 80)
        self.assertIsNone(ev["icmp_type"])
        self.assertIsNone(ev["icmp_code"])
        self.assertEqual(ev["protocol"], "tcp")

    def test_udp_ports_unaffected_by_icmp_changes(self):
        """UDP records still produce source_port/destination_port; icmp_type/code remain None."""
        fields = [
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "proto", "service",
        ]
        parts = [
            "1526763441.0", "CUDP001",
            "192.168.1.1", "1234",
            "8.8.8.8", "53",
            "udp", "dns",
        ]
        ev, err = parse_zeek_record(parts, fields, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)
        self.assertEqual(ev["source_port"], 1234)
        self.assertEqual(ev["destination_port"], 53)
        self.assertIsNone(ev["icmp_type"])
        self.assertIsNone(ev["icmp_code"])
        self.assertEqual(ev["protocol"], "udp")

    # ------------------------------------------------------------------
    # Case 10: Serialization — event dict keys present and correct types
    # ------------------------------------------------------------------
    def test_icmp_event_dict_serialization(self):
        """ICMP event dict contains icmp_type/icmp_code (int), source/destination_port (None)."""
        parts = self._make_icmp_parts(orig_p="8", resp_p="0")
        ev, err = parse_zeek_record(parts, self.CONN_FIELDS, 0, "conn", 1, "\t".join(parts))
        self.assertIsNone(err)

        # Required keys must be present
        for key in ("icmp_type", "icmp_code", "source_port", "destination_port", "protocol"):
            self.assertIn(key, ev, f"Missing key: {key}")

        # Type checks
        self.assertIsInstance(ev["icmp_type"], int)
        self.assertIsInstance(ev["icmp_code"], int)
        self.assertIsNone(ev["source_port"])
        self.assertIsNone(ev["destination_port"])

    # ------------------------------------------------------------------
    # Case 11: Sequential vs multithreaded equivalence with ICMP records
    # ------------------------------------------------------------------
    def test_icmp_sequential_vs_multithreaded_equivalence(self):
        """Sequential and multithreaded modes produce identical ICMP event content."""
        import shutil
        import tempfile
        from pathlib import Path

        log_lines = [
            "#separator \\x09",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
            "\tproto\tservice\tduration\torig_bytes\tresp_bytes"
            "\tconn_state\thistory\torig_pkts\tresp_pkts",
        ]
        # Mix of ICMP Echo Request, Echo Reply, and Port Unreachable
        icmp_records = [
            ("1526763500.0", "CICMP01", "192.168.0.1", "8",   "10.0.0.1", "0",   "icmp"),
            ("1526763501.0", "CICMP02", "10.0.0.1",    "0",   "192.168.0.1", "0", "icmp"),
            ("1526763502.0", "CICMP03", "192.168.0.2", "3",   "10.0.0.2", "3",   "icmp"),
            ("1526763503.0", "CICMP04", "2001:db8::1", "128", "2001:db8::2", "0", "icmp"),
            ("1526763504.0", "CICMP05", "2001:db8::2", "129", "2001:db8::1", "0", "icmp"),
        ]
        for ts, uid, src, op, dst, rp, proto in icmp_records:
            log_lines.append(
                f"{ts}\t{uid}\t{src}\t{op}\t{dst}\t{rp}"
                f"\t{proto}\t-\t0.001\t64\t64\tOTH\t-\t1\t1"
            )

        tmp_dir = tempfile.mkdtemp()
        try:
            log_path = Path(tmp_dir) / "icmp_test.log"
            log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

            proc = E1LogProcessor(max_workers=4, batch_size=2)

            seq_events, _, _, _, seq_errs = proc.process(log_path, mode="SEQUENTIAL")
            par_events, _, _, _, par_errs = proc.process(log_path, mode="MULTITHREADED", workers=4)

            self.assertEqual(seq_errs, [], f"Sequential errors: {seq_errs}")
            self.assertEqual(par_errs, [], f"Parallel errors: {par_errs}")
            self.assertEqual(len(seq_events), 5)
            self.assertEqual(len(par_events), 5)

            # Full content equivalence
            for i, (se, pe) in enumerate(zip(seq_events, par_events)):
                self.assertEqual(se, pe, f"Mismatch at record {i}")

            # Verify ICMP fields specifically
            expected_types = [8, 0, 3, 128, 129]
            expected_codes = [0, 0, 3, 0, 0]
            for i, ev in enumerate(seq_events):
                self.assertEqual(ev["icmp_type"], expected_types[i], f"Record {i} icmp_type")
                self.assertEqual(ev["icmp_code"], expected_codes[i], f"Record {i} icmp_code")
                self.assertIsNone(ev["source_port"], f"Record {i} source_port should be None")
                self.assertIsNone(ev["destination_port"], f"Record {i} dest_port should be None")

            # BENCHMARK mode equivalence check
            _, _, bench_comp, _, _ = proc.process(log_path, mode="BENCHMARK", workers=4)
            self.assertEqual(bench_comp["equivalence_status"], "PASS")
            self.assertEqual(bench_comp["mismatch_count"], 0)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
