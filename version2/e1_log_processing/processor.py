"""Engine 1 (E1) Concurrent Log Processing Engine implemented in Python.

Provides:
- Dynamic Zeek header interpretation (#separator, #fields, #types, #path) supporting all standard Zeek logs.
- Field preservation for conn, weird, notice, tunnel, dns, http, ssl, x509, files, ssh, ftp,
  smtp, dhcp, arp, dpd, capture_loss, known_hosts, and known_services.
- Strict data validation: no fabricated timestamps, fractional second precision, valid IPs,
  safe directional metrics, and error recording.
- Genuine multithreaded parallel processing with ThreadPoolExecutor.
- Authentic benchmarking with psutil (real CPU, real memory, complete event content equivalence).
"""
from __future__ import annotations

import codecs
import concurrent.futures
import ipaddress
import os
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

from .models import BenchmarkResult, ParseErrorRecord

# Ordered log-type candidates for deterministic filename/path detection (specific names first)
_ORDERED_LOG_TYPES: Tuple[str, ...] = (
    "capture_loss", "known_services", "known_hosts", "weird", "notice",
    "tunnel", "dns", "http", "ssl", "tls", "x509", "files", "ssh", "ftp",
    "smtp", "dhcp", "arp", "dpd", "conn",
)

# Supported log types catalogue (public export)
SUPPORTED_LOG_TYPES: Set[str] = set(_ORDERED_LOG_TYPES)

VALID_EXECUTION_MODES: Set[str] = {"SEQUENTIAL", "MULTITHREADED", "BENCHMARK"}

DEFAULT_BATCH_SIZE: int = 1000

_EMPTY_MARKERS: Set[str] = {"-", "(empty)", "none", "null", ""}
_ICMP_PROTOS: Set[str] = {"icmp", "icmp6", "icmpv6", "ipv6-icmp"}


class PeakMemoryTracker:
    """Samples total process RSS memory (MiB) in a background thread during execution.

    Note: Because RSS is process-wide, in BENCHMARK mode this reflects total process
    peak RSS (including baseline interpreter memory and preloaded log lines), not
    isolated incremental allocation per mode.
    """

    def __init__(self, interval_sec: float = 0.001):
        self.interval_sec = interval_sec
        self.peak_bytes: int = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._process = psutil.Process() if _HAS_PSUTIL else None

    def start(self) -> None:
        if not _HAS_PSUTIL or self._process is None:
            return
        try:
            self.peak_bytes = self._process.memory_info().rss
        except Exception:
            self.peak_bytes = 0
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._monitor, daemon=True)
        self._thread.start()

    def _monitor(self) -> None:
        while not self._stop_event.is_set():
            try:
                rss = self._process.memory_info().rss
                if rss > self.peak_bytes:
                    self.peak_bytes = rss
            except Exception:
                pass
            time.sleep(self.interval_sec)

    def stop(self) -> Optional[float]:
        if not _HAS_PSUTIL or self._process is None:
            return None
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=0.5)
        try:
            final_rss = self._process.memory_info().rss
            if final_rss > self.peak_bytes:
                self.peak_bytes = final_rss
        except Exception:
            pass
        return round(self.peak_bytes / (1024 * 1024), 2)


def parse_zeek_separator(sep_str: str) -> str:
    """Decodes Zeek #separator directives like '\\x09' -> '\\t' or '\\x20' -> ' '."""
    if not sep_str:
        return "\t"
    cleaned = sep_str.strip()
    if cleaned.startswith("\\x"):
        try:
            return codecs.decode(cleaned.encode("utf-8"), "unicode_escape")
        except Exception:
            try:
                return chr(int(cleaned[2:], 16))
            except Exception:
                return "\t"
    elif cleaned == "\\t":
        return "\t"
    return cleaned


def _parse_optional(value: Any, cast_fn: Any) -> Any:
    """Safely converts a field to cast_fn, treating Zeek empty symbols as None."""
    if value is None:
        return None
    s = str(value).strip()
    if s.lower() in _EMPTY_MARKERS:
        return None
    try:
        return cast_fn(s)
    except (ValueError, TypeError):
        return None


def _opt_bool(value: Any) -> Optional[bool]:
    """Converts an optional Zeek boolean string (T/F, true/false, 1/0) to bool or None."""
    raw = _parse_optional(value, str)
    if raw is None:
        return None
    upper = raw.upper()
    if upper in ("T", "TRUE", "1"):
        return True
    if upper in ("F", "FALSE", "0"):
        return False
    return None


def _parse_timestamp(ts_raw: Optional[str]) -> Tuple[Optional[str], Optional[float], Optional[str]]:
    """Parses Zeek epoch timestamp to ISO-8601 string preserving microsecond precision.
    
    Returns (iso_str, float_val, error_message). Does NOT fabricate timestamps.
    """
    if ts_raw is None:
        return None, None, "Missing timestamp"
    s = str(ts_raw).strip()
    if s.lower() in _EMPTY_MARKERS:
        return None, None, "Missing timestamp"
    try:
        val = float(s)
        if val <= 0:
            return None, None, f"Non-positive timestamp value: {ts_raw}"
        dt = datetime.fromtimestamp(val, tz=timezone.utc)
        iso = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt.microsecond else dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return iso, val, None
    except (ValueError, TypeError, OverflowError) as exc:
        return None, None, f"Invalid timestamp format '{ts_raw}': {exc}"


def _validate_ip(ip_str: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Validates IPv4 or IPv6 address and returns compressed canonical form.

    Does NOT replace missing IPs with 0.0.0.0.
    """
    if ip_str is None:
        return None, None
    s = str(ip_str).strip()
    if s.lower() in _EMPTY_MARKERS:
        return None, None
    try:
        addr = ipaddress.ip_address(s)
        return addr.compressed, None
    except ValueError:
        return None, f"Invalid IP address format: '{s}'"


def _validate_port(p_val: Any) -> Tuple[Optional[int], Optional[str]]:
    """Validates 16-bit network port number (0-65535)."""
    if p_val is None:
        return None, None
    try:
        port = int(p_val)
        if 0 <= port <= 65535:
            return port, None
        return None, f"Port out of valid range 0-65535: {port}"
    except (ValueError, TypeError):
        return None, f"Invalid port value: '{p_val}'"


def _validate_icmp_field(raw_val: Any, field_label: str) -> Tuple[Optional[int], Optional[str]]:
    """Validates an ICMP type or code value as an integer in 0-255, or None if unset."""
    if raw_val is None:
        return None, None
    s = str(raw_val).strip()
    if s.lower() in _EMPTY_MARKERS:
        return None, None
    try:
        val = int(s)
    except (ValueError, TypeError):
        return None, f"Invalid {field_label} value: '{s}'"
    if not (0 <= val <= 255):
        return None, f"{field_label} out of valid range 0-255: {val}"
    return val, None


def parse_zeek_record(
    parts: List[str],
    fields: List[str],
    ordinal: int,
    detected_log_type: str,
    line_number: int,
    raw_line: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[ParseErrorRecord]]:
    """Parses a single Zeek record line into an enriched event dictionary.
    
    Preserves all anomaly, connection, and metadata fields without fabrication.
    """
    if len(parts) != len(fields):
        err = ParseErrorRecord(
            line_number=line_number,
            raw_line=raw_line,
            error_category="FIELD_COUNT_MISMATCH",
            error_message=f"Expected {len(fields)} fields but got {len(parts)}",
        )
        return None, err

    r = dict(zip(fields, parts))
    log_type = detected_log_type or "conn"

    # 1. Timestamp validation (strict: no fabrication)
    ts_iso, ts_float, ts_err = _parse_timestamp(r.get("ts"))
    if ts_err:
        err = ParseErrorRecord(
            line_number=line_number,
            raw_line=raw_line,
            error_category="INVALID_TIMESTAMP",
            error_message=ts_err,
        )
        return None, err

    # 2. Source & Destination IP validation (no 0.0.0.0 substitution)
    # Only use fields that actually represent IP addresses (never treat HTTP hostnames as IPs)
    raw_src = r.get("id.orig_h") or r.get("src") or r.get("assigned_ip")
    if raw_src is None and log_type in ("known_hosts", "known_services"):
        raw_src = r.get("host")
    src_ip, src_err = _validate_ip(raw_src)
    if src_err:
        return None, ParseErrorRecord(line_number, raw_line, "INVALID_SOURCE_IP", src_err)

    raw_dst = r.get("id.resp_h") or r.get("dst")
    dst_ip, dst_err = _validate_ip(raw_dst)
    if dst_err:
        return None, ParseErrorRecord(line_number, raw_line, "INVALID_DEST_IP", dst_err)

    # 3. Protocol & connection state (determined before port/ICMP interpretation)
    proto_raw = _parse_optional(r.get("proto") or r.get("port_proto"), str)
    proto = proto_raw.lower() if proto_raw else None
    conn_state = _parse_optional(r.get("conn_state"), str)

    # 4. Port & ICMP type/code validation
    # Standard Zeek conn.log encodes ICMP type in id.orig_p and ICMP code in id.resp_p.
    # For ICMP records, transport ports are always None; explicit icmp_type/icmp_code take precedence.
    is_icmp = proto in _ICMP_PROTOS
    raw_orig_p = r.get("id.orig_p") if r.get("id.orig_p") is not None else r.get("src_p")
    raw_resp_p = r.get("id.resp_p") if r.get("id.resp_p") is not None else r.get("dst_p")
    if raw_resp_p is None and log_type == "known_services":
        raw_resp_p = r.get("port_num")

    if is_icmp:
        src_port = None
        dst_port = None
    else:
        src_port, sp_err = _validate_port(_parse_optional(raw_orig_p, str))
        if sp_err:
            return None, ParseErrorRecord(line_number, raw_line, "INVALID_SOURCE_PORT", sp_err)

        dst_port, dp_err = _validate_port(_parse_optional(raw_resp_p, str))
        if dp_err:
            return None, ParseErrorRecord(line_number, raw_line, "INVALID_DEST_PORT", dp_err)

    icmp_type, it_err = _validate_icmp_field(r.get("icmp_type"), "ICMP type")
    if it_err:
        return None, ParseErrorRecord(line_number, raw_line, "INVALID_ICMP_TYPE", it_err)
    if icmp_type is None and is_icmp:
        icmp_type, it_err = _validate_icmp_field(raw_orig_p, "ICMP type")
        if it_err:
            return None, ParseErrorRecord(line_number, raw_line, "INVALID_ICMP_TYPE", it_err)

    icmp_code, ic_err = _validate_icmp_field(r.get("icmp_code"), "ICMP code")
    if ic_err:
        return None, ParseErrorRecord(line_number, raw_line, "INVALID_ICMP_CODE", ic_err)
    if icmp_code is None and is_icmp:
        icmp_code, ic_err = _validate_icmp_field(raw_resp_p, "ICMP code")
        if ic_err:
            return None, ParseErrorRecord(line_number, raw_line, "INVALID_ICMP_CODE", ic_err)

    # 5. Directional metrics & enrichment
    orig_bytes = _parse_optional(r.get("orig_bytes"), int)
    resp_bytes = _parse_optional(r.get("resp_bytes"), int)
    orig_pkts = _parse_optional(r.get("orig_pkts"), int)
    resp_pkts = _parse_optional(r.get("resp_pkts"), int)

    # Directional totals: indicate if incomplete rather than fabricating 0
    bytes_incomplete = False
    if orig_bytes is not None and resp_bytes is not None:
        total_bytes = orig_bytes + resp_bytes
    elif orig_bytes is not None:
        total_bytes = orig_bytes
        bytes_incomplete = True
    elif resp_bytes is not None:
        total_bytes = resp_bytes
        bytes_incomplete = True
    else:
        total_bytes = None

    packets_incomplete = False
    if orig_pkts is not None and resp_pkts is not None:
        total_packets = orig_pkts + resp_pkts
    elif orig_pkts is not None:
        total_packets = orig_pkts
        packets_incomplete = True
    elif resp_pkts is not None:
        total_packets = resp_pkts
        packets_incomplete = True
    else:
        total_packets = None

    bytes_per_packet = None
    if total_bytes is not None and total_packets is not None and total_packets > 0:
        bytes_per_packet = round(total_bytes / total_packets, 4)

    orig_to_resp_ratio = None
    if orig_bytes is not None and resp_bytes is not None and resp_bytes > 0:
        orig_to_resp_ratio = round(orig_bytes / resp_bytes, 4)

    # 6. Specific Anomaly & Log-Type Fields
    weird_name = _parse_optional(r.get("name"), str)
    # Notice: In weird.log, "notice" is a boolean (T/F). Do NOT map it to notice_type!
    notice_flag_raw = _parse_optional(r.get("notice"), str)
    notice_flag = (notice_flag_raw.upper() in ("T", "TRUE", "1")) if notice_flag_raw is not None else None
    # In notice.log, "note" is the notice type
    notice_type = _parse_optional(r.get("note"), str)
    tunnel_type = _parse_optional(r.get("tunnel_type"), str)
    action = _parse_optional(r.get("action"), str)
    addl = _parse_optional(r.get("addl") or r.get("sub"), str)
    peer = _parse_optional(r.get("peer") or r.get("peer_descr"), str)
    analyzer = _parse_optional(r.get("analyzer") or r.get("analyzers"), str)
    percent_lost = _parse_optional(r.get("percent_lost"), float)
    acks = _parse_optional(r.get("acks"), int)
    gaps = _parse_optional(r.get("gaps"), int)

    # 7. Additional Application Layer & Protocol Fields
    query = _parse_optional(r.get("query"), str)
    method = _parse_optional(r.get("method"), str)
    host = _parse_optional(r.get("host"), str)
    uri = _parse_optional(r.get("uri"), str)
    status_code = _parse_optional(r.get("status_code"), int)
    cipher = _parse_optional(r.get("cipher"), str)
    version = _parse_optional(r.get("version"), str)
    client = _parse_optional(r.get("client"), str)
    server = _parse_optional(r.get("server"), str)
    command = _parse_optional(r.get("command"), str)
    mailfrom = _parse_optional(r.get("mailfrom") or r.get("from"), str)
    rcptto = _parse_optional(r.get("rcptto") or r.get("to"), str)
    mac = _parse_optional(r.get("mac") or r.get("orig_hw") or r.get("src_mac"), str)
    duration = _parse_optional(r.get("duration"), float)
    history = _parse_optional(r.get("history"), str)
    service = _parse_optional(r.get("service"), str)

    # 8. Protocol-specific & diagnostic fields (only when explicitly provided by input)
    tcp_flags = _parse_optional(r.get("tcp_flags"), str)
    ttl = _parse_optional(r.get("ttl"), int)
    checksum_valid = _opt_bool(r.get("checksum_valid"))
    ip_checksum_valid = _opt_bool(r.get("ip_checksum_valid"))

    # 9. Preserve all remaining source-specific Zeek fields in attributes
    canonical_zeek_keys: Set[str] = {
        "ts",
        "id.orig_h", "id.resp_h", "src", "dst", "assigned_ip",
        "id.orig_p", "src_p", "id.resp_p", "dst_p",
        "proto", "port_proto",
        "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
        "conn_state", "tcp_flags", "icmp_type", "icmp_code", "ttl",
        "checksum_valid", "ip_checksum_valid",
    }
    if log_type in ("known_hosts", "known_services"):
        canonical_zeek_keys.add("host")
    if log_type == "known_services":
        canonical_zeek_keys.add("port_num")

    attributes: Dict[str, Any] = {}
    for col_name, raw_val in r.items():
        if col_name in canonical_zeek_keys:
            continue
        if raw_val is None or str(raw_val).strip().lower() in _EMPTY_MARKERS:
            continue
        attributes[col_name] = raw_val

    event: Dict[str, Any] = {
        "record_ordinal": ordinal,
        "line_number": line_number,
        "timestamp": ts_iso,
        "ts_epoch": ts_float,
        "uid": _parse_optional(r.get("uid"), str),
        "source_ip": src_ip,
        "source_port": src_port,
        "destination_ip": dst_ip,
        "destination_port": dst_port,
        "protocol": proto,
        "service": service,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "conn_state": conn_state,
        "history": history,
        "tcp_flags": tcp_flags,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
        "ttl": ttl,
        "checksum_valid": checksum_valid,
        "ip_checksum_valid": ip_checksum_valid,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "total_bytes": total_bytes,
        "total_packets": total_packets,
        "bytes_per_packet": bytes_per_packet,
        "orig_to_resp_ratio": orig_to_resp_ratio,
        "bytes_incomplete": bytes_incomplete,
        "packets_incomplete": packets_incomplete,
        "source_format": "zeek",
        "log_source": log_type,
        "weird_name": weird_name,
        "notice_flag": notice_flag,
        "notice_type": notice_type,
        "tunnel_type": tunnel_type,
        "action": action,
        "addl": addl,
        "peer": peer,
        "analyzer": analyzer,
        "percent_lost": percent_lost,
        "acks": acks,
        "gaps": gaps,
        "query": query,
        "method": method,
        "host": host,
        "uri": uri,
        "status_code": status_code,
        "cipher": cipher,
        "version": version,
        "client": client,
        "server": server,
        "command": command,
        "mailfrom": mailfrom,
        "rcptto": rcptto,
        "mac": mac,
        "attributes": attributes,
    }
    return event, None


def _validate_worker_count(workers: Any) -> int:
    """Validates worker count is an integer between 1 and 16.

    Rejects booleans, non-integers, or values outside [1, 16] by raising ValueError.
    """
    if isinstance(workers, bool) or not isinstance(workers, int):
        raise ValueError(f"Worker count must be an integer between 1 and 16, got {workers!r}")
    if not (1 <= workers <= 16):
        raise ValueError(f"Worker count must be between 1 and 16, got {workers}")
    return workers


def _parse_record_batch(
    args: Tuple[List[Tuple[int, int, str]], List[str], str, str]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Parses a batch of raw Zeek log lines into events and parse errors."""
    batch_lines, fields, log_type, separator = args
    parsed: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    for ordinal, line_num, raw_line in batch_lines:
        parts = raw_line.split(separator)
        rec, err = parse_zeek_record(parts, fields, ordinal, log_type, line_num, raw_line)
        if rec is not None:
            parsed.append(rec)
        if err is not None:
            errors.append(err.to_dict())

    return parsed, errors


class E1LogProcessor:
    """Production Python-based Concurrent Log Processing Engine (E1)."""

    def __init__(self, max_workers: Optional[int] = None, batch_size: int = DEFAULT_BATCH_SIZE):
        if max_workers is not None:
            self.max_workers = _validate_worker_count(max_workers)
        else:
            cpu_cnt = os.cpu_count() or 4
            self.max_workers = min(16, max(2, cpu_cnt))
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError(f"batch_size must be a positive integer, got {batch_size!r}")
        self.batch_size = batch_size

    def _detect_initial_log_type(self, file_path: Path) -> str:
        """Deterministically infers initial Zeek log type from filename/path."""
        file_name = file_path.name.lower()
        path_str = str(file_path).lower()
        for candidate in _ORDERED_LOG_TYPES:
            if candidate in file_name:
                return candidate
        for candidate in _ORDERED_LOG_TYPES:
            if candidate in path_str:
                return candidate
        return "conn"

    def _stream_batches(
        self,
        file_path: Path,
        batch_size: Optional[int] = None,
        state: Optional[Dict[str, Any]] = None,
    ) -> Iterator[Tuple[List[Tuple[int, int, str]], List[str], str, str]]:
        """Incrementally reads Zeek records in bounded batches, flushing on directive changes."""
        effective_batch_size = batch_size if batch_size is not None else self.batch_size
        if isinstance(effective_batch_size, bool) or not isinstance(effective_batch_size, int) or effective_batch_size < 1:
            raise ValueError(f"batch_size must be a positive integer, got {effective_batch_size!r}")

        detected_log = self._detect_initial_log_type(file_path)
        if state is not None:
            state["log_type"] = detected_log
            state["record_count"] = 0

        fields: List[str] = []
        separator = "\t"
        batch: List[Tuple[int, int, str]] = []
        ordinal = 0

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line_idx, line in enumerate(f, start=1):
                raw = line.rstrip("\r\n")
                if not raw:
                    continue
                if raw.startswith("#"):
                    if raw.startswith("#separator"):
                        parts = raw.split(None, 1)
                        if len(parts) > 1:
                            new_sep = parse_zeek_separator(parts[1])
                            if new_sep != separator and batch:
                                yield batch, list(fields), detected_log, separator
                                batch = []
                            separator = new_sep
                    elif raw.startswith("#fields"):
                        new_fields = raw.split(separator)[1:]
                        if new_fields != fields and batch:
                            yield batch, list(fields), detected_log, separator
                            batch = []
                        fields = new_fields
                    elif raw.startswith("#path"):
                        parts = raw.split(separator)
                        if len(parts) > 1:
                            new_log = parts[1].strip()
                            if new_log != detected_log and batch:
                                yield batch, list(fields), detected_log, separator
                                batch = []
                            detected_log = new_log
                            if state is not None:
                                state["log_type"] = detected_log
                    continue

                if not fields:
                    # Headerless fallback
                    if "\t" in raw:
                        separator = "\t"
                    fields = [f"field_{i}" for i in range(len(raw.split(separator)))]

                batch.append((ordinal, line_idx, raw))
                ordinal += 1
                if state is not None:
                    state["record_count"] = ordinal

                if len(batch) >= effective_batch_size:
                    yield batch, list(fields), detected_log, separator
                    batch = []

        if batch:
            yield batch, list(fields), detected_log, separator

    def _run_parallel_streaming(
        self,
        file_path: Path,
        workers: int,
        batch_size: Optional[int] = None,
        state: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Streams bounded batches to ThreadPoolExecutor with max 2 pending batches per worker."""
        workers = _validate_worker_count(workers)
        max_pending = workers * 2
        all_events: List[Dict[str, Any]] = []
        all_errors: List[Dict[str, Any]] = []
        in_flight: Set[concurrent.futures.Future] = set()

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            for batch_args in self._stream_batches(file_path, batch_size=batch_size, state=state):
                fut = executor.submit(_parse_record_batch, batch_args)
                in_flight.add(fut)
                while len(in_flight) >= max_pending:
                    done, in_flight = concurrent.futures.wait(
                        in_flight, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for f in done:
                        chunk_events, chunk_errs = f.result()
                        all_events.extend(chunk_events)
                        all_errors.extend(chunk_errs)

            for f in concurrent.futures.as_completed(in_flight):
                chunk_events, chunk_errs = f.result()
                all_events.extend(chunk_events)
                all_errors.extend(chunk_errs)

        all_events.sort(key=lambda x: x["record_ordinal"])
        all_errors.sort(key=lambda x: x["line_number"])
        return all_events, all_errors

    def process(
        self,
        log_path: Path,
        mode: str = "MULTITHREADED",
        workers: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Optional[Dict[str, Any]], str, List[Dict[str, Any]]]:
        """Processes a Zeek log using sequential, parallel workers, or benchmark mode.

        Returns:
            (events, performance_metrics, benchmark_comparison, log_type, parse_errors)
        """
        if not isinstance(mode, str) or mode.strip().upper() not in VALID_EXECUTION_MODES:
            raise ValueError(
                f"Invalid execution mode: {mode!r}. Valid modes are: 'SEQUENTIAL', 'MULTITHREADED', 'BENCHMARK'"
            )

        mode_upper = mode.strip().upper()

        if mode_upper == "SEQUENTIAL":
            if workers is not None:
                if isinstance(workers, bool) or not isinstance(workers, int) or workers != 1:
                    raise ValueError(f"Sequential mode requires worker count of 1, got {workers!r}")
                w_count = 1
            else:
                w_count = 1
        else:
            # MULTITHREADED or BENCHMARK
            if workers is not None:
                w_count = _validate_worker_count(workers)
            else:
                w_count = self.max_workers

        if mode_upper == "SEQUENTIAL":
            tracker = PeakMemoryTracker()
            proc_handle = tracker._process
            if _HAS_PSUTIL and proc_handle is not None:
                proc_handle.cpu_percent(interval=None)
            tracker.start()
            t0 = time.perf_counter()

            stream_state: Dict[str, Any] = {}
            events: List[Dict[str, Any]] = []
            errors: List[Dict[str, Any]] = []
            for batch_args in self._stream_batches(log_path, state=stream_state):
                chunk_events, chunk_errs = _parse_record_batch(batch_args)
                events.extend(chunk_events)
                errors.extend(chunk_errs)

            log_type = stream_state.get("log_type", "conn")
            if stream_state.get("record_count", 0) == 0:
                tracker.stop()
                return [], [], None, log_type, []

            elapsed = max(time.perf_counter() - t0, 1e-9)
            peak_mem = tracker.stop()
            cpu_after = proc_handle.cpu_percent(interval=None) if (_HAS_PSUTIL and proc_handle is not None) else None

            perf = [{
                "execution_mode": "SEQUENTIAL",
                "worker_count": 1,
                "execution_time_sec": elapsed,
                "throughput_rec_sec": round(len(events) / elapsed, 2) if elapsed > 0 else 0.0,
                "cpu_usage_pct": cpu_after if cpu_after is not None else None,
                "peak_memory_mb": peak_mem,
            }]
            return events, perf, None, log_type, errors

        elif mode_upper == "MULTITHREADED":
            tracker = PeakMemoryTracker()
            proc_handle = tracker._process
            if _HAS_PSUTIL and proc_handle is not None:
                proc_handle.cpu_percent(interval=None)
            tracker.start()
            t0 = time.perf_counter()

            stream_state = {}
            events, errors = self._run_parallel_streaming(log_path, w_count, state=stream_state)

            log_type = stream_state.get("log_type", "conn")
            if stream_state.get("record_count", 0) == 0:
                tracker.stop()
                return [], [], None, log_type, []

            elapsed = max(time.perf_counter() - t0, 1e-9)
            peak_mem = tracker.stop()
            cpu_after = proc_handle.cpu_percent(interval=None) if (_HAS_PSUTIL and proc_handle is not None) else None

            perf = [{
                "execution_mode": "MULTITHREADED",
                "worker_count": w_count,
                "execution_time_sec": elapsed,
                "throughput_rec_sec": round(len(events) / elapsed, 2) if elapsed > 0 else 0.0,
                "cpu_usage_pct": cpu_after if cpu_after is not None else None,
                "peak_memory_mb": peak_mem,
            }]
            return events, perf, None, log_type, errors

        else:  # BENCHMARK mode
            preload_state: Dict[str, Any] = {}
            preloaded_batches = list(self._stream_batches(log_path, state=preload_state))
            total_records = preload_state.get("record_count", 0)
            log_type = preload_state.get("log_type", "conn")

            if total_records == 0:
                return [], [], None, log_type, []

            def _run_seq_preloaded() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                evs: List[Dict[str, Any]] = []
                errs: List[Dict[str, Any]] = []
                for batch_args in preloaded_batches:
                    b_evs, b_errs = _parse_record_batch(batch_args)
                    evs.extend(b_evs)
                    errs.extend(b_errs)
                return evs, errs

            def _measure_sequential() -> Tuple[float, List[Dict[str, Any]], List[Dict[str, Any]], Optional[float], Optional[float]]:
                tracker = PeakMemoryTracker()
                proc_handle = tracker._process
                if _HAS_PSUTIL and proc_handle is not None:
                    proc_handle.cpu_percent(interval=None)
                tracker.start()
                t0 = time.perf_counter()
                evs, errs = _run_seq_preloaded()
                elapsed = max(time.perf_counter() - t0, 1e-9)
                peak_m = tracker.stop()
                cpu_val = proc_handle.cpu_percent(interval=None) if (_HAS_PSUTIL and proc_handle is not None) else None
                return elapsed, evs, errs, cpu_val, peak_m

            def _measure_multithreaded() -> Tuple[float, List[Dict[str, Any]], List[Dict[str, Any]], Optional[float], Optional[float]]:
                tracker = PeakMemoryTracker()
                proc_handle = tracker._process
                if _HAS_PSUTIL and proc_handle is not None:
                    proc_handle.cpu_percent(interval=None)
                tracker.start()
                t0 = time.perf_counter()
                evs, errs = self._run_parallel_batches(preloaded_batches, w_count)
                elapsed = max(time.perf_counter() - t0, 1e-9)
                peak_m = tracker.stop()
                cpu_val = proc_handle.cpu_percent(interval=None) if (_HAS_PSUTIL and proc_handle is not None) else None
                return elapsed, evs, errs, cpu_val, peak_m

            # Requirement 2 & 3: 2 warm-up runs, alternating order
            # Warm-up run 1: Sequential then Multithreaded
            _run_seq_preloaded()
            self._run_parallel_batches(preloaded_batches, w_count)

            # Warm-up run 2: Multithreaded then Sequential
            self._run_parallel_batches(preloaded_batches, w_count)
            _run_seq_preloaded()

            # Requirement 2 & 3: 5 measured runs, alternating order between sequential and multithreaded
            seq_times: List[float] = []
            seq_cpus: List[float] = []
            seq_mems: List[float] = []
            par_times: List[float] = []
            par_cpus: List[float] = []
            par_mems: List[float] = []

            last_seq_events: List[Dict[str, Any]] = []
            last_seq_errors: List[Dict[str, Any]] = []
            last_par_events: List[Dict[str, Any]] = []
            last_par_errors: List[Dict[str, Any]] = []

            for run_idx in range(5):
                if run_idx % 2 == 0:
                    # Sequential first, then Multithreaded
                    t_seq, s_ev, s_err, c_seq, m_seq = _measure_sequential()
                    seq_times.append(t_seq)
                    if c_seq is not None:
                        seq_cpus.append(c_seq)
                    if m_seq is not None:
                        seq_mems.append(m_seq)
                    last_seq_events = s_ev
                    last_seq_errors = s_err

                    t_par, p_ev, p_err, c_par, m_par = _measure_multithreaded()
                    par_times.append(t_par)
                    if c_par is not None:
                        par_cpus.append(c_par)
                    if m_par is not None:
                        par_mems.append(m_par)
                    last_par_events = p_ev
                    last_par_errors = p_err
                else:
                    # Multithreaded first, then Sequential
                    t_par, p_ev, p_err, c_par, m_par = _measure_multithreaded()
                    par_times.append(t_par)
                    if c_par is not None:
                        par_cpus.append(c_par)
                    if m_par is not None:
                        par_mems.append(m_par)
                    last_par_events = p_ev
                    last_par_errors = p_err

                    t_seq, s_ev, s_err, c_seq, m_seq = _measure_sequential()
                    seq_times.append(t_seq)
                    if c_seq is not None:
                        seq_cpus.append(c_seq)
                    if m_seq is not None:
                        seq_mems.append(m_seq)
                    last_seq_events = s_ev
                    last_seq_errors = s_err

            # Statistical calculations across the 5 measured runs
            seq_median = round(statistics.median(seq_times), 6)
            par_median = round(statistics.median(par_times), 6)
            seq_min = round(min(seq_times), 6)
            par_min = round(min(par_times), 6)
            seq_max = round(max(seq_times), 6)
            par_max = round(max(par_times), 6)
            seq_stdev = round(statistics.stdev(seq_times), 6) if len(seq_times) > 1 else 0.0
            par_stdev = round(statistics.stdev(par_times), 6) if len(par_times) > 1 else 0.0

            seq_valid_count = len(last_seq_events)
            par_valid_count = len(last_par_events)
            seq_error_count = len(last_seq_errors)
            par_error_count = len(last_par_errors)

            seq_throughput = round(seq_valid_count / seq_median, 2) if seq_median > 0 else 0.0
            par_throughput = round(par_valid_count / par_median, 2) if par_median > 0 else 0.0
            real_speedup = round(seq_median / par_median, 2) if par_median > 0 else None

            seq_cpu = round(statistics.mean(seq_cpus), 2) if seq_cpus else None
            par_cpu = round(statistics.mean(par_cpus), 2) if par_cpus else None
            seq_peak_mem = round(max(seq_mems), 2) if seq_mems else None
            par_peak_mem = round(max(par_mems), 2) if par_mems else None

            # Rigorous complete content equivalence check of parsed events AND errors
            mismatches: List[str] = []

            # 1. Event count check
            if len(last_seq_events) != len(last_par_events):
                mismatches.append(
                    f"Event count mismatch: sequential={len(last_seq_events)} vs multithreaded={len(last_par_events)}"
                )
            else:
                for idx, (se, pe) in enumerate(zip(last_seq_events, last_par_events)):
                    if se != pe:
                        mismatches.append(
                            f"Event {idx} content mismatch (uid: {se.get('uid')} != {pe.get('uid')})"
                        )
                        if len(mismatches) >= 10:
                            break

            # 2. Parsing error count and content check
            if len(last_seq_errors) != len(last_par_errors):
                mismatches.append(
                    f"Parse error count mismatch: sequential={len(last_seq_errors)} vs multithreaded={len(last_par_errors)}"
                )
            else:
                for idx, (se_err, pe_err) in enumerate(zip(last_seq_errors, last_par_errors)):
                    if se_err != pe_err:
                        mismatches.append(
                            f"Error {idx} mismatch at line {se_err.get('line_number')}: {se_err.get('error_category')} != {pe_err.get('error_category')}"
                        )
                        if len(mismatches) >= 10:
                            break

            parity_status = "PASS" if not mismatches else "FAIL"

            perf = [
                {
                    "execution_mode": "SEQUENTIAL",
                    "worker_count": 1,
                    "execution_time_sec": seq_median,
                    "median_time_sec": seq_median,
                    "min_time_sec": seq_min,
                    "max_time_sec": seq_max,
                    "std_dev_sec": seq_stdev,
                    "throughput_rec_sec": seq_throughput,
                    "cpu_usage_pct": seq_cpu,
                    "peak_memory_mb": seq_peak_mem,
                    "warmup_runs": 2,
                    "measured_runs": 5,
                },
                {
                    "execution_mode": "MULTITHREADED",
                    "worker_count": w_count,
                    "execution_time_sec": par_median,
                    "median_time_sec": par_median,
                    "min_time_sec": par_min,
                    "max_time_sec": par_max,
                    "std_dev_sec": par_stdev,
                    "throughput_rec_sec": par_throughput,
                    "cpu_usage_pct": par_cpu,
                    "peak_memory_mb": par_peak_mem,
                    "warmup_runs": 2,
                    "measured_runs": 5,
                }
            ]

            comparison = {
                "speedup_ratio": real_speedup,
                "equivalence_status": parity_status,
                "mismatch_count": len(mismatches),
                "mismatch_details": mismatches,
                "record_count": total_records,
                "valid_record_count": par_valid_count if parity_status == "PASS" else seq_valid_count,
                "malformed_record_count": par_error_count if parity_status == "PASS" else seq_error_count,
                "worker_count": w_count,
                "sequential_median_sec": seq_median,
                "multithreaded_median_sec": par_median,
                "sequential_min_sec": seq_min,
                "sequential_max_sec": seq_max,
                "sequential_std_dev_sec": seq_stdev,
                "multithreaded_min_sec": par_min,
                "multithreaded_max_sec": par_max,
                "multithreaded_std_dev_sec": par_stdev,
                "sequential_throughput_eps": seq_throughput,
                "multithreaded_throughput_eps": par_throughput,
                "sequential_cpu_pct": seq_cpu,
                "multithreaded_cpu_pct": par_cpu,
                "sequential_peak_memory_mb": seq_peak_mem,
                "multithreaded_peak_memory_mb": par_peak_mem,
                "warmup_runs": 2,
                "measured_runs": 5,
                "benchmark_scope": "parsing_preloaded_records",
                "cpu_metric_scope": "process_cpu_pct",
                "memory_metric_scope": "total_process_peak_rss_mb",
                "description": (
                    "Compute-only parsing benchmark on preloaded records (excludes file I/O; "
                    "throughput counts valid parsed records; memory is total process peak RSS)"
                ),
            }

            # Requirement 9: In benchmark mode, return the multithreaded result for downstream processing
            # only after equivalence passes. Do not duplicate production events.
            return_events = last_par_events if parity_status == "PASS" else []
            return_errors = last_par_errors if parity_status == "PASS" else []

            return return_events, perf, comparison, log_type, return_errors

    def benchmark(
        self,
        log_path: Path,
        workers: Optional[int] = None,
    ) -> BenchmarkResult:
        """Runs the parsing benchmark comparing sequential and multithreaded execution on preloaded records.

        Returns a populated BenchmarkResult instance.
        """
        _, _, comparison, _, _ = self.process(log_path, mode="BENCHMARK", workers=workers)
        if comparison is None:
            raise ValueError(f"No records found in {log_path} to benchmark.")
        return BenchmarkResult(
            record_count=comparison.get("record_count", 0),
            valid_record_count=comparison.get("valid_record_count", 0),
            malformed_record_count=comparison.get("malformed_record_count", 0),
            worker_count=comparison.get("worker_count", 1),
            sequential_time_sec=comparison.get("sequential_median_sec", 0.0),
            parallel_time_sec=comparison.get("multithreaded_median_sec", 0.0),
            sequential_throughput_eps=comparison.get("sequential_throughput_eps", 0.0),
            parallel_throughput_eps=comparison.get("multithreaded_throughput_eps", 0.0),
            actual_speedup=comparison.get("speedup_ratio"),
            sequential_cpu_pct=comparison.get("sequential_cpu_pct"),
            parallel_cpu_pct=comparison.get("multithreaded_cpu_pct"),
            sequential_memory_mb=comparison.get("sequential_peak_memory_mb"),
            parallel_memory_mb=comparison.get("multithreaded_peak_memory_mb"),
            equivalence_status=comparison.get("equivalence_status", "PASS"),
            mismatch_count=comparison.get("mismatch_count", 0),
            mismatch_details=comparison.get("mismatch_details", []),
            sequential_min_sec=comparison.get("sequential_min_sec"),
            sequential_max_sec=comparison.get("sequential_max_sec"),
            sequential_std_dev_sec=comparison.get("sequential_std_dev_sec"),
            parallel_min_sec=comparison.get("multithreaded_min_sec"),
            parallel_max_sec=comparison.get("multithreaded_max_sec"),
            parallel_std_dev_sec=comparison.get("multithreaded_std_dev_sec"),
            warmup_runs=comparison.get("warmup_runs", 2),
            measured_runs=comparison.get("measured_runs", 5),
            benchmark_scope=comparison.get("benchmark_scope", "parsing_preloaded_records"),
            cpu_metric_scope=comparison.get("cpu_metric_scope", "process_cpu_pct"),
            memory_metric_scope=comparison.get("memory_metric_scope", "total_process_peak_rss_mb"),
        )

    def _run_parallel_batches(
        self,
        preloaded_batches: List[Tuple[List[Tuple[int, int, str]], List[str], str, str]],
        workers: int,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Executes preloaded directive-scoped batches across ThreadPoolExecutor."""
        workers = _validate_worker_count(workers)
        if not preloaded_batches:
            return [], []

        chunks: List[Tuple[List[Tuple[int, int, str]], List[str], str, str]] = []
        if len(preloaded_batches) >= workers:
            chunks = preloaded_batches
        else:
            for seg_lines, seg_fields, seg_log_type, seg_sep in preloaded_batches:
                seg_total = len(seg_lines)
                if seg_total == 0:
                    continue
                num_chunks = min(workers, seg_total)
                chunk_size, remainder = divmod(seg_total, num_chunks)
                start = 0
                for i in range(num_chunks):
                    end = start + chunk_size + (1 if i < remainder else 0)
                    if start < end:
                        chunks.append((seg_lines[start:end], seg_fields, seg_log_type, seg_sep))
                    start = end

        all_events: List[Dict[str, Any]] = []
        all_errors: List[Dict[str, Any]] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_parse_record_batch, chunk) for chunk in chunks]
            for future in concurrent.futures.as_completed(futures):
                chunk_events, chunk_errs = future.result()
                all_events.extend(chunk_events)
                all_errors.extend(chunk_errs)

        all_events.sort(key=lambda x: x["record_ordinal"])
        all_errors.sort(key=lambda x: x["line_number"])
        return all_events, all_errors
