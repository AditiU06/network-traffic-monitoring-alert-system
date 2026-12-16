"""Checks one record before it is written. Bad records are rejected, not crashed on."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def to_utc_text(value: Any) -> str:
    """Turn a Zeek epoch number, datetime or ISO text into one fixed UTC text format.
    A fixed format means text comparison == time comparison, so range searches use the index."""
    if isinstance(value, bool):
        raise ValueError("bad timestamp")
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    elif isinstance(value, str):
        s = value.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            raise ValueError(f"bad timestamp '{value}'") from None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    else:
        raise ValueError("bad timestamp")
    return dt.astimezone(timezone.utc).strftime(TS_FORMAT)


def _opt_ip(name: str, value: object) -> str | None:
    """Validate an IP address if present; return None when the value is absent."""
    if value is None or value in ("", "-", "(empty)", "none", "null"):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        raise ValueError(f"{name} is not a valid IPv4/IPv6 address") from None


def _opt_int(name: str, value: object, lo: int = 0, hi: int | None = None) -> int | None:
    if value is None:                       # unknown stays unknown, never 0
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a whole number or empty")
    if value < lo or (hi is not None and value > hi):
        raise ValueError(f"{name} out of range")
    return value


def _opt_float(name: str, value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{name} must be a number >= 0 or empty")
    return float(value)


def validate_event(e: dict, run_id: str, conn_states: set) -> tuple:
    """Returns the cleaned row (protocol still as text) or raises ValueError with the reason.

    Tuple layout (31 elements):
        0  event_id           11 duration            22 log_source
        1  run_id             12 orig_bytes          23 weird_name
        2  record_ordinal     13 resp_bytes          24 notice_type
        3  event_timestamp    14 orig_pkts           25 percent_lost
        4  source_ip          15 resp_pkts           26 acks
        5  source_port        16 uid                 27 source_format
        6  destination_ip     17 history             28 record_type
        7  destination_port   18 total_bytes         29 schema_version
        8  protocol (text)    19 total_packets       30 attributes_json
        9  conn_state         20 bytes_per_packet
       10  service            21 orig_to_resp_ratio
    """
    if not e.get("event_id"):
        raise ValueError("event_id is missing")
    if "event_timestamp" not in e or e["event_timestamp"] is None:
        raise ValueError("event_timestamp is missing")
    proto = e.get("protocol")
    proto = proto.strip().lower() if isinstance(proto, str) and proto.strip() else None
    state = e.get("conn_state")
    if state is not None and state not in conn_states:
        raise ValueError(f"unknown connection state '{state}'")

    uid = str(e["uid"]) if e.get("uid") is not None else None
    history = str(e["history"]) if e.get("history") is not None else None

    log_source = str(e["log_source"]) if e.get("log_source") is not None else "conn"
    weird_name = str(e["weird_name"]) if e.get("weird_name") is not None else None
    notice_type = str(e["notice_type"]) if e.get("notice_type") is not None else None

    # Canonical-contract fields
    record_ordinal = _opt_int("record_ordinal", e.get("record_ordinal"))
    source_format = str(e["source_format"]) if e.get("source_format") is not None else "zeek"
    record_type = str(e["record_type"]) if e.get("record_type") is not None else log_source
    schema_version = str(e.get("schema_version") or "2.0.0")

    # Serialize attributes dict to JSON text
    raw_attrs = e.get("attributes")
    if isinstance(raw_attrs, dict):
        attributes_json = json.dumps(raw_attrs, ensure_ascii=False, default=str) if raw_attrs else None
    elif isinstance(raw_attrs, str):
        attributes_json = raw_attrs or None   # already serialised
    else:
        attributes_json = None

    return (
        str(e["event_id"]), run_id,
        record_ordinal,
        to_utc_text(e["event_timestamp"]),
        _opt_ip("source_ip", e.get("source_ip")),
        _opt_int("source_port", e.get("source_port"), 0, 65535),
        _opt_ip("destination_ip", e.get("destination_ip")),
        _opt_int("destination_port", e.get("destination_port"), 0, 65535),
        proto, state, e.get("service"),
        _opt_float("duration", e.get("duration")),
        _opt_int("orig_bytes", e.get("orig_bytes")), _opt_int("resp_bytes", e.get("resp_bytes")),
        _opt_int("orig_pkts", e.get("orig_pkts")), _opt_int("resp_pkts", e.get("resp_pkts")),
        uid, history,
        _opt_int("total_bytes", e.get("total_bytes")),
        _opt_int("total_packets", e.get("total_packets")),
        _opt_float("bytes_per_packet", e.get("bytes_per_packet")),
        _opt_float("orig_to_resp_ratio", e.get("orig_to_resp_ratio")),
        log_source, weird_name, notice_type,
        _opt_float("percent_lost", e.get("percent_lost")),
        _opt_int("acks", e.get("acks")),
        source_format, record_type, schema_version, attributes_json,
    )
