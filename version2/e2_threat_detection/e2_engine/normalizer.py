"""Turns a raw record (dict) from E3 or canonical contracts into a NetEvent.

ALIASES lists every accepted input field name for each normalized attribute;
this is the single place where raw input field names are mapped for E2.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, FrozenSet, Mapping, Optional

from .models import NetEvent


class EventValidationError(ValueError):
    pass


ALIASES = {
    "event_id": ["event_id", "id", "eventId"],
    "run_id": ["run_id", "runId"],
    "ts": ["event_timestamp", "ts", "timestamp", "time", "event_time", "timestamp_epoch"],
    "log_source": ["log_source", "log_type", "source_log", "_path", "log"],
    "source_format": ["source_format"],
    "record_type": ["record_type"],
    "proto": ["protocol_name", "proto", "protocol", "transport_protocol"],
    "src_ip": ["src_ip", "source_ip", "id.orig_h", "orig_h", "id_orig_h"],
    "src_port": ["src_port", "source_port", "id.orig_p", "orig_p", "id_orig_p"],
    "dst_ip": ["dst_ip", "dest_ip", "destination_ip", "id.resp_h", "resp_h", "id_resp_h"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "id.resp_p", "resp_p", "id_resp_p"],
    "conn_state": ["conn_state_code", "conn_state", "state", "tcp_state"],
    "tcp_flags": ["tcp_flags", "flags"],
    "ttl": ["ttl"],
    "icmp_type": ["icmp_type"],
    "icmp_code": ["icmp_code"],
    "checksum_valid": ["checksum_valid", "checksum_ok", "checksum_status", "checksum"],
    "ip_checksum_valid": ["ip_checksum_valid", "ip_checksum_ok"],
    "weird_name": ["weird_name", "weird"],
    "notice_type": ["notice_type", "note"],
    "percent_lost": ["percent_lost", "pct_lost"],
    "acks": ["acks"],
    "history": ["history", "conn_history"],
    "orig_bytes": ["orig_bytes", "origBytes"],
    "resp_bytes": ["resp_bytes", "respBytes"],
    "orig_pkts": ["orig_pkts", "origPkts", "orig_packets"],
    "resp_pkts": ["resp_pkts", "respPkts", "resp_packets"],
    "record_ordinal": ["record_ordinal", "ordinal"],
    "ip_version": ["ip_version", "ip_ver"],
    "ip_protocol": ["ip_protocol", "ip_proto"],
}

_MISSING = (None, "", "-", "(empty)")
_FLAG_NAMES = {"FIN": "F", "SYN": "S", "RST": "R", "PSH": "P", "PUSH": "P", "ACK": "A", "URG": "U"}
_FLAG_BITS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U")]
_TRUE = {"true", "ok", "valid", "good", "pass", "passed", "1", "yes"}
_FALSE = {"false", "bad", "invalid", "fail", "failed", "error", "0", "no"}
_PROTO_ALIASES = {
    "icmp": "icmp",
    "icmp6": "icmp",
    "icmpv6": "icmp",
    "ipv6-icmp": "icmp",
}
_IPV6_ICMP_LABELS = frozenset({"icmp6", "icmpv6", "ipv6-icmp"})
_IP_PROTO_TO_NAME = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}


def normalize_proto(v: Any) -> Optional[str]:
    if v in _MISSING:
        return None
    s = str(v).strip().lower()
    return _PROTO_ALIASES.get(s, s)


def _pick(raw: Mapping[str, Any], field: str) -> Any:
    aliases = ALIASES.get(field, [field])
    for name in aliases:
        if name in raw and raw[name] not in _MISSING:
            return raw[name]
    attrs = raw.get("attributes")
    if isinstance(attrs, Mapping):
        for name in aliases:
            if name in attrs and attrs[name] not in _MISSING:
                return attrs[name]
    return None


def parse_ts(v: Any) -> float:
    if isinstance(v, bool):
        raise EventValidationError(f"invalid timestamp: {v!r}")
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).timestamp()
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        raise EventValidationError(f"invalid timestamp: {v!r}")


def parse_ip(v: Any, name: str) -> Optional[str]:
    if v in _MISSING:
        return None
    try:
        return ipaddress.ip_address(str(v).strip()).compressed
    except ValueError:
        raise EventValidationError(f"invalid {name}: {v!r}")


def parse_port(v: Any, name: str) -> Optional[int]:
    if v in _MISSING:
        return None
    try:
        p = int(v)
    except (TypeError, ValueError):
        raise EventValidationError(f"invalid {name}: {v!r}")
    if not 0 <= p <= 65535:
        raise EventValidationError(f"{name} out of range: {v!r}")
    return p


def _opt_int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    try:
        return None if v in _MISSING else int(float(v))
    except (TypeError, ValueError):
        return None


def _opt_float(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return None
    try:
        return None if v in _MISSING else float(v)
    except (TypeError, ValueError):
        return None


def parse_bool(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if v in _MISSING:
        return None
    s = str(v).strip().lower()
    if s in _TRUE:
        return True
    if s in _FALSE:
        return False
    return None


def parse_flags(v: Any) -> Optional[FrozenSet[str]]:
    """Accepts 'FUP', 'SYN,ACK', ['SYN'], 0x29, 41, 'NONE'. Returns frozenset of
    letters, empty set (= NULL flags) or None (= unknown)."""
    if v in _MISSING:
        return None
    if isinstance(v, (set, frozenset, list, tuple)):
        out = set()
        for item in v:
            f = parse_flags(item)
            if f is None:
                return None
            out |= f
        return frozenset(out)
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return frozenset(l for bit, l in _FLAG_BITS if v & bit)
    s = str(v).strip().upper()
    if s in ("NONE", "NULL"):
        return frozenset()
    tokens = [t for t in re.split(r"[,|+\s]+", s) if t]
    if tokens and all(t in _FLAG_NAMES for t in tokens):
        return frozenset(_FLAG_NAMES[t] for t in tokens)
    if re.fullmatch(r"0X[0-9A-F]+", s):
        return parse_flags(int(s, 16))
    if s.isdigit():
        return parse_flags(int(s))
    if re.fullmatch(r"[FSRPAU]+", s):
        return frozenset(s)
    return None


def _labels(weird: Any, notice: Any) -> FrozenSet[str]:
    out = set()
    for v in (weird, notice):
        if v in _MISSING:
            continue
        s = str(v).strip().lower()
        out.add(s)
        prefix = "weird::activity - "
        if s.startswith(prefix):
            out.add(s[len(prefix):])
    return frozenset(out)


def normalize_event(raw: Any, default_run_id: Optional[str] = None) -> NetEvent:
    if isinstance(raw, NetEvent):
        return raw
    if not isinstance(raw, Mapping):
        raise EventValidationError(f"record is not a mapping: {type(raw).__name__}")
    event_id = _pick(raw, "event_id")
    if event_id is None:
        raise EventValidationError("missing event_id")
    ts_raw = _pick(raw, "ts")
    if ts_raw is None:
        raise EventValidationError(f"event {event_id}: missing timestamp")
    try:
        ts = parse_ts(ts_raw)
        src_ip = parse_ip(_pick(raw, "src_ip"), "src_ip")
        dst_ip = parse_ip(_pick(raw, "dst_ip"), "dst_ip")
        src_port = parse_port(_pick(raw, "src_port"), "src_port")
        dst_port = parse_port(_pick(raw, "dst_port"), "dst_port")
    except EventValidationError as exc:
        raise EventValidationError(f"event {event_id}: {exc}")

    log_source = _pick(raw, "log_source")
    if log_source is not None:
        log_source = str(log_source).strip().lower()
        if log_source.endswith(".log"):
            log_source = log_source[:-4]
    weird = _pick(raw, "weird_name")
    if weird is None and log_source == "weird" and raw.get("name") not in _MISSING:
        weird = raw.get("name")
    raw_proto = _pick(raw, "proto")
    raw_proto_lower = str(raw_proto).strip().lower() if raw_proto not in _MISSING else None
    proto = normalize_proto(raw_proto)
    ip_ver = _opt_int(_pick(raw, "ip_version"))
    ip_proto = _opt_int(_pick(raw, "ip_protocol"))
    if ip_proto is None:
        addr = src_ip or dst_ip
        addr_ver = ip_ver if ip_ver is not None else (ipaddress.ip_address(addr).version if addr else None)
        if raw_proto_lower in _IPV6_ICMP_LABELS or (proto == "icmp" and addr_ver == 6):
            ip_proto = 58
        elif proto == "icmp" and addr_ver == 4:
            ip_proto = 1
    if proto is None and ip_proto is not None:
        proto = _IP_PROTO_TO_NAME.get(ip_proto)
    state = _pick(raw, "conn_state")

    record_ordinal = _opt_int(_pick(raw, "record_ordinal"))
    if record_ordinal is None and isinstance(event_id, str) and "-" in event_id:
        try:
            record_ordinal = int(event_id.rsplit("-", 1)[-1])
        except ValueError:
            pass

    attrs_dict = dict(raw.get("attributes") or {})
    source_format = _pick(raw, "source_format")
    record_type = _pick(raw, "record_type")

    return NetEvent(
        event_id=event_id,
        ts=ts,
        run_id=_pick(raw, "run_id") or default_run_id,
        log_source=log_source,
        proto=proto,
        src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port,
        conn_state=str(state).strip().upper() if state is not None else None,
        tcp_flags=parse_flags(_pick(raw, "tcp_flags")),
        ttl=_opt_int(_pick(raw, "ttl")),
        icmp_type=_opt_int(_pick(raw, "icmp_type")),
        checksum_valid=parse_bool(_pick(raw, "checksum_valid")),
        ip_checksum_valid=parse_bool(_pick(raw, "ip_checksum_valid")),
        percent_lost=_opt_float(_pick(raw, "percent_lost")),
        acks=_opt_int(_pick(raw, "acks")),
        history=str(_pick(raw, "history")).strip() if _pick(raw, "history") is not None else None,
        orig_bytes=_opt_int(_pick(raw, "orig_bytes")),
        resp_bytes=_opt_int(_pick(raw, "resp_bytes")),
        orig_pkts=_opt_int(_pick(raw, "orig_pkts")),
        resp_pkts=_opt_int(_pick(raw, "resp_pkts")),
        labels=_labels(weird, _pick(raw, "notice_type")),
        record_ordinal=record_ordinal,
        attributes=attrs_dict,
        icmp_code=_opt_int(_pick(raw, "icmp_code")),
        ip_version=ip_ver,
        ip_protocol=ip_proto,
        source_format=str(source_format).strip().lower() if source_format is not None else None,
        record_type=str(record_type).strip().lower() if record_type is not None else None,
    )
