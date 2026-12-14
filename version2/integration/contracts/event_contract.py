"""Canonical Network Event Contract for Team 14 Network Traffic Monitoring & Alert System.

Schema Version: 2.0.0
Defines the unified, canonical event contract ensuring lossless data flow:
E1 (Log Processing Engine) -> E3 (Data Management / Storage) -> E2 (Threat Detection Engine).
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple
from pydantic import BaseModel, Field, field_validator, model_validator

SCHEMA_VERSION = "2.0.0"

_IANA_PROTOCOL_MAP: Dict[str, int] = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
    "icmp6": 58,
    "icmpv6": 58,
    "ipv6-icmp": 58,
    "igmp": 2,
    "gre": 47,
    "esp": 50,
    "ah": 51,
}

_REVERSE_IANA_MAP: Dict[int, str] = {
    6: "tcp",
    17: "udp",
    1: "icmp",
    58: "ipv6-icmp",
    2: "igmp",
    47: "gre",
    50: "esp",
    51: "ah",
}


def _infer_ip_protocol(transport_protocol: Optional[str], ip_version: Optional[int]) -> Optional[int]:
    """Infer IANA IP protocol number from transport protocol and IP version.

    IPv6 ICMP uses IANA protocol number 58 even when Zeek conn.log labels ``proto`` as ``"icmp"``.
    """
    if not transport_protocol:
        return None
    proto = transport_protocol.strip().lower()
    if proto == "icmp" and ip_version == 6:
        return 58
    return _IANA_PROTOCOL_MAP.get(proto)


def parse_canonical_timestamp(ts: Any) -> Tuple[str, Optional[float]]:
    """Normalizes any supported timestamp representation into (iso_str, epoch_float)."""
    if ts is None or ts == "" or ts == "-" or isinstance(ts, bool):
        raise ValueError("Event timestamp cannot be empty or null")
    if isinstance(ts, (int, float)):
        val = float(ts)
        dt = datetime.fromtimestamp(val, tz=timezone.utc)
        iso = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt.microsecond else dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return iso, val
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        iso = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return iso, dt.timestamp()
    if isinstance(ts, str):
        s = ts.strip()
        try:
            val = float(s)
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            iso = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt.microsecond else dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            return iso, val
        except ValueError:
            pass
        s_iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(s_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        iso = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return iso, dt.timestamp()
    raise ValueError(f"Unsupported timestamp format: {ts!r}")


def canonical_ip(ip_val: Any) -> Tuple[Optional[str], Optional[int]]:
    """Returns canonical compressed IP string and IP version (4 or 6), or (None, None)."""
    if ip_val is None or ip_val in ("", "-", "(empty)", "none", "null"):
        return None, None
    s = str(ip_val).strip()
    try:
        addr = ipaddress.ip_address(s)
        return addr.compressed, addr.version
    except ValueError:
        raise ValueError(f"Invalid IP address format: {s!r}")


class CanonicalNetworkEvent(BaseModel):
    """Canonical Network Event Contract for Engine 1, Engine 2, and Engine 3.

    Schema Version: 2.0.0
    Ensures complete, lossless event normalization and information preservation across engine boundaries.
    """
    schema_version: str = Field(default=SCHEMA_VERSION, description="Contract schema version")

    # 1. Identifiers & Ordering
    event_id: str = Field(description="Unique, stable event ID within a run (never fabricated from UIDs)")
    run_id: str = Field(description="Processing run identifier")
    record_ordinal: int = Field(ge=0, description="0-based monotonic record sequence index preserved across all engines")

    # 2. Timestamp
    event_timestamp: str = Field(description="ISO-8601 UTC timestamp string with microsecond precision")
    timestamp_epoch: Optional[float] = Field(default=None, ge=0.0, description="Unix epoch float timestamp")

    # 3. Network Layer Addressing & Protocol
    source_ip: Optional[str] = Field(default=None, description="Source IPv4 or IPv6 address (null if unavailable)")
    destination_ip: Optional[str] = Field(default=None, description="Destination IPv4 or IPv6 address (null if unavailable)")
    ip_version: Optional[int] = Field(default=None, description="IP version (4 or 6, null if unavailable)")
    ip_protocol: Optional[int] = Field(default=None, ge=0, le=255, description="IANA IP protocol number (e.g. 6 for TCP, 17 for UDP, 1 for ICMPv4, 58 for ICMPv6)")

    # 4. Transport Protocol & Ports
    transport_protocol: Optional[str] = Field(default=None, description="Transport protocol name (e.g. tcp, udp, icmp)")
    source_port: Optional[int] = Field(default=None, ge=0, le=65535, description="Source port number (0-65535, null if unavailable)")
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535, description="Destination port number (0-65535, null if unavailable)")

    # 5. Session Metrics & Traffic Counts
    duration: Optional[float] = Field(default=None, ge=0.0, description="Connection duration in seconds (null if unavailable)")
    orig_bytes: Optional[int] = Field(default=None, ge=0, description="Payload bytes sent by originator (null if unavailable)")
    resp_bytes: Optional[int] = Field(default=None, ge=0, description="Payload bytes sent by responder (null if unavailable)")
    total_bytes: Optional[int] = Field(default=None, ge=0, description="Total bidirectional payload bytes (null if unavailable)")
    orig_pkts: Optional[int] = Field(default=None, ge=0, description="Packet count sent by originator (null if unavailable)")
    resp_pkts: Optional[int] = Field(default=None, ge=0, description="Packet count sent by responder (null if unavailable)")
    total_packets: Optional[int] = Field(default=None, ge=0, description="Total bidirectional packets (null if unavailable)")

    # 6. Connection State & TCP Flags
    conn_state: Optional[str] = Field(default=None, description="Connection state code (e.g. S0, SF, REJ, OTH, null if unavailable)")
    tcp_flags: Optional[str] = Field(default=None, description="Observed packet-level TCP flags, e.g. 'S', 'FA', 'RST' (null if unavailable)")

    # 7. ICMP Information
    icmp_type: Optional[int] = Field(default=None, ge=0, le=255, description="ICMP message type (null if unavailable/non-ICMP)")
    icmp_code: Optional[int] = Field(default=None, ge=0, le=255, description="ICMP message code (null if unavailable/non-ICMP)")

    # 8. Diagnostic / Packet Metadata
    ttl: Optional[int] = Field(default=None, ge=0, le=255, description="Time to Live (0-255, null if unavailable)")
    checksum_valid: Optional[bool] = Field(default=None, description="True if payload/transport checksum verified valid, null if unavailable")
    ip_checksum_valid: Optional[bool] = Field(default=None, description="True if IP header checksum verified valid, null if unavailable")

    # 9. Source Format & Record Type
    source_format: str = Field(default="zeek", description="Originating log format (e.g. 'zeek', 'pcap', 'syslog')")
    record_type: str = Field(default="conn", description="Source log/record type (e.g. 'conn', 'weird', 'notice', 'dns')")

    # 10. Source-Specific Attributes
    attributes: Dict[str, Any] = Field(default_factory=dict, description="Structured storage for all source-specific fields without data loss")

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _validate_ip(cls, v: Any) -> Optional[str]:
        if v is None or v in ("", "-", "(empty)", "none", "null"):
            return None
        addr, _ = canonical_ip(v)
        return addr

    @field_validator("transport_protocol", mode="before")
    @classmethod
    def _validate_transport_proto(cls, v: Any) -> Optional[str]:
        if v is None or v in ("", "-", "(empty)"):
            return None
        return str(v).strip().lower()

    @model_validator(mode="after")
    def _auto_populate_inferred_protocols(self) -> "CanonicalNetworkEvent":
        if self.ip_version is None:
            if self.source_ip:
                _, v = canonical_ip(self.source_ip)
                self.ip_version = v
            elif self.destination_ip:
                _, v = canonical_ip(self.destination_ip)
                self.ip_version = v

        if self.ip_protocol is None and self.transport_protocol:
            self.ip_protocol = _infer_ip_protocol(self.transport_protocol, self.ip_version)
        elif self.transport_protocol is None and self.ip_protocol is not None:
            self.transport_protocol = _REVERSE_IANA_MAP.get(self.ip_protocol)

        return self

    @classmethod
    def from_e1_event(cls, e1_dict: Mapping[str, Any], run_id: str) -> "CanonicalNetworkEvent":
        """Constructs a CanonicalNetworkEvent from an E1 processor output dictionary."""
        ordinal = int(e1_dict.get("record_ordinal", 0))
        event_id = str(e1_dict.get("event_id") or f"{run_id}-{ordinal}")

        raw_ts = e1_dict.get("timestamp")
        if raw_ts is None:
            raw_ts = e1_dict.get("event_timestamp")
        if raw_ts is None:
            raw_ts = e1_dict.get("ts")
        iso_ts, epoch_ts = parse_canonical_timestamp(raw_ts)

        src_ip, src_ver = canonical_ip(e1_dict.get("source_ip"))
        dst_ip, dst_ver = canonical_ip(e1_dict.get("destination_ip"))
        raw_ip_ver = e1_dict.get("ip_version")
        ip_ver = raw_ip_ver if raw_ip_ver is not None else (src_ver if src_ver is not None else dst_ver)

        proto_raw = e1_dict.get("protocol")
        if proto_raw is None:
            proto_raw = e1_dict.get("proto")
        trans_proto = str(proto_raw).strip().lower() if proto_raw else None
        raw_ip_proto = e1_dict.get("ip_protocol")
        ip_proto = raw_ip_proto if raw_ip_proto is not None else _infer_ip_protocol(trans_proto, ip_ver)

        record_type = str(e1_dict.get("log_source") or e1_dict.get("record_type") or "conn")
        source_format = str(e1_dict.get("source_format") or "zeek")

        known_top_level = {
            "record_ordinal", "event_id", "run_id", "timestamp", "event_timestamp", "ts",
            "ts_epoch", "timestamp_epoch", "source_ip", "destination_ip", "source_port",
            "destination_port", "ip_version", "ip_protocol", "protocol", "proto",
            "duration", "orig_bytes", "resp_bytes", "total_bytes", "orig_pkts", "resp_pkts",
            "total_packets", "conn_state", "log_source", "source_format", "record_type",
            "tcp_flags", "icmp_type", "icmp_code", "ttl", "checksum_valid", "ip_checksum_valid",
            "attributes",
        }

        attrs: Dict[str, Any] = {}
        raw_attrs = e1_dict.get("attributes")
        if isinstance(raw_attrs, Mapping):
            for k, v in raw_attrs.items():
                if k not in known_top_level and v is not None:
                    attrs[str(k)] = v

        for k, v in e1_dict.items():
            if k not in known_top_level and v is not None:
                attrs[k] = v

        if e1_dict.get("uid") is not None:
            attrs["uid"] = str(e1_dict["uid"])
        if e1_dict.get("history") is not None:
            attrs["history"] = str(e1_dict["history"])
        if e1_dict.get("service") is not None:
            attrs["service"] = str(e1_dict["service"])

        # Do NOT infer packet-level tcp_flags from Zeek connection history.
        raw_tcp_flags = e1_dict.get("tcp_flags")
        raw_ts_epoch = e1_dict.get("ts_epoch")
        resolved_epoch = raw_ts_epoch if raw_ts_epoch is not None else epoch_ts

        return cls(
            schema_version=SCHEMA_VERSION,
            event_id=event_id,
            run_id=run_id,
            record_ordinal=ordinal,
            event_timestamp=iso_ts,
            timestamp_epoch=resolved_epoch,
            source_ip=src_ip,
            destination_ip=dst_ip,
            ip_version=ip_ver,
            ip_protocol=ip_proto,
            transport_protocol=trans_proto,
            source_port=e1_dict.get("source_port"),
            destination_port=e1_dict.get("destination_port"),
            duration=e1_dict.get("duration"),
            orig_bytes=e1_dict.get("orig_bytes"),
            resp_bytes=e1_dict.get("resp_bytes"),
            total_bytes=e1_dict.get("total_bytes"),
            orig_pkts=e1_dict.get("orig_pkts"),
            resp_pkts=e1_dict.get("resp_pkts"),
            total_packets=e1_dict.get("total_packets"),
            conn_state=str(e1_dict.get("conn_state")).upper() if e1_dict.get("conn_state") else None,
            tcp_flags=str(raw_tcp_flags) if raw_tcp_flags is not None else None,
            icmp_type=e1_dict.get("icmp_type"),
            icmp_code=e1_dict.get("icmp_code"),
            ttl=e1_dict.get("ttl"),
            checksum_valid=e1_dict.get("checksum_valid"),
            ip_checksum_valid=e1_dict.get("ip_checksum_valid"),
            source_format=source_format,
            record_type=record_type,
            attributes=attrs,
        )

    def to_e3_dict(self) -> Dict[str, Any]:
        """Transforms canonical event into the exact format accepted by E3 DataManagementService."""
        attrs = dict(self.attributes or {})
        for extra_key, extra_val in (
            ("ip_version", self.ip_version),
            ("ip_protocol", self.ip_protocol),
            ("tcp_flags", self.tcp_flags),
            ("icmp_type", self.icmp_type),
            ("icmp_code", self.icmp_code),
            ("ttl", self.ttl),
            ("checksum_valid", self.checksum_valid),
            ("ip_checksum_valid", self.ip_checksum_valid),
        ):
            if extra_val is not None:
                attrs.setdefault(extra_key, extra_val)

        return {
            "event_id": self.event_id,
            "run_id": self.run_id,
            "record_ordinal": self.record_ordinal,
            "event_timestamp": self.event_timestamp,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "ip_version": self.ip_version,
            "ip_protocol": self.ip_protocol,
            "protocol": self.transport_protocol,
            "conn_state": self.conn_state,
            "tcp_flags": self.tcp_flags,
            "icmp_type": self.icmp_type,
            "icmp_code": self.icmp_code,
            "ttl": self.ttl,
            "checksum_valid": self.checksum_valid,
            "ip_checksum_valid": self.ip_checksum_valid,
            "service": attrs.get("service"),
            "duration": self.duration,
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "orig_pkts": self.orig_pkts,
            "resp_pkts": self.resp_pkts,
            "uid": attrs.get("uid"),
            "history": attrs.get("history"),
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "bytes_per_packet": attrs.get("bytes_per_packet"),
            "orig_to_resp_ratio": attrs.get("orig_to_resp_ratio"),
            "log_source": self.record_type or "conn",
            "weird_name": attrs.get("weird_name"),
            "notice_type": attrs.get("notice_type"),
            "percent_lost": attrs.get("percent_lost"),
            "acks": attrs.get("acks"),
            "source_format": self.source_format,
            "record_type": self.record_type,
            "schema_version": self.schema_version,
            "attributes": attrs,
        }

    @classmethod
    def from_e3_dict(cls, e3_dict: Mapping[str, Any]) -> "CanonicalNetworkEvent":
        """Reconstructs a CanonicalNetworkEvent from an E3 database record dictionary."""
        event_id = str(e3_dict.get("event_id", ""))
        run_id = str(e3_dict.get("run_id", ""))

        ordinal = e3_dict.get("record_ordinal")
        if ordinal is None and "-" in event_id:
            try:
                ordinal = int(event_id.rsplit("-", 1)[-1])
            except ValueError:
                ordinal = 0
        ordinal = int(ordinal if ordinal is not None else 0)

        raw_ts = e3_dict.get("event_timestamp")
        if raw_ts is None:
            raw_ts = e3_dict.get("timestamp")
        iso_ts, epoch_ts = parse_canonical_timestamp(raw_ts)

        src_ip, src_ver = canonical_ip(e3_dict.get("source_ip"))
        dst_ip, dst_ver = canonical_ip(e3_dict.get("destination_ip"))

        proto_raw = e3_dict.get("protocol_name") or e3_dict.get("protocol") or e3_dict.get("proto")
        trans_proto = str(proto_raw).strip().lower() if proto_raw else None

        attrs: Dict[str, Any] = {}
        if isinstance(e3_dict.get("attributes"), dict):
            attrs.update(e3_dict["attributes"])
        elif isinstance(e3_dict.get("attributes_json"), str) and e3_dict["attributes_json"]:
            try:
                parsed = json.loads(e3_dict["attributes_json"])
                if isinstance(parsed, dict):
                    attrs.update(parsed)
            except (ValueError, TypeError):
                pass

        for attr_key in (
            "uid", "history", "service", "weird_name", "notice_type", "percent_lost", "acks",
            "total_bytes", "total_packets", "bytes_per_packet", "orig_to_resp_ratio",
        ):
            if attr_key in e3_dict and e3_dict[attr_key] is not None:
                attrs.setdefault(attr_key, e3_dict[attr_key])

        def _pick_field(key: str) -> Any:
            val = e3_dict.get(key)
            return val if val is not None else attrs.get(key)

        ip_ver = _pick_field("ip_version")
        if ip_ver is None:
            ip_ver = src_ver if src_ver is not None else dst_ver

        ip_proto = _pick_field("ip_protocol")
        if ip_proto is None and trans_proto:
            ip_proto = _infer_ip_protocol(trans_proto, ip_ver)

        tcp_flags_val = _pick_field("tcp_flags")
        conn_state_raw = e3_dict.get("conn_state_code") or e3_dict.get("conn_state")

        return cls(
            schema_version=str(e3_dict.get("schema_version") or SCHEMA_VERSION),
            event_id=event_id,
            run_id=run_id,
            record_ordinal=ordinal,
            event_timestamp=iso_ts,
            timestamp_epoch=epoch_ts,
            source_ip=src_ip,
            destination_ip=dst_ip,
            ip_version=ip_ver,
            ip_protocol=ip_proto,
            transport_protocol=trans_proto,
            source_port=e3_dict.get("source_port"),
            destination_port=e3_dict.get("destination_port"),
            duration=e3_dict.get("duration"),
            orig_bytes=e3_dict.get("orig_bytes"),
            resp_bytes=e3_dict.get("resp_bytes"),
            total_bytes=e3_dict.get("total_bytes"),
            orig_pkts=e3_dict.get("orig_pkts"),
            resp_pkts=e3_dict.get("resp_pkts"),
            total_packets=e3_dict.get("total_packets"),
            conn_state=str(conn_state_raw).upper() if conn_state_raw else None,
            tcp_flags=str(tcp_flags_val) if tcp_flags_val is not None else None,
            icmp_type=_pick_field("icmp_type"),
            icmp_code=_pick_field("icmp_code"),
            ttl=_pick_field("ttl"),
            checksum_valid=_pick_field("checksum_valid"),
            ip_checksum_valid=_pick_field("ip_checksum_valid"),
            source_format=str(e3_dict.get("source_format") or "zeek"),
            record_type=str(e3_dict.get("record_type") or e3_dict.get("log_source") or "conn"),
            attributes=attrs,
        )

    def to_e2_dict(self) -> Dict[str, Any]:
        """Outputs a normalized event dictionary directly consumable by E2's normalizer and detectors."""
        d = self.to_e3_dict()
        d["record_ordinal"] = self.record_ordinal
        d["ts"] = self.timestamp_epoch if self.timestamp_epoch is not None else self.event_timestamp
        d["proto"] = self.transport_protocol
        # Preserve enriched attributes from to_e3_dict() while keeping all original unknown attributes.
        d["ip_version"] = self.ip_version
        d["ip_protocol"] = self.ip_protocol
        d["tcp_flags"] = self.tcp_flags
        d["ttl"] = self.ttl
        d["icmp_type"] = self.icmp_type
        d["icmp_code"] = self.icmp_code
        d["checksum_valid"] = self.checksum_valid
        d["ip_checksum_valid"] = self.ip_checksum_valid
        return d


def validate_canonical_event(event_data: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    """Validates an event mapping against the canonical event contract.

    Returns:
        (is_valid, validation_errors)
    """
    errors: List[str] = []
    try:
        CanonicalNetworkEvent(**event_data)
        return True, []
    except Exception as exc:
        errors.append(str(exc))
        return False, errors
