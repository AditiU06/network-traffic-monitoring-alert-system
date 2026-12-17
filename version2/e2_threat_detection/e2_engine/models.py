import hashlib
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value):
        if isinstance(value, cls):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {value!r}")


@dataclass
class NetEvent:
    event_id: object
    ts: float
    run_id: str | None = None
    log_source: str | None = None
    proto: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    conn_state: str | None = None
    tcp_flags: frozenset | None = None
    ttl: int | None = None
    icmp_type: int | None = None
    checksum_valid: bool | None = None
    ip_checksum_valid: bool | None = None
    percent_lost: float | None = None
    acks: int | None = None
    history: str | None = None
    orig_bytes: int | None = None
    resp_bytes: int | None = None
    orig_pkts: int | None = None
    resp_pkts: int | None = None
    labels: frozenset = frozenset()
    record_ordinal: int | None = None
    attributes: dict = field(default_factory=dict)
    icmp_code: int | None = None
    ip_version: int | None = None
    ip_protocol: int | None = None
    source_format: str | None = None
    record_type: str | None = None


@dataclass
class Rule:
    rule_id: str
    name: str
    severity: Severity
    priority: int
    origin: str
    log_source: str
    trigger_text: str
    indicates: str
    detectors: list
    cooldown_sec: float | None = None
    enabled: bool = True
    note: str = ""
    cooldown_key_fields: list | None = None


@dataclass
class Hit:
    rule: Rule
    detail: str
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    related_event_ids: list
    trigger_event_id: object
    event_time: float


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    alert_type: str
    description: str
    severity: str
    priority: int
    detected_at: str
    event_time: float
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    related_event_ids: list
    run_id: str | None

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "alert_type": self.alert_type,
            "description": self.description,
            "severity": self.severity,
            "priority": self.priority,
            "detected_at": self.detected_at,
            "event_time": self.event_time,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "related_event_ids": list(self.related_event_ids),
            "run_id": self.run_id,
        }

    def fingerprint(self):
        return (self.rule_id, self.severity, self.priority, self.event_time,
                self.source_ip, self.destination_ip, self.source_port,
                self.destination_port, tuple(map(str, self.related_event_ids)))


def make_alert_id(run_id, rule_id, src_ip, trigger_event_id):
    raw = f"{run_id}|{rule_id}|{src_ip}|{trigger_event_id}"
    return "ALR-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16].upper()


@dataclass
class DetectionSummary:
    run_id: str | None = None
    total_events_received: int = 0
    events_evaluated: int = 0
    rules_loaded: int = 0
    rules_evaluated: int = 0
    rule_checks: int = 0
    alerts_generated: int = 0
    alerts_suppressed: int = 0
    alerts_sent: int = 0
    alerts_duplicate_at_e3: int = 0
    alerts_rejected_at_e3: int = 0
    alerts_pending: int = 0
    errors: int = 0
    error_samples: list = field(default_factory=list)
    alerts_by_severity: dict = field(default_factory=dict)
    alerts_by_rule: dict = field(default_factory=dict)
    rules_without_eligible_data: list = field(default_factory=list)
    duration_sec: float = 0.0

    def to_dict(self):
        return dict(self.__dict__)
