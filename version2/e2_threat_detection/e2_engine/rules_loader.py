"""Loads and validates rules.json and the blacklist file."""
from __future__ import annotations

import ipaddress
import json
from typing import Any, List, Optional, Set, Tuple

from .models import Rule, Severity

_VALID_TYPES = {"label", "log_source", "match", "blacklist", "window_unique", "window_combo"}
_VALID_FILTER_OPS = {
    "eq", "ne", "in", "not_in", "lt", "le", "gt", "ge",
    "has_all", "equals_any", "contains", "startswith", "or_missing",
}
_VALID_WINDOW_OPS = {"gt", "ge"}
_VALID_COOLDOWN_KEY_FIELDS = {"src_ip", "dst_ip", "src_port", "dst_port"}


def _is_pos_number(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and v > 0


def _validate_filter(rid: str, flt: Any, context: str) -> None:
    if not isinstance(flt, dict):
        raise ValueError(f"rule {rid}: {context} filter must be an object")
    for field_name, cond in flt.items():
        if not isinstance(field_name, str) or not field_name.strip():
            raise ValueError(f"rule {rid}: {context} filter has empty field name")
        if isinstance(cond, dict):
            bad_ops = set(cond.keys()) - _VALID_FILTER_OPS
            if bad_ops:
                raise ValueError(f"rule {rid}: {context} filter field {field_name!r} has unsupported operator(s) {sorted(bad_ops)}")


def _validate_str_list(rid: str, val: Any, field_name: str, allow_empty: bool = False) -> List[str]:
    if not isinstance(val, list) or (not allow_empty and not val):
        raise ValueError(f"rule {rid}: {field_name} must be a non-empty list of strings")
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"rule {rid}: {field_name} contains invalid entry {item!r}")
    return val


def load_rules(path: str, include_supplementary: bool = True) -> List[Rule]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("rules.json must be an object containing a 'rules' list")

    rules, seen = [], set()
    for r in data["rules"]:
        if not isinstance(r, dict):
            raise ValueError("each rule entry must be an object")
        rid = r.get("rule_id")
        if not isinstance(rid, str) or not rid.strip():
            raise ValueError("rule missing valid 'rule_id'")
        if rid in seen:
            raise ValueError(f"duplicate rule_id {rid}")
        seen.add(rid)
        if not isinstance(r.get("name"), str) or not r["name"].strip():
            raise ValueError(f"rule {rid} missing valid 'name'")
        if not isinstance(r.get("origin"), str) or not r["origin"].strip():
            raise ValueError(f"rule {rid} missing valid 'origin'")
        if "severity" not in r:
            raise ValueError(f"rule {rid} missing 'severity'")
        sev = Severity.parse(r["severity"])

        raw_prio = r.get("priority", int(sev))
        if isinstance(raw_prio, bool) or not isinstance(raw_prio, int):
            raise ValueError(f"rule {rid}: priority must be an integer, got {raw_prio!r}")

        cooldown_sec = r.get("cooldown_sec")
        if cooldown_sec is not None:
            if isinstance(cooldown_sec, bool) or not isinstance(cooldown_sec, (int, float)) or cooldown_sec < 0:
                raise ValueError(f"rule {rid}: cooldown_sec must be a non-negative number, got {cooldown_sec!r}")

        cd_key_fields = r.get("cooldown_key_fields")
        if cd_key_fields is not None:
            _validate_str_list(rid, cd_key_fields, "cooldown_key_fields")
            bad_cd_fields = set(cd_key_fields) - _VALID_COOLDOWN_KEY_FIELDS
            if bad_cd_fields:
                raise ValueError(f"rule {rid}: unsupported cooldown_key_fields {sorted(bad_cd_fields)}")

        detectors = r.get("detectors")
        if not isinstance(detectors, list) or not detectors:
            raise ValueError(f"rule {rid} has no detectors (every rule needs a machine-readable condition)")

        for d in detectors:
            if not isinstance(d, dict):
                raise ValueError(f"rule {rid}: detector entry must be an object")
            dtype = d.get("type")
            if dtype not in _VALID_TYPES:
                raise ValueError(f"rule {rid}: bad detector type {dtype!r}")

            if dtype == "label":
                _validate_str_list(rid, d.get("labels"), "label.labels")
            elif dtype == "log_source":
                _validate_str_list(rid, d.get("sources"), "log_source.sources")
            elif dtype == "match":
                if not d.get("filter"):
                    raise ValueError(f"rule {rid}: match detector requires a non-empty 'filter'")
                _validate_filter(rid, d["filter"], "match")
            elif dtype == "window_unique":
                if not _is_pos_number(d.get("window_sec")):
                    raise ValueError(f"rule {rid}: window_unique requires positive window_sec")
                _validate_str_list(rid, d.get("group_by"), "window_unique.group_by")
                if not isinstance(d.get("unique_field"), str) or not d["unique_field"].strip():
                    raise ValueError(f"rule {rid}: window_unique missing valid 'unique_field'")
                thresh = d.get("threshold")
                if isinstance(thresh, bool) or not isinstance(thresh, (int, float)) or thresh <= 0:
                    raise ValueError(f"rule {rid}: window_unique threshold must be > 0, got {thresh!r}")
                if d.get("op") not in _VALID_WINDOW_OPS:
                    raise ValueError(f"rule {rid}: window_unique unsupported op {d.get('op')!r}")
                if "filter" in d:
                    _validate_filter(rid, d["filter"], "window_unique")
            elif dtype == "window_combo":
                if not _is_pos_number(d.get("window_sec")):
                    raise ValueError(f"rule {rid}: window_combo requires positive window_sec")
                comps = d.get("components")
                if not isinstance(comps, list) or not comps:
                    raise ValueError(f"rule {rid}: window_combo requires a non-empty 'components' list")
                expected_corr: Optional[Tuple[str, ...]] = None
                for idx, c in enumerate(comps):
                    if not isinstance(c, dict):
                        raise ValueError(f"rule {rid}: window_combo component[{idx}] must be an object")
                    keyf = _validate_str_list(rid, c.get("key_fields"), f"window_combo.components[{idx}].key_fields")
                    min_cnt = c.get("min_count")
                    if isinstance(min_cnt, bool) or not isinstance(min_cnt, int) or min_cnt < 1:
                        raise ValueError(f"rule {rid}: window_combo component[{idx}].min_count must be integer >= 1")
                    corr_raw = c.get("correlation_key") or c.get("key_as") or keyf
                    _validate_str_list(rid, corr_raw, f"window_combo.components[{idx}].correlation_key")
                    if len(corr_raw) != len(keyf):
                        raise ValueError(
                            f"rule {rid}: window_combo component[{idx}] correlation key length must match key_fields"
                        )
                    corr_t = tuple(corr_raw)
                    if expected_corr is None:
                        expected_corr = corr_t
                    elif corr_t != expected_corr:
                        raise ValueError(
                            f"rule {rid}: window_combo components must share identical correlation keys "
                            f"({expected_corr} vs {corr_t})"
                        )
                    if "filter" in c:
                        _validate_filter(rid, c["filter"], f"window_combo.components[{idx}]")

        rule = Rule(rule_id=rid, name=r["name"], severity=sev,
                    priority=raw_prio, origin=r["origin"],
                    log_source=r.get("log_source", ""), trigger_text=r.get("trigger_text", ""),
                    indicates=r.get("indicates", ""), detectors=detectors,
                    cooldown_sec=cooldown_sec, enabled=r.get("enabled", True),
                    note=r.get("note", ""), cooldown_key_fields=cd_key_fields)
        if rule.origin == "supplementary" and not include_supplementary:
            rule.enabled = False
        rules.append(rule)
    return rules


def load_blacklist(path: str) -> Tuple[Set[str], List[str]]:
    """One IPv4/IPv6 address per line, '#' starts a comment. Returns (hash set, bad lines)."""
    ips, bad = set(), []
    try:
        fh = open(path, "r", encoding="utf-8")
    except FileNotFoundError:
        return ips, [f"blacklist file not found: {path}"]
    with fh:
        for n, line in enumerate(fh, 1):
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            try:
                ips.add(ipaddress.ip_address(s).compressed)
            except ValueError:
                bad.append(f"line {n}: invalid IP {s!r}")
    return ips, bad
