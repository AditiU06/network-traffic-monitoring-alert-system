"""E2 orchestration: fetch from E3 -> normalise -> sort -> detect -> cooldown -> heap -> send to E3."""
from __future__ import annotations

import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, List, Optional, Set, Tuple

from .config import DEFAULT_BLACKLIST_PATH, DEFAULT_RULES_PATH, E2Config
from .cooldown import CooldownManager
from .detectors import DetectorSet
from .e3_interface import E3Interface
from .heap import AlertMaxHeap
from .models import Alert, DetectionSummary, Hit, make_alert_id
from .normalizer import EventValidationError, normalize_event
from .rules_loader import load_blacklist, load_rules


def _natural_sort_key(value: Any) -> Tuple[int, int, str]:
    text = str(value)
    return (0, int(text), "") if text.isdigit() else (1, 0, text)


class E2Engine:
    """Rule-based threat detection and alert prioritization engine."""

    def __init__(
        self,
        e3: Optional[E3Interface] = None,
        config: Optional[E2Config] = None,
        rules_path: str = DEFAULT_RULES_PATH,
        blacklist_path: str = DEFAULT_BLACKLIST_PATH,
        blacklist: Optional[Iterable[str]] = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.e3 = e3
        self.config = config or E2Config()
        self.rules = load_rules(rules_path, self.config.include_supplementary_rules)
        self.startup_warnings: List[str] = []
        if blacklist is None:
            blacklist, bad_entries = load_blacklist(blacklist_path)
            self.startup_warnings.extend(bad_entries)
        self.blacklist: Set[str] = set(blacklist)
        self.clock = clock
        self.sleep = sleep
        self.pending: List[Alert] = []        # alerts E3 has not accepted yet (retry queue)

    # ------------------------------------------------------------ pure detection (no E3)
    def process_events(
        self,
        raw_events: Iterable[Any],
        run_id: Optional[str] = None,
    ) -> Tuple[List[Alert], DetectionSummary]:
        """Normalize, sort, evaluate rules, apply cooldowns, and return prioritized alerts."""
        start_time = time.perf_counter()
        cfg = self.config
        summary = DetectionSummary(run_id=run_id)
        summary.rules_loaded = len(self.rules)
        self._note_errors(summary, self.startup_warnings)

        events = []
        for raw in raw_events:
            summary.total_events_received += 1
            try:
                events.append(normalize_event(raw, run_id))
            except EventValidationError as exc:
                self._note_errors(summary, [f"invalid record skipped: {exc}"])
            except Exception as exc:                       # never let one record stop the run
                self._note_errors(summary, [f"unexpected error on record: {exc!r}"])
        events.sort(key=lambda ev: (ev.ts, _natural_sort_key(ev.event_id)))   # same order in every mode

        detector_set = DetectorSet(self.rules, self.blacklist, cfg.max_related_events)
        summary.rules_evaluated = len(detector_set.rules)
        cooldown = CooldownManager(cfg.cooldown_sec)
        max_cooldown_sec = max([cfg.cooldown_sec] + [rule.cooldown_sec or 0 for rule in self.rules])
        heap = AlertMaxHeap()
        by_rule: Counter = Counter()
        by_severity: Counter = Counter()

        for index, event in enumerate(events, 1):
            try:
                hits, checks = detector_set.evaluate(event)
                summary.rule_checks += checks
                summary.events_evaluated += 1
                for hit in hits:
                    cooldown_keys = (
                        tuple(getattr(hit, field_name, None) for field_name in hit.rule.cooldown_key_fields)
                        if hit.rule.cooldown_key_fields
                        else None
                    )
                    if cooldown.check_and_record(
                        hit.rule.rule_id,
                        hit.src_ip,
                        hit.event_time,
                        hit.rule.cooldown_sec,
                        key_values=cooldown_keys,
                    ):
                        heap.push(self._make_alert(hit, run_id))
                        summary.alerts_generated += 1
                        by_rule[hit.rule.rule_id] += 1
                        by_severity[hit.rule.severity.name] += 1
                    else:
                        summary.alerts_suppressed += 1
            except Exception as exc:
                self._note_errors(summary, [f"event {event.event_id}: detection error {exc!r}"])
            if cfg.prune_every > 0 and index % cfg.prune_every == 0:
                detector_set.prune(event.ts)
                cooldown.prune(event.ts, max_cooldown_sec)

        summary.alerts_by_rule = dict(sorted(by_rule.items()))
        summary.alerts_by_severity = dict(by_severity)
        summary.rules_without_eligible_data = detector_set.rules_without_data()
        summary.duration_sec = time.perf_counter() - start_time
        return heap.drain(), summary

    def _make_alert(self, hit: Hit, run_id: Optional[str]) -> Alert:
        rule = hit.rule
        return Alert(
            alert_id=make_alert_id(run_id, rule.rule_id, hit.src_ip, hit.trigger_event_id),
            rule_id=rule.rule_id,
            alert_type=rule.name,
            description=f"{rule.name}: {rule.trigger_text}. Observed: {hit.detail}. Indicates: {rule.indicates}.",
            severity=rule.severity.name,
            priority=rule.priority,
            detected_at=datetime.fromtimestamp(self.clock(), tz=timezone.utc).isoformat(),
            event_time=hit.event_time,
            source_ip=hit.src_ip,
            destination_ip=hit.dst_ip,
            source_port=hit.src_port,
            destination_port=hit.dst_port,
            related_event_ids=list(hit.related_event_ids),
            run_id=run_id,
        )

    # ------------------------------------------------------------ full E3 round-trip
    def run(self, run_id: str) -> DetectionSummary:
        """Fetch unevaluated events from E3, run detection, and persist prioritized alerts."""
        if self.e3 is None:
            raise RuntimeError("E2Engine.run() needs an E3Interface")
        cfg = self.config
        status = self.e3.get_run_status(run_id)
        if cfg.require_completed_run and status != "COMPLETED":
            raise RuntimeError(f"run {run_id} is '{status}', not COMPLETED - E1/E3 have not finished it")

        def pages():
            cursor = None
            while True:
                page = self.e3.fetch_events(run_id, cursor, cfg.page_size)
                yield from page.events
                if page.next_cursor is None:
                    return
                cursor = page.next_cursor

        alerts, summary = self.process_events(pages(), run_id)
        self.pending.extend(alerts)           # heap order = Critical first
        self._flush(summary)
        if summary.alerts_pending == 0:
            try:
                self.e3.mark_run_evaluated(run_id, summary.to_dict())
            except Exception as exc:
                self._note_errors(summary, [f"mark_run_evaluated failed: {exc!r}"])
        return summary

    def flush_pending(self) -> DetectionSummary:
        """Retry sending any alerts left in the pending queue."""
        summary = DetectionSummary()
        self._flush(summary)
        return summary

    def _flush(self, summary: DetectionSummary) -> None:
        size = self.config.send_batch_size
        while self.pending:
            batch = self.pending[:size]
            for attempt in range(1, self.config.max_retries + 1):
                try:
                    res = self.e3.save_alerts([alert.to_dict() for alert in batch])
                    summary.alerts_sent += res.inserted
                    summary.alerts_duplicate_at_e3 += res.duplicates
                    summary.alerts_rejected_at_e3 += res.rejected
                    if res.rejected > 0:
                        self._note_errors(summary, [f"E3 rejected {res.rejected} alert(s) in batch"])
                    del self.pending[:len(batch)]
                    break
                except Exception as exc:
                    self._note_errors(summary, [f"E3 save failed (attempt {attempt}): {exc!r}"])
                    if attempt < self.config.max_retries:
                        self.sleep(self.config.retry_delay_sec)
            else:
                break                          # keep the rest queued; try again on next run()
        summary.alerts_pending = len(self.pending)

    def _note_errors(self, summary: DetectionSummary, messages: List[str]) -> None:
        for msg in messages:
            summary.errors += 1
            if len(summary.error_samples) < self.config.max_error_samples:
                summary.error_samples.append(msg)
