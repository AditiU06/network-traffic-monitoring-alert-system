"""Priority max-heap for alerts (FR-05), implemented as an explicit binary heap.

Order: higher priority first; ties -> earlier event time, then rule id, source IP,
alert id. Tie-breakers are content-based so output order is deterministic across runs.
"""
from __future__ import annotations

from typing import List

from .models import Alert


def _has_higher_priority(first: Alert, second: Alert) -> bool:
    """Return True if ``first`` must be popped before ``second``."""
    if first.priority != second.priority:
        return first.priority > second.priority
    if first.event_time != second.event_time:
        return first.event_time < second.event_time
    return (first.rule_id, first.source_ip or "", first.alert_id) < (
        second.rule_id,
        second.source_ip or "",
        second.alert_id,
    )


class AlertMaxHeap:
    """Binary max-heap ordering alerts by severity priority with deterministic tie-breaking."""

    def __init__(self) -> None:
        self._heap: List[Alert] = []

    def __len__(self) -> int:
        return len(self._heap)

    def peek(self) -> Alert:
        """Return the highest-priority alert without removing it."""
        if not self._heap:
            raise IndexError("peek from empty AlertMaxHeap")
        return self._heap[0]

    def push(self, alert: Alert) -> None:
        """Insert ``alert`` and restore the heap invariant via sift-up."""
        self._heap.append(alert)
        self._sift_up(len(self._heap) - 1)

    def pop(self) -> Alert:
        """Remove and return the highest-priority alert, restoring the heap via sift-down."""
        if not self._heap:
            raise IndexError("pop from empty AlertMaxHeap")
        top_alert = self._heap[0]
        last_alert = self._heap.pop()
        if self._heap:
            self._heap[0] = last_alert
            self._sift_down(0)
        return top_alert

    def drain(self) -> List[Alert]:
        """Pop all alerts in priority order, emptying the heap."""
        ordered: List[Alert] = []
        while self._heap:
            ordered.append(self.pop())
        return ordered

    def _sift_up(self, index: int) -> None:
        heap = self._heap
        current_idx = index
        while current_idx > 0:
            parent_idx = (current_idx - 1) // 2
            if _has_higher_priority(heap[current_idx], heap[parent_idx]):
                heap[current_idx], heap[parent_idx] = heap[parent_idx], heap[current_idx]
                current_idx = parent_idx
            else:
                break

    def _sift_down(self, index: int) -> None:
        heap = self._heap
        size = len(heap)
        current_idx = index
        while True:
            left_idx = 2 * current_idx + 1
            right_idx = 2 * current_idx + 2
            best_idx = current_idx
            if left_idx < size and _has_higher_priority(heap[left_idx], heap[best_idx]):
                best_idx = left_idx
            if right_idx < size and _has_higher_priority(heap[right_idx], heap[best_idx]):
                best_idx = right_idx
            if best_idx == current_idx:
                break
            heap[current_idx], heap[best_idx] = heap[best_idx], heap[current_idx]
            current_idx = best_idx
