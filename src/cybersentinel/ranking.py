"""Deduplication and top-k ranking for collected events and alerts.

Added 2026-12-09 with AI assistance (Claude Code); see CHANGES / README
"AI-assisted changes". Pure functions, no I/O, so they are easy to unit test.
"""

from __future__ import annotations

import hashlib
import heapq
import re
from collections.abc import Iterable, Mapping
from typing import Any

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

_WHITESPACE = re.compile(r"\s+")


def fingerprint(source: str, query: str, raw_text: str) -> str:
    """Return a stable SHA-256 fingerprint for an event.

    Source and query are case-folded and stripped; raw_text has runs of
    whitespace collapsed so the same leaked snippet re-indented or with a
    trailing newline is treated as the same event. Case inside raw_text is
    kept because secrets are case-sensitive.

    Complexity: O(L) where L is the total length of the three strings.
    """
    normalized = "\x1f".join(
        (
            (source or "").strip().lower(),
            (query or "").strip().lower(),
            _WHITESPACE.sub(" ", raw_text or "").strip(),
        )
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def dedupe_events(events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Drop duplicate events, keeping the first occurrence of each fingerprint.

    Each returned event is a shallow copy with two extra keys:
    ``fingerprint`` and ``duplicate_count`` (how many times it appeared in the
    input, >= 1). Input order of first occurrences is preserved.

    Complexity: O(n * L) time for n events of average length L (one hash per
    event, O(1) average dict lookup), O(u) extra space for u unique events.
    """
    unique: dict[str, dict[str, Any]] = {}
    for event in events:
        fp = fingerprint(
            str(event.get("source") or ""),
            str(event.get("query") or ""),
            str(event.get("raw_text") or ""),
        )
        if fp in unique:
            unique[fp]["duplicate_count"] += 1
            continue
        copy = dict(event)
        copy["fingerprint"] = fp
        copy["duplicate_count"] = 1
        unique[fp] = copy
    return list(unique.values())


def alert_score(alert: Mapping[str, Any]) -> tuple[int, int, str]:
    """Sort key for an alert: higher is more urgent.

    Order: severity rank, then how often it was seen (``seen_count``), then the
    most recent ``created_at`` (ISO-8601 strings compare correctly as text).
    Unknown severities rank 0, so they never beat a valid severity.
    """
    severity = str(alert.get("severity", "")).strip().upper()
    try:
        seen = int(alert.get("seen_count", 1) or 1)
    except (TypeError, ValueError):
        seen = 1
    return (SEVERITY_RANK.get(severity, 0), seen, str(alert.get("created_at", "")))


def top_k_alerts(alerts: Iterable[Mapping[str, Any]], k: int) -> list[Mapping[str, Any]]:
    """Return the k most urgent alerts, most urgent first.

    Uses a bounded min-heap of size k: each of the n alerts is pushed once and
    the heap never grows beyond k, so time is O(n log k) and extra space is
    O(k). This beats sorting everything (O(n log n)) when k << n and works on
    a stream without loading all alerts into memory.

    Ties on score are broken by input order (earlier wins), which makes the
    result deterministic. ``k <= 0`` or an empty input returns ``[]``; if
    ``k >= n`` all alerts are returned sorted.
    """
    if k <= 0:
        return []

    # Heap entries: (score, -index, alert). The min-heap root is the *least*
    # urgent kept alert; -index makes the later of two equal scores "smaller",
    # so it is evicted first and earlier inputs win ties.
    heap: list[tuple[tuple[int, int, str], int, Mapping[str, Any]]] = []
    for index, alert in enumerate(alerts):
        entry = (alert_score(alert), -index, alert)
        if len(heap) < k:
            heapq.heappush(heap, entry)
        elif entry[:2] > heap[0][:2]:
            heapq.heapreplace(heap, entry)

    # Final sort of at most k items: O(k log k), dominated by O(n log k).
    heap.sort(key=lambda item: item[:2], reverse=True)
    return [alert for _, _, alert in heap]
