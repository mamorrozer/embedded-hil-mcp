"""FreeRTOS stack watermark, CPU usage, and lock-contention analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_HEADER_UPTIME_RE = re.compile(r"FreeRTOS\s+monitor\s+@\s+(\d+)\s*s", re.IGNORECASE)
_HEAP_RE = re.compile(r"heap:\s*free=(\d+)\s+min_ever=(\d+)", re.IGNORECASE)
_TASK_ROW_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)\s+"
    r"(?P<prio>\d+)\s+"
    r"(?P<state>RUN|RDY|BLK|SUS|DEL|\?\?\?)\s+"
    r"(?P<stack_free>\d+)\s+"
    r"(?P<cpu>\d+)"
    r"(?:\s+(?P<flags>.*))?$"
)


@dataclass(frozen=True)
class FreeRTOSTaskSample:
    name: str
    prio_cur: int
    state: str
    stack_free_words: int
    runtime_pct: int = 0
    prio_base: int | None = None
    flags: tuple[str, ...] = ()
    stack_total_words: int | None = None


@dataclass(frozen=True)
class FreeRTOSSnapshot:
    uptime_sec: int | None
    heap_free: int | None
    heap_min_ever: int | None
    tasks: tuple[FreeRTOSTaskSample, ...]


def parse_monitor_log(raw_log: str) -> FreeRTOSSnapshot:
    """Parse stdout output produced by stack_monitor.c."""
    uptime: int | None = None
    heap_free: int | None = None
    heap_min: int | None = None
    tasks: list[FreeRTOSTaskSample] = []

    for raw_line in raw_log.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_up = _HEADER_UPTIME_RE.search(line)
        if m_up:
            uptime = int(m_up.group(1))
            continue
        m_heap = _HEAP_RE.search(line)
        if m_heap:
            heap_free = int(m_heap.group(1))
            heap_min = int(m_heap.group(2))
            continue
        m_row = _TASK_ROW_RE.match(line)
        if m_row:
            raw_flags = (m_row.group("flags") or "").strip()
            flags = tuple(raw_flags.split()) if raw_flags else ()
            tasks.append(
                FreeRTOSTaskSample(
                    name=m_row.group("name"),
                    prio_cur=int(m_row.group("prio")),
                    state=m_row.group("state"),
                    stack_free_words=int(m_row.group("stack_free")),
                    runtime_pct=int(m_row.group("cpu")),
                    flags=flags,
                )
            )

    return FreeRTOSSnapshot(
        uptime_sec=uptime,
        heap_free=heap_free,
        heap_min_ever=heap_min,
        tasks=tuple(tasks),
    )


def analyze_freertos_snapshot(
    snapshot: FreeRTOSSnapshot,
    *,
    word_size_bytes: int = 4,
    warn_words: int = 64,
    critical_words: int = 32,
    stack_totals_words: dict[str, int] | None = None,
) -> dict[str, Any]:
    totals = stack_totals_words or {}
    analyzed_tasks: list[dict[str, Any]] = []
    warnings: list[str] = []
    critical_tasks: list[str] = []
    prio_inherit_tasks: list[str] = []
    idle_pct: int | None = None

    for t in snapshot.tasks:
        free_bytes = t.stack_free_words * word_size_bytes
        total_words = t.stack_total_words or totals.get(t.name)
        free_pct: float | None = None
        if total_words and total_words > 0:
            free_pct = round((t.stack_free_words / total_words) * 100.0, 1)

        severity = "OK"
        if t.stack_free_words < critical_words or (free_pct is not None and free_pct < 10.0):
            severity = "CRITICAL"
            critical_tasks.append(t.name)
        elif (
            t.stack_free_words < warn_words
            or (free_pct is not None and free_pct < 20.0)
            or "STACK-LOW" in t.flags
        ):
            severity = "WARN"
            warnings.append(f"Task {t.name!r} stack watermark low: {t.stack_free_words} words ({free_bytes} B).")

        prio_inherited = "PRIO-INH" in t.flags or (t.prio_base is not None and t.prio_cur > t.prio_base)
        if prio_inherited:
            prio_inherit_tasks.append(t.name)

        if t.name.upper() == "IDLE":
            idle_pct = t.runtime_pct

        entry: dict[str, Any] = {
            "name": t.name,
            "priority": t.prio_cur,
            "state": t.state,
            "stack_free_words": t.stack_free_words,
            "stack_free_bytes": free_bytes,
            "stack_total_words": total_words,
            "stack_free_pct": free_pct,
            "cpu_pct": t.runtime_pct,
            "severity": severity,
            "priority_inherited": prio_inherited,
            "flags": list(t.flags),
        }
        analyzed_tasks.append(entry)

    if critical_tasks:
        warnings.insert(0, f"CRITICAL stack watermark on tasks: {', '.join(critical_tasks)}.")
    if prio_inherit_tasks:
        warnings.append(
            f"Priority inheritance active on {', '.join(prio_inherit_tasks)} — mutex contention detected."
        )
    if idle_pct is not None and idle_pct < 10:
        warnings.append(f"IDLE CPU is only {idle_pct}%, indicating possible CPU starvation.")
    if snapshot.heap_free is not None and snapshot.heap_free < 2048:
        warnings.append(f"FreeRTOS heap_free is low ({snapshot.heap_free} bytes).")

    return {
        "uptime_sec": snapshot.uptime_sec,
        "word_size_bytes": word_size_bytes,
        "task_count": len(analyzed_tasks),
        "heap": {
            "free_bytes": snapshot.heap_free,
            "min_ever_bytes": snapshot.heap_min_ever,
        },
        "tasks": analyzed_tasks,
        "warnings": warnings,
        "note": (
            "FreeRTOS uxTaskGetSystemState reports remaining high-water mark in StackType_t words "
            "(not total stack size) unless stack_totals_words is supplied."
        ),
    }
