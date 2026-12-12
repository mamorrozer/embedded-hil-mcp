"""FreeRTOS stack watermark and lock-contention analyzer tests."""

from __future__ import annotations

from pathlib import Path

from embedded_hil_mcp.diagnostics import analyze_freertos_snapshot, parse_monitor_log

LOG_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "dumps" / "freertos_monitor_log.txt"


def test_parse_and_analyze_freertos_monitor_log() -> None:
    raw = LOG_PATH.read_text(encoding="utf-8")
    snap = parse_monitor_log(raw)
    assert snap.uptime_sec == 12
    assert snap.heap_free == 8320
    assert snap.heap_min_ever == 6144
    assert len(snap.tasks) == 5

    res = analyze_freertos_snapshot(
        snap,
        stack_totals_words={"telemetry": 512, "counter": 256},
    )
    by_name = {t["name"]: t for t in res["tasks"]}
    assert by_name["telemetry"]["stack_free_words"] == 42
    assert by_name["telemetry"]["stack_free_bytes"] == 168
    assert by_name["telemetry"]["severity"] == "CRITICAL"
    assert by_name["telemetry"]["stack_free_pct"] == 8.2
    assert by_name["sensor_bus"]["priority_inherited"] is True
    assert any("mutex contention" in w for w in res["warnings"])
