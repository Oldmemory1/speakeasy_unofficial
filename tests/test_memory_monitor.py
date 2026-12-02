"""FX-025: explicit resident-memory telemetry and an opt-in memory limit.

The monitor samples the RSS of the emulator process. With ``limits.max_rss_mb``
at its default 0 it is telemetry only; when the config sets a positive value,
the run ends with a ``memory_limit`` error before the process RSS can exceed
the configured cap. These tests pin the documented interface:

* ``MemoryMonitor`` records peak RSS, the sample curve and the peak growth
  rate, and fires ``on_limit`` at or above half of the configured cap;
* the engine config default disables the limit and keeps every other limit;
* an explicit cap ends the run with ``ErrorType.MEMORY_LIMIT`` without
  changing the default run behaviour, also when one huge ``VirtualAlloc``
  reservation must be refused before it is mapped;
* the telemetry payload is JSON-safe and mergeable across emulation starts.
"""

from __future__ import annotations

import json
import threading
import time

import pytest
from pydantic import ValidationError

from speakeasy import Speakeasy
from speakeasy.config import LimitsConfig, get_default_config_dict
from speakeasy.memory_monitor import (
    MemoryMonitor,
    merge_telemetry,
    read_process_rss_kib,
)


class _SequenceReader:
    """Return RSS values in order, then repeat the last value."""

    def __init__(self, values_kib: list[int]) -> None:
        self._values = list(values_kib)
        self._index = 0
        self._lock = threading.Lock()

    def __call__(self) -> int | None:
        with self._lock:
            if self._index < len(self._values):
                value = self._values[self._index]
                self._index += 1
                return value
            return self._values[-1] if self._values else None


def _wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return False


def test_config_default_disables_the_memory_limit() -> None:
    """The default keeps the limit off and every existing limit untouched."""
    assert LimitsConfig().max_rss_mb == 0
    assert get_default_config_dict()["limits"]["max_rss_mb"] == 0
    with pytest.raises(ValidationError):
        LimitsConfig(max_rss_mb=-1)


@pytest.mark.parametrize("value", [-1, True, 1.5, "4096"])
def test_monitor_rejects_invalid_max_rss_mb(value) -> None:
    with pytest.raises(ValueError):
        MemoryMonitor(max_rss_mb=value)


@pytest.mark.parametrize("interval", [0, -0.1])
def test_monitor_rejects_invalid_sample_interval(interval) -> None:
    with pytest.raises(ValueError):
        MemoryMonitor(max_rss_mb=1024, sample_interval_sec=interval)


def test_disabled_monitor_records_samples_without_a_limit() -> None:
    """max_rss_mb=0 means telemetry only: no callback, no memory_limit."""
    reader = _SequenceReader([100 * 1024, 200 * 1024, 300 * 1024])
    fired: list[float] = []
    monitor = MemoryMonitor(
        max_rss_mb=0,
        sample_interval_sec=0.005,
        rss_reader=reader,
        on_limit=lambda: fired.append(time.monotonic()),
    )
    monitor.start()
    try:
        assert _wait_for(lambda: monitor.telemetry()["sample_count"] >= 3)
    finally:
        monitor.stop()

    telemetry = monitor.telemetry()
    assert fired == []
    assert telemetry["enabled"] is False
    assert telemetry["max_rss_mb"] is None
    assert telemetry["limit_hit"] is False
    assert telemetry["termination_reason"] is None
    assert telemetry["peak_rss_kib"] == 300 * 1024
    assert telemetry["peak_growth_kib_per_sec"] > 0
    assert len(telemetry["samples"]) >= 3
    assert telemetry["sample_count"] == len(telemetry["samples"])
    json.dumps(telemetry)


def test_explicit_limit_fires_at_half_of_the_cap() -> None:
    """A 1024 MiB cap calls the stop callback and reports memory_limit."""
    reader = _SequenceReader([100 * 1024, 600 * 1024, 700 * 1024])
    fired: list[float] = []
    monitor = MemoryMonitor(
        max_rss_mb=1024,
        sample_interval_sec=0.005,
        rss_reader=reader,
        on_limit=lambda: fired.append(time.monotonic()),
    )
    monitor.start()
    try:
        assert _wait_for(lambda: monitor.telemetry()["limit_hit"])
        assert _wait_for(lambda: len(fired) >= 1)
        time.sleep(0.02)
    finally:
        monitor.stop()

    telemetry = monitor.telemetry()
    assert len(fired) >= 1
    assert telemetry["enabled"] is True
    assert telemetry["max_rss_mb"] == 1024
    assert telemetry["stop_threshold_mb"] == 512
    assert telemetry["limit_hit"] is True
    assert telemetry["termination_reason"] == "memory_limit"
    assert telemetry["peak_rss_kib"] <= 1024 * 1024
    assert telemetry["peak_over_limit"] is False


def test_peak_over_limit_is_reported_for_an_impossible_cap() -> None:
    """A cap below the process baseline is recorded, not hidden."""
    monitor = MemoryMonitor(
        max_rss_mb=64,
        sample_interval_sec=0.005,
        rss_reader=_SequenceReader([128 * 1024]),
        on_limit=lambda: None,
    )
    monitor.start()
    try:
        assert _wait_for(lambda: monitor.telemetry()["limit_hit"])
    finally:
        monitor.stop()

    telemetry = monitor.telemetry()
    assert telemetry["limit_hit"] is True
    assert telemetry["peak_over_limit"] is True


def test_merge_telemetry_keeps_the_peak_and_offsets_the_samples() -> None:
    first = {
        "enabled": True,
        "max_rss_mb": 1024,
        "stop_threshold_mb": 512,
        "sampling_interval_sec": 0.05,
        "limit_hit": False,
        "termination_reason": None,
        "peak_rss_kib": 600 * 1024,
        "peak_growth_kib_per_sec": 10.0,
        "peak_over_limit": False,
        "sample_count": 2,
        "samples": [
            {"t_sec": 0.0, "rss_kib": 100 * 1024},
            {"t_sec": 0.1, "rss_kib": 600 * 1024},
        ],
        "rss_reader_errors": 0,
    }
    second = {
        "enabled": True,
        "max_rss_mb": 1024,
        "stop_threshold_mb": 512,
        "sampling_interval_sec": 0.05,
        "limit_hit": True,
        "termination_reason": "memory_limit",
        "peak_rss_kib": 700 * 1024,
        "peak_growth_kib_per_sec": 20.0,
        "peak_over_limit": False,
        "sample_count": 2,
        "samples": [
            {"t_sec": 0.0, "rss_kib": 700 * 1024},
            {"t_sec": 0.1, "rss_kib": 650 * 1024},
        ],
        "rss_reader_errors": 0,
    }

    merged = merge_telemetry(first, second)

    assert merged["peak_rss_kib"] == 700 * 1024
    assert merged["peak_growth_kib_per_sec"] == 20.0
    assert merged["limit_hit"] is True
    assert merged["termination_reason"] == "memory_limit"
    assert [sample["t_sec"] for sample in merged["samples"]] == [0.0, 0.1, 0.1, 0.2]
    json.dumps(merged)


def test_emulator_run_ends_with_memory_limit_error(config) -> None:
    """An explicit cap that the process already exceeds ends the run at once."""
    baseline_mb = max(1, (read_process_rss_kib() or 1) // 1024)
    cap_mb = max(1, baseline_mb - 64)
    config["limits"].update(
        {"per_run_time": 2, "api_calls": 0, "api_loop_calls": 0, "instructions": 0}
    )
    config["limits"]["max_rss_mb"] = cap_mb
    se = Speakeasy(config=config)
    try:
        # mov eax, kernel32!GetTickCount; call eax; jmp back (an endless API loop)
        code = b"\xb8" + b"\0" * 4 + b"\xff\xd0\xeb\xf7"
        base = se.load_shellcode(data=code, arch="x86")
        se.mem_write(base + 1, se.emu.get_proc("kernel32", "GetTickCount").to_bytes(4, "little"))
        se.run_shellcode(base)

        report = se.get_report()
        assert report.runs[0].error is not None
        assert report.runs[0].error.type == "memory_limit"
        telemetry = se.emu.memory_telemetry
        assert telemetry["enabled"] is True
        assert telemetry["max_rss_mb"] == cap_mb
        assert telemetry["limit_hit"] is True
        assert telemetry["termination_reason"] == "memory_limit"
        assert telemetry["samples"]
    finally:
        se.shutdown()


def test_a_huge_virtual_alloc_is_refused_before_it_is_mapped(config) -> None:
    """A 1 GiB VirtualAlloc reservation above the cap ends with memory_limit."""
    config["limits"].update(
        {"per_run_time": 5, "api_calls": 0, "api_loop_calls": 0, "instructions": 0}
    )
    config["limits"]["max_rss_mb"] = 512
    se = Speakeasy(config=config)
    try:
        # VirtualAlloc(NULL, 0x40000000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
        code = (
            b"\x6a\x04"  # push PAGE_READWRITE
            b"\x68\x00\x30\x00\x00"  # push MEM_COMMIT|MEM_RESERVE
            b"\x68\x00\x00\x00\x40"  # push 0x40000000 (1 GiB)
            b"\x6a\x00"  # push NULL
            b"\xb8" + b"\0" * 4 +  # mov eax, VirtualAlloc
            b"\xff\xd0"  # call eax
            b"\xc3"  # ret
        )
        base = se.load_shellcode(data=code, arch="x86")
        se.mem_write(
            base + 15,
            se.emu.get_proc("kernel32", "VirtualAlloc").to_bytes(4, "little"),
        )
        se.run_shellcode(base)

        report = se.get_report()
        assert report.runs[0].error is not None
        assert report.runs[0].error.type == "memory_limit"
        telemetry = se.emu.memory_telemetry
        assert telemetry["enabled"] is True
        assert telemetry["limit_hit"] is True
        assert telemetry["peak_over_limit"] is False
    finally:
        se.shutdown()


def test_the_same_huge_virtual_alloc_runs_with_the_default_limit(config) -> None:
    """With max_rss_mb=0 the same 1 GiB reservation is not refused."""
    config["limits"].update(
        {"per_run_time": 5, "api_calls": 0, "api_loop_calls": 0, "instructions": 0}
    )
    se = Speakeasy(config=config)
    try:
        code = (
            b"\x6a\x04"
            b"\x68\x00\x30\x00\x00"
            b"\x68\x00\x00\x00\x40"
            b"\x6a\x00"
            b"\xb8" + b"\0" * 4 +
            b"\xff\xd0"
            b"\xc3"
        )
        base = se.load_shellcode(data=code, arch="x86")
        se.mem_write(
            base + 15,
            se.emu.get_proc("kernel32", "VirtualAlloc").to_bytes(4, "little"),
        )
        se.run_shellcode(base)

        report = se.get_report()
        assert report.runs[0].error is None
        telemetry = se.emu.memory_telemetry
        assert telemetry["enabled"] is False
        assert telemetry["limit_hit"] is False
    finally:
        se.shutdown()


def test_default_config_run_keeps_its_behaviour_and_telemetry(config) -> None:
    """With the default 0 the limit never fires and the run completes."""
    se = Speakeasy(config=config)
    try:
        base = se.load_shellcode(data=b"\xc3", arch="x86")
        se.run_shellcode(base)

        report = se.get_report()
        assert report.runs[0].error is None
        telemetry = se.emu.memory_telemetry
        assert telemetry["enabled"] is False
        assert telemetry["max_rss_mb"] is None
        assert telemetry["limit_hit"] is False
        assert telemetry["termination_reason"] is None
        assert telemetry["samples"]
        json.dumps(telemetry)
    finally:
        se.shutdown()
