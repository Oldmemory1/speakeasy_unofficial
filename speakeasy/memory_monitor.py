"""Resident-memory telemetry and an opt-in memory limit for one emulation.

The emulator creates one :class:`MemoryMonitor` per top-level run queue start.
The monitor samples the resident set size (RSS) of the emulator process in a
daemon thread and never changes emulation semantics by itself: the emulator
owns the ``on_limit`` callback that ends the current run with a
``memory_limit`` error. The monitor only reads ``/proc/self/status`` and the
clock, so it is safe to run next to the Unicorn emulation thread.

The default ``max_rss_mb=0`` means telemetry only. A positive value is an
explicit per-run memory cap: the callback fires on each sample at or above half
of the cap until the emulator stops the run. Repeating the callback re-asserts
the stop request when the run loop was between two native exits, so the
emulator callback must be idempotent. The half-cap stop threshold leaves room
for the last sampling period, the stop propagation and the post-run report so
that the peak RSS stays below the configured value on a process whose baseline
is well below the cap.

The payload of :meth:`MemoryMonitor.telemetry` is JSON-safe and additive to the
report; it has no emulation state.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

#: Sampling period of the RSS sampler, in seconds.
SAMPLE_INTERVAL_SEC = 0.05
#: Fraction of the configured cap at which ``on_limit`` fires.
STOP_FRACTION = 0.5
#: Maximum number of samples retained in one telemetry payload.
MAX_SAMPLES = 20000
#: Lock wait of ``stop()`` for the sampler thread, in seconds.
_JOIN_TIMEOUT_SEC = 5.0


def read_process_rss_kib() -> int | None:
    """Get the resident set size of the current process from ``/proc``.

    Returns:
        The ``VmRSS`` value in KiB, or ``None`` when ``/proc/self/status`` is
        not readable, has no ``VmRSS`` line, or holds a non-integer value.

    Side effects:
        None. The file is only read.
    """

    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


class MemoryLimitExceeded(RuntimeError):
    """A host memory request that the explicit ``limits.max_rss_mb`` cannot admit.

    The emulator raises this from ``mem_map`` before a mapping that would
    break the cap is made. The API dispatch records it as a ``memory_limit``
    run error; it is not a handler failure and never fabricates a success.
    """


def empty_telemetry(max_rss_mb: int = 0) -> dict[str, Any]:
    """Get the telemetry payload of an emulator that has not run yet.

    Args:
        max_rss_mb: Configured memory cap in MiB; 0 disables the limit.

    Returns:
        A JSON-safe payload with the configured cap and an empty sample curve.
    """

    enabled = int(max_rss_mb) > 0
    return {
        "schema_version": 1,
        "enabled": enabled,
        "max_rss_mb": int(max_rss_mb) if enabled else None,
        "stop_threshold_mb": _threshold_mb(int(max_rss_mb)) if enabled else None,
        "sampling_interval_sec": SAMPLE_INTERVAL_SEC,
        "limit_hit": False,
        "termination_reason": None,
        "peak_rss_kib": None,
        "peak_rss_mb": None,
        "peak_growth_kib_per_sec": None,
        "peak_over_limit": False,
        "sample_count": 0,
        "samples": [],
        "rss_reader_errors": 0,
    }


def _threshold_mb(max_rss_mb: int) -> float:
    return round(max_rss_mb * STOP_FRACTION, 3)


def merge_telemetry(
    first: Mapping[str, Any] | None,
    second: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Merge two consecutive monitor payloads of one emulator.

    A run queue can start more than once, for example for child processes.
    The merged payload keeps the maximum peak and growth of both starts, sets
    ``limit_hit`` when either start hit the cap, and appends the second sample
    curve after the end of the first one so that the time axis stays
    monotonic. Sample decimation keeps the payload bounded.

    Args:
        first: Earlier payload, or ``None``.
        second: Later payload, or ``None``.

    Returns:
        A new JSON-safe payload. It is a copy of the non-``None`` input when
        only one is given, and an empty payload when both are ``None``.

    Side effects:
        None. The inputs are only read.
    """

    if not first:
        return dict(second) if second else empty_telemetry()
    if not second:
        return dict(first)

    samples: list[dict[str, Any]] = [
        dict(sample) for sample in (first.get("samples") or [])
    ]
    offset = float(samples[-1]["t_sec"]) if samples else 0.0
    for sample in second.get("samples") or []:
        samples.append(
            {
                "t_sec": round(offset + float(sample.get("t_sec") or 0.0), 3),
                "rss_kib": int(sample.get("rss_kib") or 0),
            }
        )
    if len(samples) > MAX_SAMPLES:
        del samples[1::2]

    peak_values = [
        int(value)
        for value in (first.get("peak_rss_kib"), second.get("peak_rss_kib"))
        if isinstance(value, int) and not isinstance(value, bool)
    ]
    peak = max(peak_values) if peak_values else None
    growth_values = [
        float(value)
        for value in (
            first.get("peak_growth_kib_per_sec"),
            second.get("peak_growth_kib_per_sec"),
        )
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    ]
    max_rss_mb = second.get("max_rss_mb") or first.get("max_rss_mb")
    limit_hit = bool(first.get("limit_hit") or second.get("limit_hit"))
    enabled = bool(first.get("enabled") or second.get("enabled"))
    reader_errors = int(first.get("rss_reader_errors") or 0) + int(
        second.get("rss_reader_errors") or 0
    )

    return {
        "schema_version": 1,
        "enabled": enabled,
        "max_rss_mb": max_rss_mb,
        "stop_threshold_mb": second.get("stop_threshold_mb")
        or first.get("stop_threshold_mb"),
        "sampling_interval_sec": second.get("sampling_interval_sec")
        or first.get("sampling_interval_sec"),
        "limit_hit": limit_hit,
        "termination_reason": "memory_limit" if limit_hit else None,
        "peak_rss_kib": peak,
        "peak_rss_mb": round(peak / 1024, 3) if peak is not None else None,
        "peak_growth_kib_per_sec": max(growth_values) if growth_values else None,
        "peak_over_limit": bool(
            enabled
            and peak is not None
            and isinstance(max_rss_mb, int)
            and peak >= max_rss_mb * 1024
        ),
        "sample_count": len(samples),
        "samples": samples,
        "rss_reader_errors": reader_errors,
    }


class MemoryMonitor:
    """Sample the RSS of the emulator process and enforce an optional cap.

    Args:
        max_rss_mb: Explicit memory cap in MiB. ``0`` keeps telemetry only.
        sample_interval_sec: Sampling period in seconds; must be positive.
        rss_reader: Callable returning the current RSS in KiB, or ``None``.
            Defaults to :func:`read_process_rss_kib`; tests pass a deterministic
            reader.
        clock: Monotonic clock used for sample timestamps.
        on_limit: Callback of the emulator. It is invoked from the sampler
            thread (or synchronously from :meth:`start` when the process
            baseline already reaches the threshold) on every sample whose RSS
            is at or above the stop threshold, until the emulator stops the
            run. Repeating the call re-asserts the stop request if the run
            loop was between two native exits when the first request arrived;
            the callback must therefore be idempotent. The monitor never ends
            emulation itself.

    Raises:
        ValueError: if ``max_rss_mb`` is not a non-negative integer or
            ``sample_interval_sec`` is not positive.
    """

    def __init__(
        self,
        *,
        max_rss_mb: int = 0,
        sample_interval_sec: float = SAMPLE_INTERVAL_SEC,
        rss_reader: Callable[[], int | None] = read_process_rss_kib,
        clock: Callable[[], float] = time.monotonic,
        on_limit: Callable[[], None] | None = None,
    ) -> None:
        if (
            isinstance(max_rss_mb, bool)
            or not isinstance(max_rss_mb, int)
            or max_rss_mb < 0
        ):
            raise ValueError("max_rss_mb must be a non-negative integer of MiB")
        if (
            isinstance(sample_interval_sec, bool)
            or not isinstance(sample_interval_sec, (int, float))
            or sample_interval_sec <= 0
        ):
            raise ValueError("sample_interval_sec must be a positive number")

        self.max_rss_mb = int(max_rss_mb)
        self.sample_interval_sec = float(sample_interval_sec)
        self.stop_threshold_kib = (
            int(self.max_rss_mb * 1024 * STOP_FRACTION)
            if self.max_rss_mb > 0
            else None
        )
        self._rss_reader = rss_reader
        self._clock = clock
        self._on_limit = on_limit

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._started_at = 0.0
        self._samples: list[dict[str, Any]] = []
        self._peak_kib: int | None = None
        self._peak_growth_kib_per_sec: float | None = None
        self._limit_hit = False
        self._errors: list[str] = []

    @property
    def limit_hit(self) -> bool:
        """Get whether the explicit cap fired in this monitor's lifetime."""
        return self._limit_hit

    def note_limit_hit(self) -> None:
        """Record a memory stop that the emulator issued without a threshold sample.

        The memory manager refuses a single mapping that the cap cannot admit
        before any sample can see the RSS grow; the emulator still reports the
        run as ``memory_limit``, so the telemetry must say ``limit_hit`` too.
        Idempotent.
        """
        with self._lock:
            self._limit_hit = True

    def start(self) -> None:
        """Reset the sample series, sample once, and start the sampler thread.

        The first sample is taken synchronously, so a run shorter than one
        sampling period still has a baseline sample. When the process already
        reaches the stop threshold, ``on_limit`` is called before this method
        returns; the emulator then ends the run queue without executing guest
        code. Starting a running monitor is a no-op.
        """

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._samples = []
            self._peak_kib = None
            self._peak_growth_kib_per_sec = None
            self._limit_hit = False
            self._errors = []
            self._stop_event.clear()
            self._started_at = self._clock()

        self._sample()
        thread = threading.Thread(
            target=self._run,
            name="speakeasy-memory-monitor",
            daemon=True,
        )
        with self._lock:
            self._thread = thread
        thread.start()

    def stop(self) -> None:
        """Stop the sampler thread and wait a bounded time for it to exit."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=_JOIN_TIMEOUT_SEC)
            if thread.is_alive():
                with self._lock:
                    self._errors.append("sampler_thread_did_not_stop")

    def telemetry(self) -> dict[str, Any]:
        """Get a JSON-safe snapshot of this monitor's telemetry.

        Returns:
            ``schema_version``, ``enabled``, ``max_rss_mb``,
            ``stop_threshold_mb``, ``sampling_interval_sec``, ``limit_hit``,
            ``termination_reason`` (``memory_limit`` after a hit, else
            ``None``), ``peak_rss_kib``, ``peak_rss_mb``,
            ``peak_growth_kib_per_sec``, ``peak_over_limit``,
            ``sample_count``, ``samples`` (``{"t_sec", "rss_kib"}`` entries in
            sampling order) and ``rss_reader_errors``.

        Side effects:
            None. The internal state is only read.
        """

        with self._lock:
            samples = [dict(sample) for sample in self._samples]
            peak = self._peak_kib
            growth = self._peak_growth_kib_per_sec
            limit_hit = self._limit_hit
            errors = list(self._errors)

        enabled = self.max_rss_mb > 0
        return {
            "schema_version": 1,
            "enabled": enabled,
            "max_rss_mb": self.max_rss_mb if enabled else None,
            "stop_threshold_mb": (
                round(self.stop_threshold_kib / 1024, 3)
                if self.stop_threshold_kib is not None
                else None
            ),
            "sampling_interval_sec": self.sample_interval_sec,
            "limit_hit": limit_hit,
            "termination_reason": "memory_limit" if limit_hit else None,
            "peak_rss_kib": peak,
            "peak_rss_mb": round(peak / 1024, 3) if peak is not None else None,
            "peak_growth_kib_per_sec": growth,
            "peak_over_limit": bool(
                enabled and peak is not None and peak >= self.max_rss_mb * 1024
            ),
            "sample_count": len(samples),
            "samples": samples,
            "rss_reader_errors": len(errors),
        }

    def _run(self) -> None:
        while not self._stop_event.wait(self.sample_interval_sec):
            self._sample()

    def _sample(self) -> None:
        try:
            rss_kib = self._rss_reader()
        except Exception:
            with self._lock:
                self._errors.append("rss_reader_raised")
            return
        if rss_kib is None:
            with self._lock:
                self._errors.append("rss_unavailable")
            return
        rss_kib = int(rss_kib)

        fire = False
        with self._lock:
            now = self._clock() - self._started_at
            previous = self._samples[-1] if self._samples else None
            if previous is not None and now <= previous["t_sec"]:
                now = previous["t_sec"] + 1e-3
            if len(self._samples) >= MAX_SAMPLES:
                del self._samples[1::2]
            self._samples.append({"t_sec": round(now, 3), "rss_kib": rss_kib})
            if self._peak_kib is None or rss_kib > self._peak_kib:
                self._peak_kib = rss_kib
            if previous is not None:
                elapsed = now - previous["t_sec"]
                growth = rss_kib - previous["rss_kib"]
                if elapsed > 0 and growth > 0:
                    rate = growth / elapsed
                    if (
                        self._peak_growth_kib_per_sec is None
                        or rate > self._peak_growth_kib_per_sec
                    ):
                        self._peak_growth_kib_per_sec = round(rate, 3)
            if (
                self.stop_threshold_kib is not None
                and rss_kib >= self.stop_threshold_kib
            ):
                self._limit_hit = True
                fire = True

        if fire and self._on_limit is not None:
            try:
                self._on_limit()
            except Exception:
                with self._lock:
                    self._errors.append("on_limit_raised")


__all__ = [
    "MAX_SAMPLES",
    "MemoryLimitExceeded",
    "MemoryMonitor",
    "SAMPLE_INTERVAL_SEC",
    "STOP_FRACTION",
    "empty_telemetry",
    "merge_telemetry",
    "read_process_rss_kib",
]
