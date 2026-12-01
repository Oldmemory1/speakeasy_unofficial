"""
Reserved import-sentinel fetch dispatch decisions and provenance (FX-009).

Speakeasy allocates guest-visible import dispatch sentinels inside the reserved
range ``[winemu.EMU_RESERVED, winemu.EMU_RESERVED_END)`` and keys each one to
``import_table[sentinel] = (module, function)``. A guest fetch of a sentinel
address is intercepted and dispatched to that import's implementation.

This module owns the *decision* for a fetch address in that range:

* an address that exactly matches an ``import_table`` sentinel is dispatchable;
* any other address in the range is not a dispatch address, even when it
  overlaps a registered sentinel's pointer-sized slot (a guest can adjust a
  sentinel pointer by guest-side arithmetic; only the exact sentinel is the
  engine's dispatch contract);
* addresses outside the range have no sentinel-dispatch meaning.

It also builds a JSON-safe provenance record for the reserved-range fetch
errors, so a controlled ``invalid_fetch`` shows whether the address matched an
import sentinel, which slot it overlapped and how large the table was.

The module has no emulator dependency: callers pass the table and the reserved
range.  Every function is pure, returns a value for valid input, and returns a
non-dispatch / ``None`` result for unknown input instead of raising.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

RESERVED_FETCH_OBSERVATION_KIND = "import_dispatch_diagnostic"
RESERVED_FETCH_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class ReservedFetchResolution:
    """
    Decision for one fetch address against the import dispatch table.

    Attributes:
        address: The queried address, or ``None`` when the input was not an int.
        in_reserved_range: True when ``address`` lies in the reserved sentinel
            range supplied by the caller.
        sentinel: The exact ``import_table`` sentinel at ``address``, else
            ``None``.
        module: Module name keyed to ``sentinel``, else ``None``.
        function: Function name keyed to ``sentinel``, else ``None``.
        offset: ``address - sentinel`` for a dispatch address, else ``None``.
        overlapping_sentinel: A registered sentinel whose pointer-sized slot
            ``[sentinel, sentinel + pointer_size)`` contains ``address`` when
            the address is not an exact sentinel; diagnostic only.
        overlap_offset: ``address - overlapping_sentinel`` when an overlap was
            found, else ``None``.
    """

    address: int | None
    in_reserved_range: bool
    sentinel: int | None = None
    module: str | None = None
    function: str | None = None
    offset: int | None = None
    overlapping_sentinel: int | None = None
    overlap_offset: int | None = None

    @property
    def dispatches(self) -> bool:
        """True when the address is an exact import dispatch sentinel."""
        return self.sentinel is not None

    @property
    def overlaps_sentinel_slot(self) -> bool:
        """True when a non-dispatch address lies inside a sentinel's pointer slot."""
        return self.overlapping_sentinel is not None


def _valid_int(value: Any) -> bool:
    """Return True for an integer address/size input (bools are not addresses)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _entry_parts(entry: Any) -> tuple[str | None, str | None]:
    """Return the ``(module, function)`` names of an import table entry."""
    if isinstance(entry, (tuple, list)) and len(entry) == 2:
        module, function = entry
        if isinstance(module, str) and isinstance(function, str):
            return module, function
    return None, None


def _overlapping_sentinel(
    address: int,
    import_table: Mapping[int, Any],
    pointer_size: int,
) -> int | None:
    """Return the smallest registered sentinel whose pointer slot holds address."""
    overlaps = [
        sentinel
        for sentinel in import_table
        if _valid_int(sentinel) and sentinel <= address < sentinel + pointer_size
    ]
    return min(overlaps) if overlaps else None


def _nearest_sentinel(
    address: int,
    import_table: Mapping[int, Any],
    *,
    below: bool,
) -> int | None:
    """Return the nearest registered sentinel below or above address."""
    candidates = [
        sentinel
        for sentinel in import_table
        if _valid_int(sentinel) and (sentinel < address if below else sentinel > address)
    ]
    if not candidates:
        return None
    return max(candidates) if below else min(candidates)


def resolve_reserved_fetch(
    address: Any,
    import_table: Mapping[int, Any],
    reserved_start: Any,
    reserved_end: Any,
    pointer_size: Any,
) -> ReservedFetchResolution:
    """
    Decide how a fetch address relates to the reserved import sentinels.

    Args:
        address: Guest fetch address.
        import_table: Mapping of dispatch sentinel address to ``(module, function)``.
        reserved_start: Start of the reserved sentinel range
            (``winemu.EMU_RESERVED``); expected page aligned.
        reserved_end: Exclusive end of the reserved sentinel range
            (``winemu.EMU_RESERVED_END``).
        pointer_size: Emulated pointer size in bytes (4 for x86, 8 for AMD64).

    Returns:
        A :class:`ReservedFetchResolution`.  Only an exact ``import_table``
        sentinel is dispatchable; an address inside the range without an exact
        entry reports the containing pointer slot (if any) but never
        dispatches.  Unknown or invalid input returns a non-dispatch resolution
        with ``in_reserved_range=False`` and never raises.

    Applicable architecture: x86 and AMD64 (driven by ``pointer_size`` and the
    caller-supplied range).
    """
    if not _valid_int(address) or not _valid_int(reserved_start) or not _valid_int(reserved_end):
        return ReservedFetchResolution(address=None, in_reserved_range=False)
    if not _valid_int(pointer_size) or pointer_size <= 0 or reserved_end <= reserved_start:
        return ReservedFetchResolution(address=address, in_reserved_range=False)
    if not isinstance(import_table, Mapping):
        return ReservedFetchResolution(address=address, in_reserved_range=False)
    if not reserved_start <= address < reserved_end:
        return ReservedFetchResolution(address=address, in_reserved_range=False)

    entry = import_table.get(address)
    if entry is not None:
        module, function = _entry_parts(entry)
        if module is not None and function is not None:
            return ReservedFetchResolution(
                address=address,
                in_reserved_range=True,
                sentinel=address,
                module=module,
                function=function,
                offset=0,
            )

    overlap = _overlapping_sentinel(address, import_table, pointer_size)
    return ReservedFetchResolution(
        address=address,
        in_reserved_range=True,
        overlapping_sentinel=overlap,
        overlap_offset=None if overlap is None else address - overlap,
    )


def _sentinel_summary(address: int | None, import_table: Mapping[int, Any]) -> dict[str, Any] | None:
    """Return a JSON-safe summary of one import table entry, or None."""
    if address is None:
        return None
    module, function = _entry_parts(import_table.get(address))
    return {"address": hex(address), "module": module, "function": function}


def sentinel_fetch_observation(
    address: Any,
    import_table: Mapping[int, Any],
    reserved_start: Any,
    reserved_end: Any,
    pointer_size: Any,
) -> dict[str, Any] | None:
    """
    Build the import-dispatch provenance record for a reserved-range fetch.

    Returns:
        A JSON-safe ``dict`` for an address inside the reserved range, else
        ``None``.  The record never changes dispatch or memory state; it only
        reports the table lookup decision, the overlapping slot, the nearest
        registered sentinels and the table size.  Invalid input returns
        ``None`` and never raises.
    """
    resolution = resolve_reserved_fetch(address, import_table, reserved_start, reserved_end, pointer_size)
    if not resolution.in_reserved_range or resolution.address is None:
        return None

    nearest_before = _nearest_sentinel(resolution.address, import_table, below=True)
    nearest_after = _nearest_sentinel(resolution.address, import_table, below=False)
    return {
        "kind": RESERVED_FETCH_OBSERVATION_KIND,
        "schema_version": RESERVED_FETCH_SCHEMA_VERSION,
        "address": hex(resolution.address),
        "in_reserved_range": True,
        "reserved_range": {"start": hex(reserved_start), "end": hex(reserved_end)},
        "import_table_size": len(import_table),
        "exact_match": resolution.dispatches,
        "sentinel": None if resolution.sentinel is None else hex(resolution.sentinel),
        "module": resolution.module,
        "function": resolution.function,
        "offset": resolution.offset,
        "overlapping_sentinel": (
            None if resolution.overlapping_sentinel is None else hex(resolution.overlapping_sentinel)
        ),
        "overlap_offset": resolution.overlap_offset,
        "nearest_before": _sentinel_summary(nearest_before, import_table),
        "nearest_after": _sentinel_summary(nearest_after, import_table),
        "dispatchable": resolution.dispatches,
    }


__all__ = [
    "RESERVED_FETCH_OBSERVATION_KIND",
    "RESERVED_FETCH_SCHEMA_VERSION",
    "ReservedFetchResolution",
    "resolve_reserved_fetch",
    "sentinel_fetch_observation",
]
