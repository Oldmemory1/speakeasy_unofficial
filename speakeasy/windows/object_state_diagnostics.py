"""
Read-only COM / synchronization / SEH / GUI object-state diagnostics (FX-008).

FX-008 covers four low-confidence samples whose reports do not show the object
state that explains the terminal state: an ``IMalloc`` interface returned by
``shell32.SHGetMalloc``, a CRITICAL_SECTION owned by another thread, a
``user32.UpdateWindow`` call without a usable window class, and the
``TEB.ExceptionList`` chain that f6500417's guest unwinder walks.  This module
adds *evidence*, never behaviour.

Observation contract
--------------------
* Every ``*_observation`` helper returns a JSON-safe ``dict`` with
  ``kind="object_state_diagnostic"`` and ``schema_version=OBJECT_STATE_SCHEMA_VERSION``.
* ``attach_observation`` stores the dict under ``OBSERVATION_KEY`` in the
  existing ``ctx["_api_observation"]`` channel (reported as
  ``ApiEvent.observation`` and, for a handler that raises, merged into
  ``ErrorInfo.diagnostics["api_observation"]`` by the emulator).  It never
  raises, even when the payload is not JSON-serializable.
* All guest reads are bounded and best effort: unreadable state is reported as
  ``available=False`` / ``readable=False`` / ``stop_reason="unmapped"`` instead
  of propagating into a handler.
* No guest memory writes, no permission changes, no exception-dispatch changes,
  no handler return-value changes, no address/SHA/sample/family special cases,
  no configuration switches and no environment variables.

Applicable architecture: pointer-size driven x86/AMD64.  COM slot offsets are
passed by the caller (the IMalloc ``Release``/``Free`` offsets are
``2*ptr_size``/``5*ptr_size``); the TEB exception-list record layout is two
pointer-sized words (``Next``, ``Handler``) on both architectures.

Explicit API (used by ``shell32``, ``kernel32``, ``user32`` and the FX-008
tests):

``hex_value``, ``attach_observation``, ``shgetmalloc_observation``,
``critical_section_observation``, ``teb_exception_list_observation`` and
``window_object_observation``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping
from typing import Any

logger = logging.getLogger(__name__)

OBJECT_STATE_SCHEMA_VERSION = 1
OBSERVATION_KIND = "object_state_diagnostic"
OBSERVATION_KEY = "object_state"

MAX_EXCEPTION_RECORDS = 8
OBJECT_STATE_MAX_TEXT_CHARS = 128
MAX_MAPS = 65536

# Speakeasy writes the documented initialized-and-unlocked CRITICAL_SECTION
# marker (LockCount == -1) in InitializeCriticalSection*.  A zeroed block is an
# uninitialized CRITICAL_SECTION, not the unlocked marker.
UNLOCKED_LOCK_COUNT = -1

_EXCEPTION_LIST_TERMINATORS = frozenset({0xFFFFFFFF, 0})


def hex_value(value: Any) -> str | None:
    """Render an integer (including bool) as a hex string, else ``None``."""
    if isinstance(value, bool):
        return f"0x{int(value):x}"
    if isinstance(value, int):
        return f"0x{value:x}"
    return None


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _bounded_text(value: Any, limit: int = OBJECT_STATE_MAX_TEXT_CHARS) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    try:
        text = str(value).replace("\x00", "")
        text = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
    except Exception:
        return None
    return text[:limit]


def _safe_ptr_size(emu: Any) -> int:
    getter = getattr(emu, "get_ptr_size", None)
    if not callable(getter):
        return 0
    try:
        return int(getter())
    except Exception:
        return 0


def _mapping_info(emu: Any, address: Any) -> dict[str, Any]:
    """Describe the mapped allocation that contains ``address`` (read-only)."""
    info: dict[str, Any] = {"address": hex_value(address), "mapped": None}
    if not isinstance(address, int) or address <= 0:
        info["mapped"] = False
        return info
    getter = getattr(emu, "get_mem_maps", None)
    if not callable(getter):
        return info
    try:
        mappings = list(getter())
    except Exception:
        logger.debug("object-state diagnostic: memory maps unavailable", exc_info=True)
        return info
    for mapping in mappings[:MAX_MAPS]:
        base = getattr(mapping, "base", None)
        size = getattr(mapping, "size", None)
        if not isinstance(base, int) or not isinstance(size, int):
            continue
        if base <= address < base + size:
            info.update(
                {
                    "mapped": True,
                    "base": hex_value(base),
                    "size": hex_value(size),
                    "tag": _bounded_text(getattr(mapping, "tag", None)),
                }
            )
            return info
    info["mapped"] = False
    return info


def _read_pointer(emu: Any, address: Any) -> dict[str, Any]:
    """Read one pointer-sized word; return an explicit unavailable view on failure."""
    ptr_size = _safe_ptr_size(emu)
    view: dict[str, Any] = {"available": False, "value": None, "error": None}
    if ptr_size <= 0:
        view["error"] = "unknown_pointer_size"
        return view
    if not isinstance(address, int) or address <= 0:
        view["error"] = "invalid_address"
        return view
    try:
        raw = emu.mem_read(address, ptr_size)
    except Exception as exc:
        view["error"] = type(exc).__name__
        return view
    view["available"] = True
    view["value"] = int.from_bytes(raw, "little")
    return view


def _slot_view(emu: Any, address: Any) -> dict[str, Any]:
    """Read one vtable slot as a JSON-safe view (hex value, availability, error)."""
    read = _read_pointer(emu, address)
    return {
        "available": read["available"],
        "value": hex_value(read["value"]),
        "error": read["error"],
    }


def _state_snapshot(state: Any) -> dict[str, Any] | None:
    """Copy one parsed CRITICAL_SECTION state into a JSON-safe dict."""
    if not isinstance(state, Mapping):
        return None
    return {
        "debug_info": _int_value(state.get("debug_info")),
        "lock_count": _int_value(state.get("lock_count")),
        "recursion_count": _int_value(state.get("recursion_count")),
        "owning_thread": _int_value(state.get("owning_thread")),
        "lock_semaphore": _int_value(state.get("lock_semaphore")),
        "spin_count": _int_value(state.get("spin_count")),
    }


def _classify_critical_section(
    state: Mapping[str, Any] | None, requesting_thread_id: int | None
) -> dict[str, Any]:
    if not isinstance(state, Mapping):
        return {
            "readable": False,
            "initialized": None,
            "all_zero": None,
            "owner_matches_requester": None,
            "lock_count": None,
            "recursion_count": None,
            "owning_thread": None,
        }
    lock_count = _int_value(state.get("lock_count"))
    recursion_count = _int_value(state.get("recursion_count"))
    owning_thread = _int_value(state.get("owning_thread"))
    values = (
        _int_value(state.get("debug_info")),
        lock_count,
        recursion_count,
        owning_thread,
        _int_value(state.get("lock_semaphore")),
        _int_value(state.get("spin_count")),
    )
    all_zero = all(value == 0 for value in values)
    initialized = bool(
        lock_count == UNLOCKED_LOCK_COUNT
        or (owning_thread or 0) != 0
        or (recursion_count or 0) != 0
    )
    return {
        "readable": True,
        "initialized": initialized,
        "all_zero": all_zero,
        "owner_matches_requester": (
            owning_thread == requesting_thread_id
            if owning_thread is not None and requesting_thread_id is not None
            else None
        ),
        "lock_count": lock_count,
        "recursion_count": recursion_count,
        "owning_thread": owning_thread,
    }


def _critical_section_contention(
    state: Mapping[str, Any] | None, classification: Mapping[str, Any]
) -> str:
    if not isinstance(state, Mapping) or not classification.get("readable"):
        return "unreadable"
    if classification.get("all_zero"):
        return "uninitialized"
    if classification.get("owner_matches_requester"):
        return "none"
    owning_thread = classification.get("owning_thread")
    if owning_thread in (0, None):
        if classification.get("lock_count") == UNLOCKED_LOCK_COUNT:
            return "unlocked"
        return "uninitialized"
    return "owned_by_other_thread"


def shgetmalloc_observation(
    emu: Any,
    *,
    pp_malloc: Any,
    interface_pointer: Any,
    interface_address: Any,
    vtable: Mapping[str, Any] | None,
    ptr_size: int,
) -> dict[str, Any]:
    """
    Describe the IMalloc interface that ``shell32.SHGetMalloc`` returned.

    Args:
        emu: User-mode emulator; guest memory is read only.
        pp_malloc: ``ppMalloc`` argument, or 0/None when the handler wrote nothing.
        interface_pointer: Pointer the handler wrote to ``*ppMalloc`` (``pv``).
        interface_address: Mapped IMalloc base that ``pv`` points at.
        vtable: Slot descriptions from ``COM.describe_interface_slots`` keyed by
            method name; ``Release``/``Free`` entries carry ``offset_value``.
        ptr_size: Guest pointer size (4 or 8).

    Returns:
        JSON-safe observation with the written pointers, the vtable slots and
        the guest dereference chain ``[ppMalloc] -> vtable -> slot``.
    """
    vtable = dict(vtable or {})
    release_offset = _int_value(vtable.get("Release", {}).get("offset_value"))
    free_offset = _int_value(vtable.get("Free", {}).get("offset_value"))
    if release_offset is None:
        release_offset = 2 * ptr_size
    if free_offset is None:
        free_offset = 5 * ptr_size

    guest: dict[str, Any] = {
        "interface_pointer": {
            "value": (
                hex_value(interface_pointer)
                if isinstance(interface_pointer, int) and interface_pointer
                else None
            ),
            "mapping": _mapping_info(emu, interface_pointer),
        },
        "vtable_pointer": {"available": False, "value": None, "error": "invalid_address", "mapping": {"mapped": False}},
        "release_target": {"address": None, "slot": {"available": False, "value": None, "error": "invalid_address"}},
        "free_target": {"address": None, "slot": {"available": False, "value": None, "error": "invalid_address"}},
    }
    if isinstance(interface_pointer, int) and interface_pointer > 0:
        first_word = _read_pointer(emu, interface_pointer)
        guest["vtable_pointer"] = {
            "available": first_word["available"],
            "value": hex_value(first_word["value"]),
            "error": first_word["error"],
            "mapping": _mapping_info(emu, interface_pointer),
        }
        if first_word["available"]:
            release_address = first_word["value"] + release_offset
            free_address = first_word["value"] + free_offset
            guest["release_target"] = {
                "address": hex_value(release_address),
                "slot": _slot_view(emu, release_address),
                "mapping": _mapping_info(emu, release_address),
            }
            guest["free_target"] = {
                "address": hex_value(free_address),
                "slot": _slot_view(emu, free_address),
                "mapping": _mapping_info(emu, free_address),
            }

    return {
        "kind": OBSERVATION_KIND,
        "schema_version": OBJECT_STATE_SCHEMA_VERSION,
        "diagnostic": "shgetmalloc",
        "api": "shell32.SHGetMalloc",
        "pointer_size": ptr_size,
        "pp_malloc": {
            "value": hex_value(pp_malloc) if isinstance(pp_malloc, int) and pp_malloc else None,
            "mapping": _mapping_info(emu, pp_malloc),
        },
        "interface": {
            "name": "IMalloc",
            "base": hex_value(interface_address) if isinstance(interface_address, int) and interface_address else None,
            "allocation": _mapping_info(emu, interface_address),
            "vtable": vtable,
            "guest_dereference": guest,
        },
        "writes": {
            "pp_malloc": bool(isinstance(pp_malloc, int) and pp_malloc),
            "interface_pointer": (
                hex_value(interface_pointer)
                if isinstance(interface_pointer, int) and interface_pointer
                else None
            ),
        },
    }


def critical_section_observation(
    emu: Any,
    *,
    address: Any,
    before_state: Mapping[str, Any] | None,
    after_state: Mapping[str, Any] | None,
    requesting_thread_id: int | None,
    outcome: str,
    api_name: str = "kernel32.EnterCriticalSection",
) -> dict[str, Any]:
    """
    Describe one CRITICAL_SECTION transition (read-only).

    Args:
        emu: User-mode emulator; used for the mapping view only.
        address: ``lpCriticalSection`` argument.
        before_state: Parsed state before the handler's branch, or None.
        after_state: Parsed state after a successful guest write, or None.
        requesting_thread_id: Current thread id at the call.
        outcome: Descriptive tag from the handler branch, one of
            ``acquired``, ``reentrant``, ``cross_thread_blocked`` or
            ``unreadable``.  It never changes the branch itself.
        api_name: Report API name.

    Returns:
        JSON-safe observation with before/after snapshots, the pre-state
        classification and the contention class.
    """
    classification = _classify_critical_section(before_state, requesting_thread_id)
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": OBJECT_STATE_SCHEMA_VERSION,
        "diagnostic": "critical_section",
        "api": api_name,
        "address": hex_value(address),
        "address_mapping": _mapping_info(emu, address),
        "requesting_thread_id": requesting_thread_id,
        "outcome": outcome,
        "before": _state_snapshot(before_state),
        "after": _state_snapshot(after_state),
        "classification": classification,
        "contention": _critical_section_contention(before_state, classification),
    }


def teb_exception_list_observation(emu: Any, max_records: int = MAX_EXCEPTION_RECORDS) -> dict[str, Any]:
    """
    Snapshot ``TEB.ExceptionList`` and a bounded read-only chain walk.

    The walk stops at the Windows terminator (``0xFFFFFFFF`` or ``0``), at a
    cycle, at an unreadable record, or after ``max_records`` records.  The
    record layout is two pointer-sized words: ``Next`` then ``Handler``.

    Returns:
        JSON-safe observation; ``available=False`` with a ``stop_reason`` when
        the current thread, TEB or list head cannot be read.
    """
    result: dict[str, Any] = {
        "kind": OBSERVATION_KIND,
        "schema_version": OBJECT_STATE_SCHEMA_VERSION,
        "diagnostic": "exception_list",
        "thread_id": None,
        "teb_address": None,
        "exception_list_head": None,
        "records": [],
        "stop_reason": None,
        "max_records": max_records,
        "available": False,
    }
    getter = getattr(emu, "get_current_thread", None)
    thread = getter() if callable(getter) else None
    if thread is None:
        result["stop_reason"] = "no_thread"
        return result
    result["thread_id"] = _int_value(getattr(thread, "tid", None))
    get_teb = getattr(thread, "get_teb", None)
    if not callable(get_teb):
        result["stop_reason"] = "no_teb"
        return result
    try:
        teb = get_teb()
        head = int(teb.object.NtTib.ExceptionList)
    except Exception as exc:
        result["stop_reason"] = "no_teb"
        result["error"] = type(exc).__name__
        return result

    result["available"] = True
    result["teb_address"] = hex_value(getattr(teb, "address", None))
    result["exception_list_head"] = hex_value(head)
    if head in _EXCEPTION_LIST_TERMINATORS:
        result["stop_reason"] = "terminator"
        return result

    ptr_size = _safe_ptr_size(emu)
    if ptr_size <= 0:
        result["stop_reason"] = "unknown_pointer_size"
        return result

    seen: set[int] = set()
    address = head
    for _ in range(max(0, int(max_records))):
        if address in seen:
            result["stop_reason"] = "cycle"
            return result
        if address in _EXCEPTION_LIST_TERMINATORS:
            result["stop_reason"] = "terminator"
            return result
        next_read = _read_pointer(emu, address)
        handler_read = _read_pointer(emu, address + ptr_size)
        if not next_read["available"] or not handler_read["available"]:
            result["stop_reason"] = "unmapped"
            result["unreadable_record"] = hex_value(address)
            return result
        seen.add(address)
        next_record = next_read["value"]
        result["records"].append(
            {
                "address": hex_value(address),
                "next": hex_value(next_record),
                "handler": hex_value(handler_read["value"]),
                "handler_mapping": _mapping_info(emu, handler_read["value"]),
            }
        )
        if next_record in _EXCEPTION_LIST_TERMINATORS:
            result["stop_reason"] = "terminator"
            return result
        address = next_record
    result["stop_reason"] = "limit"
    return result


def window_object_observation(emu: Any, sessman: Any, hwnd: Any) -> dict[str, Any]:
    """
    Describe the window object and window class of one ``UpdateWindow`` call.

    Args:
        emu: User-mode emulator (used for pointer-size/display only).
        sessman: Session manager of the emulator, or None.
        hwnd: ``hWnd`` argument as the guest passed it.

    Returns:
        JSON-safe observation with the handle-table lookup, the window fields,
        the class lookup, the ``wclass``/``wndproc`` state and a classification:
        ``missing_window``, ``missing_class``, ``missing_wclass``, ``usable`` or
        ``unresolved``.  It never raises when a window class is partial.
    """
    handle = hwnd if isinstance(hwnd, int) else None
    result: dict[str, Any] = {
        "kind": OBSERVATION_KIND,
        "schema_version": OBJECT_STATE_SCHEMA_VERSION,
        "diagnostic": "window_object",
        "api": "user32.UpdateWindow",
        "hwnd": hex_value(handle),
        "sessman_available": sessman is not None,
        "window": {
            "found": False,
            "handle_open": False,
            "destroyed_or_absent": True,
            "handle": None,
            "name": None,
            "class_name": None,
            "class_atom": None,
            "wndproc": None,
            "style": None,
        },
        "window_class": {
            "lookup_key": None,
            "found": False,
            "name": None,
            "atom": None,
            "wclass_present": None,
            "wndproc_available": None,
            "wndproc": None,
        },
        "classification": "unresolved",
    }
    if sessman is None or handle is None:
        return result

    handles = getattr(sessman, "handles", None)
    if handles is not None:
        try:
            result["window"]["handle_open"] = handle in handles
        except Exception:
            result["window"]["handle_open"] = None

    get_window = getattr(sessman, "get_window", None)
    window = get_window(handle) if callable(get_window) else None
    if window is None:
        result["classification"] = "missing_window"
        return result

    window_info = result["window"]
    window_info["found"] = True
    window_info["destroyed_or_absent"] = False
    window_info["handle"] = hex_value(getattr(window, "handle", None))
    window_info["name"] = _bounded_text(getattr(window, "name", None))
    window_info["class_name"] = _bounded_text(getattr(window, "class_name", None))
    window_info["class_atom"] = hex_value(getattr(window, "class_atom", None))
    window_info["wndproc"] = hex_value(getattr(window, "wndproc", None))
    window_info["style"] = hex_value(getattr(window, "style", None))

    class_key = getattr(window, "class_name", None)
    class_atom = getattr(window, "class_atom", None)
    lookup_key = class_key if class_key is not None else class_atom
    class_info = result["window_class"]
    class_info["lookup_key"] = (
        _bounded_text(lookup_key) if isinstance(lookup_key, str) else hex_value(lookup_key)
    )
    if lookup_key is None:
        result["classification"] = "missing_class"
        return result

    get_class = getattr(sessman, "get_window_class", None)
    window_class = get_class(lookup_key) if callable(get_class) else None
    if window_class is None:
        result["classification"] = "missing_class"
        return result

    class_info["found"] = True
    class_info["name"] = _bounded_text(getattr(window_class, "name", None))
    class_info["atom"] = hex_value(getattr(window_class, "handle", None))
    wclass = getattr(window_class, "wclass", None)
    class_info["wclass_present"] = wclass is not None
    if wclass is None:
        class_info["wndproc_available"] = False
        result["classification"] = "missing_wclass"
        return result

    try:
        class_info["wndproc"] = hex_value(int(wclass.lpfnWndProc or 0) or None)
        class_info["wndproc_available"] = True
    except Exception as exc:
        class_info["wndproc_available"] = False
        class_info["wndproc_error"] = type(exc).__name__
    result["classification"] = "usable"
    return result


def _merge_observation(existing: Any, observation: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(existing) if isinstance(existing, Mapping) else {}
    current = merged.get(OBSERVATION_KEY)
    combined = dict(current) if isinstance(current, Mapping) else {}
    combined.update(observation)
    merged[OBSERVATION_KEY] = combined
    return merged


def _is_shared_no_context(ctx: Any) -> bool:
    """
    Return True for the API layer's shared per-call sentinel.

    ``NO_CONTEXT`` is a dict subclass, so a diagnostic attachment that accepts
    mapping contexts must skip it explicitly; otherwise evidence from a direct
    handler call leaks into later calls that share the sentinel.
    """
    from speakeasy.winenv.api.api import NO_CONTEXT

    return ctx is NO_CONTEXT


def attach_observation(
    ctx: Any,
    observation_builder: Callable[[], dict[str, Any] | None] | dict[str, Any] | None,
) -> None:
    """
    Attach one object-state observation without affecting handler behaviour.

    The builder is evaluated lazily.  Any diagnostic failure is logged at debug
    level and discarded, so instrumentation can never change a handler's return
    value, guest memory access or control flow.  On success the observation is
    stored under ``OBSERVATION_KEY`` in ``ctx["_api_observation"]`` (reported
    with the matching ``ApiEvent``; folded into ``ErrorInfo.diagnostics`` when
    the handler raises) and written as one structured log line.  The shared
    ``NO_CONTEXT`` sentinel is never written.
    """
    if not isinstance(ctx, dict) or _is_shared_no_context(ctx):
        return
    try:
        observation = observation_builder() if callable(observation_builder) else observation_builder
    except Exception:
        logger.debug("object-state diagnostic: observation builder failed", exc_info=True)
        return
    if not isinstance(observation, dict):
        return
    try:
        ctx["_api_observation"] = _merge_observation(ctx.get("_api_observation"), observation)
        if logger.isEnabledFor(logging.INFO):
            try:
                logger.info(
                    "object-state-diagnostic %s",
                    json.dumps(observation, ensure_ascii=False, sort_keys=True),
                )
            except Exception:
                logger.debug("object-state diagnostic: observation not JSON-serializable", exc_info=True)
    except Exception:
        logger.debug("object-state diagnostic: observation attachment failed", exc_info=True)


__all__ = [
    "MAX_EXCEPTION_RECORDS",
    "OBSERVATION_KEY",
    "OBSERVATION_KIND",
    "OBJECT_STATE_SCHEMA_VERSION",
    "attach_observation",
    "critical_section_observation",
    "hex_value",
    "shgetmalloc_observation",
    "teb_exception_list_observation",
    "window_object_observation",
]
