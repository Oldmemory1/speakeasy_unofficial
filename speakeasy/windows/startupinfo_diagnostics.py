"""
Read-only GetStartupInfo target/write diagnostics for FX-024.

FX-024 covers the raised-budget rerun of ``45ec57f2...``: ``runtime_errors[1]``
is an ``invalid_read`` at ``0x18`` (``cmp dword ptr [esi + 0x18], -1``,
``esi=0``) whose ``last_api`` is ``kernel32.GetStartupInfoW`` with
``lpStartupInfo=0x12ffd0c``.  The report cannot tell whether the API wrote the
STARTUPINFO to an invalid/read-only pointer or the guest cleared ``esi``
after a successful write.

This module adds *evidence*, never behaviour:

* ``begin_handler_call`` snapshots the ``lpStartupInfo`` mapping/protection and
  returns a record; ``finish_handler_call`` adds the STARTUPINFO summary that
  the handler wrote plus a bounded read-back from guest memory;
* ``record_handler_call`` stores the record in the emulator's per-run
  ``StartupInfoDiagnosticsRecorder`` so ``ErrorInfo.diagnostics`` can cite it;
* ``attach_handler_observation`` also publishes the record through the
  existing ``ApiEvent.observation`` path.

Observation contract
--------------------
* Every record is a JSON-safe ``dict`` with
  ``kind="startupinfo_diagnostic"`` and ``schema_version=STARTUPINFO_SCHEMA_VERSION``.
* Guest reads are bounded (``MAX_FIRST_WORDS`` pointer words, one STARTUPINFO
  buffer) and best effort: an unreadable address is reported as
  ``mapped=False`` / ``available=False`` instead of propagating into the
  handler.
* Every helper catches its own failures and logs them at debug level.  A
  diagnostic failure can never change a handler result, the bytes the handler
  writes, memory permissions, exception dispatch or control flow.
* No address/SHA/sample/family special cases, no configuration switches and
  no environment variables.

Applicable architecture: pointer-size driven x86/AMD64; STARTUPINFO field
offsets are the explicit ctypes layout for 4-byte and 8-byte pointers.
Unknown inputs produce explicit fields (``mapped=False``, ``available=False``,
``source="unavailable"``) rather than guesses.
"""

from __future__ import annotations

import logging
from typing import Any

from speakeasy import common
from speakeasy.windows import api_diagnostics

logger = logging.getLogger(__name__)

STARTUPINFO_SCHEMA_VERSION = 1
OBSERVATION_KIND = "startupinfo_diagnostic"

MAX_RECORDS = 4
MAX_FIRST_WORDS = 2
STARTUPINFO_MAX_TEXT_CHARS = 256

# STARTUPINFO ctypes layout (speakeasy.winenv.defs.windows.kernel32.STARTUPINFO):
# x86 sizeof=0x44, x64 sizeof=0x68.  Only the fields the handler writes or the
# FX-024 evidence needs are read back.
_LAYOUTS: dict[int, dict[str, Any]] = {
    4: {
        "size": 0x44,
        "lpDesktop": 8,
        "lpTitle": 12,
        "dwFlags": 44,
        "wShowWindow": 48,
        "hStdInput": 56,
        "hStdOutput": 60,
        "hStdError": 64,
    },
    8: {
        "size": 0x68,
        "lpDesktop": 16,
        "lpTitle": 24,
        "dwFlags": 60,
        "wShowWindow": 64,
        "hStdInput": 80,
        "hStdOutput": 88,
        "hStdError": 96,
    },
}

hex_value = api_diagnostics.hex_value


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _bounded_text(value: Any, limit: int = STARTUPINFO_MAX_TEXT_CHARS) -> str | None:
    if value is None:
        return None
    try:
        return str(value)[:limit]
    except Exception:
        return None


def _safe_ptr_size(emu: Any) -> int:
    getter = getattr(emu, "get_ptr_size", None)
    if not callable(getter):
        return 0
    try:
        value = _int_value(getter())
    except Exception:
        logger.debug("startupinfo diagnostic: pointer size unavailable", exc_info=True)
        return 0
    return value if value is not None and value > 0 else 0


def _read_memory(emu: Any, address: int, size: int) -> dict[str, Any]:
    """Read ``size`` bytes at ``address``; failures become explicit fields."""
    if not isinstance(address, int) or address <= 0 or size <= 0:
        return {"available": False, "error": "invalid_address"}
    reader = getattr(emu, "mem_read", None)
    if not callable(reader):
        return {"available": False, "error": "mem_read_unavailable"}
    try:
        return {"available": True, "data": bytes(reader(address, size))}
    except Exception as exc:
        logger.debug("startupinfo diagnostic: unreadable address 0x%x", address, exc_info=True)
        return {"available": False, "error": type(exc).__name__}


def _read_word(emu: Any, address: int, size: int) -> dict[str, Any]:
    read = _read_memory(emu, address, size)
    if not read["available"]:
        return read
    return {"available": True, "value": int.from_bytes(read["data"], "little")}


def startupinfo_summary(data: Any, ptr_size: Any) -> dict[str, Any]:
    """
    Return the STARTUPINFO fields the GetStartupInfo handler writes.

    ``data`` is a byte buffer of at least ``sizeof(STARTUPINFO)`` for
    ``ptr_size``.  A short/unknown buffer is reported as ``available=False``
    with an explicit reason; it never raises.
    """
    ptr_size_int = _int_value(ptr_size)
    layout = _LAYOUTS.get(ptr_size_int or 0)
    if layout is None:
        return {
            "available": False,
            "error": "unknown_pointer_size",
            "pointer_size": ptr_size_int,
        }
    try:
        payload = bytes(data or b"")
    except Exception:
        return {"available": False, "error": "invalid_buffer"}
    if len(payload) < layout["size"]:
        return {
            "available": False,
            "error": "short_buffer",
            "buffer_size": len(payload),
            "expected_size": layout["size"],
        }

    def _u32(offset: int) -> int:
        return int.from_bytes(payload[offset : offset + 4], "little")

    def _ptr(offset: int) -> str | None:
        return hex_value(int.from_bytes(payload[offset : offset + ptr_size_int], "little"))

    return {
        "available": True,
        "size": layout["size"],
        "cb": _u32(0),
        "lpDesktop": _ptr(layout["lpDesktop"]),
        "lpTitle": _ptr(layout["lpTitle"]),
        "dwFlags": _u32(layout["dwFlags"]),
        "wShowWindow": int.from_bytes(payload[layout["wShowWindow"] : layout["wShowWindow"] + 2], "little"),
        "hStdInput": _ptr(layout["hStdInput"]),
        "hStdOutput": _ptr(layout["hStdOutput"]),
        "hStdError": _ptr(layout["hStdError"]),
    }


def target_provenance(emu: Any, address: Any, write_size: Any) -> dict[str, Any]:
    """Describe the ``lpStartupInfo`` target before the handler writes it."""
    address_int = _int_value(address)
    size_int = _int_value(write_size)
    ptr_size = _safe_ptr_size(emu)
    record: dict[str, Any] = {
        "lp_startup_info": hex_value(address_int),
        "write_size": size_int,
        "pointer_size": ptr_size or None,
        "mapped": False,
        "writable": False,
        "readable": False,
        "executable": False,
        "covers_write": False,
        "mapping": {"mapped": False, "address": hex_value(address_int)},
        "first_words": [],
    }
    if address_int is None or address_int <= 0:
        return record

    get_map = getattr(emu, "get_address_map", None)
    mapping = None
    if callable(get_map):
        try:
            mapping = get_map(address_int)
        except Exception:
            logger.debug("startupinfo diagnostic: address map lookup failed", exc_info=True)
            mapping = None
    try:
        record["mapping"] = api_diagnostics.address_map_info(emu, address_int)
    except Exception:
        logger.debug("startupinfo diagnostic: mapping info failed", exc_info=True)

    if mapping is not None:
        # The engine keeps page-level overrides from mem_protect() on top of
        # the map-level protection, so ask for the effective permissions when
        # the emulator provides them.
        effective = None
        get_perms = getattr(emu, "get_address_perms", None)
        if callable(get_perms):
            try:
                effective = _int_value(get_perms(address_int))
            except Exception:
                logger.debug("startupinfo diagnostic: effective perms failed", exc_info=True)
                effective = None
        if effective is None:
            effective = _int_value(getattr(mapping, "prot", None)) or 0
        record["effective_protection"] = hex_value(effective)
        record.update(
            mapped=True,
            writable=bool(effective & common.PERM_MEM_WRITE),
            readable=bool(effective & common.PERM_MEM_READ),
            executable=bool(effective & common.PERM_MEM_EXEC),
            shared=bool(getattr(mapping, "shared", False)),
        )
        base = _int_value(getattr(mapping, "base", None))
        size = _int_value(getattr(mapping, "size", None))
        if base is not None and size is not None and size_int is not None:
            record["covers_write"] = bool(base <= address_int and address_int + size_int <= base + size)

    word_size = ptr_size or 4
    for index in range(MAX_FIRST_WORDS):
        word_address = address_int + index * word_size
        entry: dict[str, Any] = {"index": index, "address": hex_value(word_address)}
        word = _read_word(emu, word_address, word_size)
        if "value" in word:
            word["value"] = hex_value(word["value"])
        entry.update(word)
        record["first_words"].append(entry)
    return record


def begin_handler_call(
    emu: Any,
    *,
    api_name: Any,
    lp_startup_info: Any,
    write_size: Any,
) -> dict[str, Any]:
    """
    Snapshot ``lpStartupInfo`` before the handler writes the STARTUPINFO.

    Returns a JSON-safe record even when the emulator state is unavailable.
    """
    try:
        return {
            "kind": OBSERVATION_KIND,
            "schema_version": STARTUPINFO_SCHEMA_VERSION,
            "api": _bounded_text(api_name),
            "lp_startup_info": hex_value(_int_value(lp_startup_info)),
            "pointer_size": _safe_ptr_size(emu) or None,
            "target": target_provenance(emu, lp_startup_info, write_size),
            "write": {"attempted": True, "succeeded": None, "size": _int_value(write_size)},
        }
    except Exception:
        logger.debug("startupinfo diagnostic: begin observation failed", exc_info=True)
        return {
            "kind": OBSERVATION_KIND,
            "schema_version": STARTUPINFO_SCHEMA_VERSION,
            "api": _bounded_text(api_name),
            "lp_startup_info": hex_value(_int_value(lp_startup_info)),
            "pointer_size": None,
            "target": {"mapped": False, "writable": False, "covers_write": False},
            "write": {"attempted": True, "succeeded": None, "size": _int_value(write_size)},
        }


def finish_handler_call(
    emu: Any,
    record: Any,
    payload: Any,
    *,
    ctx: Any = None,
) -> dict[str, Any]:
    """
    Add the written STARTUPINFO summary and the post-write read-back.

    The handler has already completed its ``mem_write`` when this runs.  The
    returned record reports ``write.succeeded=True`` plus the bytes the handler
    passed (``written``) and, when readable, the guest memory after the write
    (``read_back``).  A diagnostic failure is reported inside the record and
    never propagates into the handler.
    """
    try:
        completed = dict(record) if isinstance(record, dict) else begin_handler_call(
            emu,
            api_name=None,
            lp_startup_info=None,
            write_size=len(payload) if hasattr(payload, "__len__") else None,
        )
    except Exception:
        logger.debug("startupinfo diagnostic: malformed record", exc_info=True)
        completed = {"kind": OBSERVATION_KIND, "schema_version": STARTUPINFO_SCHEMA_VERSION}
    try:
        ptr_size = completed.get("pointer_size") or _safe_ptr_size(emu)
        completed["write"] = {
            "attempted": True,
            "succeeded": True,
            "size": len(payload) if hasattr(payload, "__len__") else None,
        }
        completed["written"] = startupinfo_summary(payload, ptr_size)
        layout = _LAYOUTS.get(_int_value(ptr_size) or 0)
        write_size = layout["size"] if layout is not None else None
        address = _parse_hex(completed.get("lp_startup_info"))
        if address is not None and write_size is not None:
            read = _read_memory(emu, address, write_size)
            if read["available"]:
                summary = startupinfo_summary(read["data"], ptr_size)
                summary["source"] = "guest_memory_after_handler_write"
                completed["read_back"] = summary
            else:
                completed["read_back"] = {
                    "available": False,
                    "error": read.get("error"),
                    "source": "guest_memory_after_handler_write",
                }
    except Exception:
        logger.debug("startupinfo diagnostic: finish observation failed", exc_info=True)
    if ctx is not None:
        attach_handler_observation(ctx, completed)
    return completed


def _parse_hex(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16)
        except ValueError:
            return None
    return None


def record_handler_call(emu: Any, record: Any) -> None:
    """Store a record in the emulator's per-run recorder, if it provides one."""
    try:
        recorder = getattr(emu, "record_startupinfo_diagnostic", None)
        if callable(recorder):
            recorder(record)
    except Exception:
        logger.debug("startupinfo diagnostic: recorder unavailable", exc_info=True)


def attach_handler_observation(ctx: Any, record: Any) -> None:
    """Publish the record as ``ApiEvent.observation`` without touching behaviour."""
    if not isinstance(record, dict):
        return
    try:
        from speakeasy.winenv.api.api import NO_CONTEXT

        if ctx is NO_CONTEXT:
            return
    except Exception:
        logger.debug("startupinfo diagnostic: context check failed", exc_info=True)
        return
    try:
        existing = ctx.get("_api_observation") if isinstance(ctx, dict) else getattr(ctx, "_api_observation", None)
        if isinstance(existing, dict):
            merged = dict(existing)
            merged["startupinfo"] = record
        else:
            merged = record
        if isinstance(ctx, dict):
            ctx["_api_observation"] = merged
        else:
            ctx._api_observation = merged
    except Exception:
        logger.debug("startupinfo diagnostic: observation attach failed", exc_info=True)


class StartupInfoDiagnosticsRecorder:
    """Bounded per-emulator record of the GetStartupInfo diagnostics of a run."""

    def __init__(self, max_records: int = MAX_RECORDS) -> None:
        self.max_records = max(1, int(max_records))
        self._records: list[dict[str, Any]] = []

    def reset_run(self) -> None:
        """Start a new run: clear the records so an error never cites an older run."""
        self._records = []

    def record(self, record: Any) -> None:
        """Append one JSON-safe record; ignore malformed input."""
        if not isinstance(record, dict):
            return
        self._records.append(record)
        if len(self._records) > self.max_records:
            del self._records[: -self.max_records]

    def snapshot(self) -> dict[str, Any]:
        """Return a bounded, JSON-safe snapshot of the records of the current run."""
        records = [dict(record) for record in self._records]
        return {
            "kind": OBSERVATION_KIND,
            "schema_version": STARTUPINFO_SCHEMA_VERSION,
            "count": len(records),
            "last": records[-1] if records else None,
            "records": records,
        }


__all__ = [
    "MAX_RECORDS",
    "MAX_FIRST_WORDS",
    "OBSERVATION_KIND",
    "STARTUPINFO_SCHEMA_VERSION",
    "StartupInfoDiagnosticsRecorder",
    "attach_handler_observation",
    "begin_handler_call",
    "finish_handler_call",
    "record_handler_call",
    "startupinfo_summary",
    "target_provenance",
]
