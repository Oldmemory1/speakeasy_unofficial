"""
Read-only dispatch and stack provenance diagnostics (FX-006).

FX-006 covers nine low-confidence samples whose reports only showed the last
API, a stack/epilogue fault, a RaiseException stub, or a DllMain/thread-entry
stack boundary.  This module adds *evidence*, never behaviour.  Every helper
snapshots guest state and returns a JSON-safe ``dict``; the emulator attaches
those dicts to the existing public report fields (``ApiEvent.observation`` /
``ErrorInfo.diagnostics`` / ``context_summary``).

Observation contract
--------------------
* Every helper returns a dict with ``kind="dispatch_provenance_diagnostic"`` and
  ``schema_version=DISPATCH_PROVENANCE_SCHEMA_VERSION``.
* All guest reads are bounded (arguments, stack words, handler lists, sections,
  trace entries) and best effort: unreadable state is reported as
  ``available=False`` / ``mapped=False`` instead of propagating into a handler.
* ``attach_observation`` stores the dict in ``ctx["_api_observation"]`` and
  emits one structured log line.  It never raises, even when the payload is not
  JSON-serializable.
* No guest memory writes, no permission changes, no exception-dispatch changes,
  no handler return-value changes, no address/SHA/sample/family special cases,
  no configuration switches and no environment variables.

Applicable architecture: pointer-size driven x86/AMD64.  AMD64 SEH-chain
enumeration is reported as unavailable instead of guessed.

Explicit API (used by ``winemu``, ``kernel32`` and the FX-006 tests):

``hex_value``, ``convention_name``, ``cleanup_bytes``, ``address_provenance``,
``stack_word``, ``stack_probes``, ``call_frame_observation``,
``api_return_observation``, ``exception_raise_observation``,
``exception_dispatch_observation``, ``entry_frame_observation``,
``fault_provenance``, ``merge_observation``, ``attach_observation``,
``summary_marker`` and ``DispatchProvenanceRecorder``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import speakeasy.winenv.arch as _arch
from speakeasy import common
from speakeasy.windows import api_diagnostics

logger = logging.getLogger(__name__)

DISPATCH_PROVENANCE_SCHEMA_VERSION = 1
OBSERVATION_KIND = "dispatch_provenance_diagnostic"

DISPATCH_PROVENANCE_MAX_ARGUMENTS = 16
DISPATCH_PROVENANCE_MAX_STACK_WORDS = 16
MAX_HANDLERS = 32
DISPATCH_PROVENANCE_MAX_SECTIONS = 16
MAX_TRACE_ENTRIES = 16
MAX_ENTRY_FRAMES = 8
MAX_GUARD_PAGES = 16
DISPATCH_PROVENANCE_MAX_TEXT_CHARS = 256
MAX_MARKER_CHARS = 240

_FAULT_DESCRIPTIONS = (
    "invalid_read",
    "invalid_write",
    "invalid_fetch",
    "invalid memory fetch",
    "invalid memory read",
    "invalid memory write",
)

_CONVENTION_NAMES = {
    _arch.CALL_CONV_STDCALL: "stdcall",
    _arch.CALL_CONV_CDECL: "cdecl",
    _arch.CALL_CONV_FASTCALL: "fastcall",
    _arch.CALL_CONV_FLOAT: "float",
}

# APIs named by the FX-006 work order (normalized stem, lower case).  This is a
# semantic API filter from the CSV, never a sample/address/SHA special case.
_TRACED_APIS = frozenset(
    {
        "kernel32.raiseexception",
        "kernel32.getmodulehandle",
        "kernel32.exitprocess",
        "kernel32.readfile",
        "msvcrt.sin",
        "user32.loadcursor",
        "shell32.ordinal_64",
    }
)


def is_traced_api(api_name: Any) -> bool:
    """
    Return whether ``api_name`` is one of the FX-006 traced APIs.

    The A/W suffix is normalized so ``GetModuleHandleW`` and the shared
    ``GetModuleHandle`` handler map to the same stem.
    """
    if not isinstance(api_name, str) or not api_name:
        return False
    lowered = api_name.lower()
    if lowered in _TRACED_APIS:
        return True
    if lowered[-1:] in ("a", "w"):
        return lowered[:-1] in _TRACED_APIS
    return False


def hex_value(value: Any) -> str | None:
    """Render an integer (including bool) as a hex string, else ``None``."""
    return api_diagnostics.hex_value(value)


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _bounded_text(value: Any, limit: int = DISPATCH_PROVENANCE_MAX_TEXT_CHARS) -> str | None:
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


def _safe_int_call(emu: Any, name: str) -> int | None:
    getter = getattr(emu, name, None)
    if not callable(getter):
        return None
    try:
        return _int_value(getter())
    except Exception:
        logger.debug("dispatch diagnostic: %s unavailable", name, exc_info=True)
        return None


def _ptr_size(emu: Any) -> int:
    getter = getattr(emu, "get_ptr_size", None)
    if not callable(getter):
        return 0
    try:
        value = _int_value(getter())
    except Exception:
        logger.debug("dispatch diagnostic: pointer size unavailable", exc_info=True)
        return 0
    return value if value is not None and value > 0 else 0


def _arch_name(emu: Any) -> str:
    arch = _arch_value(emu)
    if arch == _arch.ARCH_X86:
        return "x86"
    if arch == _arch.ARCH_AMD64:
        return "amd64"
    return "unknown"


def _arch_value(emu: Any) -> int | None:
    getter = getattr(emu, "get_arch", None)
    try:
        return _int_value(getter()) if callable(getter) else None
    except Exception:
        logger.debug("dispatch diagnostic: architecture unavailable", exc_info=True)
        return None


def _read_register(emu: Any, x86_register: int, amd64_register: int) -> int | None:
    reg_read = getattr(emu, "reg_read", None)
    if not callable(reg_read):
        return None
    register = amd64_register if _arch_name(emu) == "amd64" else x86_register
    try:
        return _int_value(reg_read(register))
    except Exception:
        logger.debug("dispatch diagnostic: register read failed", exc_info=True)
        return None


def _registers(emu: Any) -> dict[str, str | None]:
    return {
        "pc": hex_value(_safe_int_call(emu, "get_pc")),
        "stack_pointer": hex_value(_safe_int_call(emu, "get_stack_ptr")),
        "frame_pointer": hex_value(
            _read_register(emu, _arch.X86_REG_EBP, _arch.AMD64_REG_RBP)
        ),
        "return_address": hex_value(_safe_int_call(emu, "get_ret_address")),
    }


def convention_name(conv: Any) -> str:
    """Return the Windows calling-convention name of ``conv``."""
    return _CONVENTION_NAMES.get(_int_value(conv), "unknown")


def cleanup_bytes(conv: Any, argc: Any, ptr_size: Any, arch: Any) -> int | None:
    """
    Return the bytes the *callee* removes from the argument area.

    On x64 the caller always cleans, so the result is 0.  On x86 the result
    follows the convention: stdcall removes ``argc * ptr_size``, cdecl/float
    remove nothing, fastcall removes all but the two register arguments.  An
    unknown convention or unusable ``argc``/``ptr_size`` yields ``None`` rather
    than a guess.
    """
    ptr = _int_value(ptr_size)
    count = _int_value(argc)
    if ptr is None or ptr <= 0 or count is None or count < 0:
        return None
    if arch == _arch.ARCH_AMD64:
        return 0
    convention = _int_value(conv)
    if convention == _arch.CALL_CONV_STDCALL:
        return count * ptr
    if convention in (_arch.CALL_CONV_CDECL, _arch.CALL_CONV_FLOAT):
        return 0
    if convention == _arch.CALL_CONV_FASTCALL:
        return max(count - 2, 0) * ptr
    return None


def _protection_text(perms: Any) -> str | None:
    value = _int_value(perms)
    if value is None:
        return None
    return "".join(
        (
            "r" if value & common.PERM_MEM_READ else "-",
            "w" if value & common.PERM_MEM_WRITE else "-",
            "x" if value & common.PERM_MEM_EXEC else "-",
        )
    )


def _module_from_addr(emu: Any, address: int) -> Any:
    getter = getattr(emu, "get_module_from_addr", None)
    if not callable(getter):
        return None
    try:
        return getter(address)
    except Exception:
        logger.debug("dispatch diagnostic: module lookup failed", exc_info=True)
        return None


def _module_provenance(emu: Any, address: Any) -> dict[str, Any]:
    address_int = _int_value(address)
    result: dict[str, Any] = {
        "module": None,
        "module_base": None,
        "module_size": None,
        "module_offset": None,
        "section": None,
        "section_virtual_address": None,
        "section_virtual_size": None,
        "section_perms": None,
        "section_protection": None,
        "section_executable": None,
    }
    if address_int is None or address_int <= 0:
        return result
    module = _module_from_addr(emu, address_int)
    if module is None:
        return result
    base = _int_value(getattr(module, "base", None))
    size = _int_value(getattr(module, "image_size", None))
    name = getattr(module, "name", None) or getattr(module, "mod_name", None)
    result.update(
        {
            "module": _bounded_text(name, 128),
            "module_base": hex_value(base),
            "module_size": hex_value(size),
            "module_offset": hex_value(address_int - base) if base is not None else None,
        }
    )
    get_section = getattr(module, "get_section_for_addr", None)
    section = None
    if callable(get_section):
        try:
            section = get_section(address_int)
        except Exception:
            logger.debug("dispatch diagnostic: section lookup failed", exc_info=True)
            section = None
    if section is not None:
        perms = _int_value(getattr(section, "perms", None))
        result.update(
            {
                "section": _bounded_text(getattr(section, "name", None), 32),
                "section_virtual_address": hex_value(getattr(section, "virtual_address", None)),
                "section_virtual_size": hex_value(getattr(section, "virtual_size", None)),
                "section_perms": hex_value(perms),
                "section_protection": _protection_text(perms),
                "section_executable": bool(perms is not None and perms & common.PERM_MEM_EXEC),
            }
        )
    return result


def address_provenance(emu: Any, address: Any) -> dict[str, Any]:
    """Describe the mapping, module and image section that contains ``address``."""
    address_int = _int_value(address)
    result: dict[str, Any] = {
        "address": hex_value(address_int),
        "mapped": False,
        "base": None,
        "size": None,
        "tag": None,
        "protection": None,
        "protection_text": None,
        "executable": False,
        "readable": False,
        "writable": False,
        "is_image": False,
        "module": None,
        "module_base": None,
        "module_size": None,
        "module_offset": None,
        "section": None,
        "section_virtual_address": None,
        "section_virtual_size": None,
        "section_perms": None,
        "section_protection": None,
        "section_executable": None,
    }
    if address_int is None or address_int < 0:
        return result
    mapping = None
    get_map = getattr(emu, "get_address_map", None)
    if callable(get_map):
        try:
            mapping = get_map(address_int)
        except Exception:
            logger.debug("dispatch diagnostic: address map lookup failed", exc_info=True)
            mapping = None
    if mapping is not None:
        perms = _int_value(getattr(mapping, "prot", None))
        result.update(
            {
                "mapped": True,
                "base": hex_value(getattr(mapping, "base", None)),
                "size": hex_value(getattr(mapping, "size", None)),
                "tag": _bounded_text(getattr(mapping, "tag", None), 128),
                "protection": hex_value(perms),
                "protection_text": _protection_text(perms),
                "executable": bool(perms is not None and perms & common.PERM_MEM_EXEC),
                "readable": bool(perms is not None and perms & common.PERM_MEM_READ),
                "writable": bool(perms is not None and perms & common.PERM_MEM_WRITE),
                "is_image": bool(getattr(mapping, "is_image", False)),
            }
        )
    result.update(_module_provenance(emu, address_int))
    return result


def _nearest_mappings(emu: Any, address: Any) -> dict[str, Any]:
    address_int = _int_value(address)
    result: dict[str, Any] = {"below": None, "above": None}
    if address_int is None:
        return result
    get_maps = getattr(emu, "get_mem_maps", None)
    if not callable(get_maps):
        return result
    try:
        mappings = list(get_maps())
    except Exception:
        logger.debug("dispatch diagnostic: memory map enumeration failed", exc_info=True)
        return result
    below = None
    above = None
    for mapping in mappings:
        base = _int_value(getattr(mapping, "base", None))
        size = _int_value(getattr(mapping, "size", None))
        if base is None or size is None:
            continue
        if base + size <= address_int and (below is None or base > below.base):
            below = mapping
        if base >= address_int and (above is None or base < above.base):
            above = mapping
    for key, mapping in (("below", below), ("above", above)):
        if mapping is None:
            continue
        result[key] = {
            "base": hex_value(getattr(mapping, "base", None)),
            "size": hex_value(getattr(mapping, "size", None)),
            "tag": _bounded_text(getattr(mapping, "tag", None), 128),
            "protection": hex_value(getattr(mapping, "prot", None)),
        }
    return result


def stack_word(emu: Any, address: Any) -> dict[str, Any]:
    """Read one pointer-sized word and describe its address and pointer value."""
    address_int = _int_value(address)
    ptr_size = _ptr_size(emu)
    result: dict[str, Any] = {
        "address": hex_value(address_int),
        "available": False,
        "value": None,
        "mapped": False,
        "tag": None,
        "module": None,
        "module_offset": None,
        "value_module": None,
        "value_module_offset": None,
    }
    if address_int is None or address_int < 0 or ptr_size <= 0:
        return result
    mapping = None
    get_map = getattr(emu, "get_address_map", None)
    if callable(get_map):
        try:
            mapping = get_map(address_int)
        except Exception:
            mapping = None
    if mapping is not None:
        result["mapped"] = True
        result["tag"] = _bounded_text(getattr(mapping, "tag", None), 128)
    mem_read = getattr(emu, "mem_read", None)
    if callable(mem_read):
        try:
            raw = bytes(mem_read(address_int, ptr_size))
            value = int.from_bytes(raw, "little")
        except Exception:
            logger.debug("dispatch diagnostic: stack word unreadable at 0x%x", address_int, exc_info=True)
            return result
        result["available"] = True
        result["value"] = hex_value(value)
        module_info = _module_provenance(emu, address_int)
        result["module"] = module_info["module"]
        result["module_offset"] = module_info["module_offset"]
        value_info = _module_provenance(emu, value)
        result["value_module"] = value_info["module"]
        result["value_module_offset"] = value_info["module_offset"]
    return result


def _probe_offsets(emu: Any) -> tuple[int, ...]:
    if _arch_name(emu) == "amd64":
        offsets = (0, 8, 0x10, 0x18, 0x20, 0x24, 0x28, 0x30)
    else:
        offsets = (0, 4, 8, 0xC, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28)
    return offsets


def stack_probes(emu: Any, address: Any, offsets: tuple[int, ...] | None = None) -> list[dict[str, Any]]:
    """Read a bounded window of pointer-sized words at ``address + offset``."""
    address_int = _int_value(address)
    if address_int is None:
        return []
    probes: list[dict[str, Any]] = []
    for offset in list(offsets or _probe_offsets(emu))[: DISPATCH_PROVENANCE_MAX_STACK_WORDS + 1]:
        probe = stack_word(emu, address_int + offset)
        probe["offset"] = offset
        probes.append(probe)
    return probes


def _bounded_stack_words(emu: Any, address: Any, count: int) -> list[dict[str, Any]]:
    address_int = _int_value(address)
    ptr_size = _ptr_size(emu)
    if address_int is None or ptr_size <= 0:
        return []
    words: list[dict[str, Any]] = []
    for index in range(max(0, min(count, DISPATCH_PROVENANCE_MAX_STACK_WORDS))):
        word = stack_word(emu, address_int + index * ptr_size)
        word["index"] = index
        words.append(word)
    return words


def _argument_values(argv: Any) -> tuple[list[dict[str, Any]], bool]:
    raw = list(argv or ())
    entries = [
        {"index": index, "value": hex_value(_int_value(value))}
        for index, value in enumerate(raw[:DISPATCH_PROVENANCE_MAX_ARGUMENTS])
    ]
    return entries, len(raw) > DISPATCH_PROVENANCE_MAX_ARGUMENTS


def call_frame_observation(
    emu: Any,
    *,
    api_name: str | None,
    argc: Any,
    conv: Any,
    argv: Any,
    entry_sp: Any,
    return_address: Any,
    call_pc: Any,
    handler_result: Any,
    detailed: bool = True,
) -> dict[str, Any]:
    """Describe one API call: ABI, entry stack, return address and cleanup."""
    ptr_size = _ptr_size(emu)
    arch = _arch_name(emu)
    entry = _int_value(entry_sp)
    ret = _int_value(return_address)
    post = _safe_int_call(emu, "get_stack_ptr")
    cleanup = cleanup_bytes(conv, argc, ptr_size, _arch_value(emu))
    expected_delta = ptr_size + cleanup if ptr_size > 0 and cleanup is not None else None
    delta = post - entry if post is not None and entry is not None else None
    arguments, truncated = _argument_values(argv)
    record: dict[str, Any] = {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "api_call_frame",
        "api": _bounded_text(api_name, 128),
        "architecture": arch,
        "pointer_size": ptr_size or None,
        "convention": {"raw": _int_value(conv), "name": convention_name(conv)},
        "argc": _int_value(argc),
        "arguments": arguments,
        "arguments_truncated": truncated,
        "entry_stack_pointer": hex_value(entry),
        "return_address": hex_value(ret),
        "return_address_provenance": address_provenance(emu, ret),
        "call_pc": hex_value(_int_value(call_pc)),
        "handler_result": hex_value(_int_value(handler_result)),
        "stack_pointer_at_return": hex_value(post),
        "stack_delta_bytes": delta,
        "expected_cleanup_bytes": cleanup,
        "expected_delta_bytes": expected_delta,
        "caller_stack_words": _bounded_stack_words(emu, entry, DISPATCH_PROVENANCE_MAX_STACK_WORDS) if detailed else [],
        "stack_probes": stack_probes(emu, entry) if detailed else [],
    }
    return record


def api_return_observation(
    emu: Any,
    *,
    api_name: str | None,
    argc: Any,
    conv: Any,
    entry_sp: Any,
    return_address: Any,
    post_sp: Any,
    post_pc: Any,
    handler_result: Any,
) -> dict[str, Any]:
    """Describe the post-dispatch stack balance of one API call."""
    ptr_size = _ptr_size(emu)
    entry = _int_value(entry_sp)
    post = _int_value(post_sp)
    ret = _int_value(return_address)
    pc = _int_value(post_pc)
    arch = _arch_value(emu)
    cleanup = cleanup_bytes(conv, argc, ptr_size, arch)
    expected_delta = ptr_size + cleanup if ptr_size > 0 and cleanup is not None else None
    delta = post - entry if post is not None and entry is not None else None
    balanced = None
    if expected_delta is not None and delta is not None:
        balanced = delta == expected_delta
    returned = None
    if ret is not None and pc is not None:
        returned = pc == ret
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "api_return",
        "api": _bounded_text(api_name, 128),
        "architecture": _arch_name(emu),
        "pointer_size": ptr_size or None,
        "convention": {"raw": _int_value(conv), "name": convention_name(conv)},
        "argc": _int_value(argc),
        "entry_stack_pointer": hex_value(entry),
        "return_address": hex_value(ret),
        "post_stack_pointer": hex_value(post),
        "post_pc": hex_value(pc),
        "handler_result": hex_value(_int_value(handler_result)),
        "actual_delta_bytes": delta,
        "expected_delta_bytes": expected_delta,
        "cleanup_bytes": cleanup,
        "returned_to_caller": returned,
        "stack_balanced": balanced,
    }


def _guest_handler_snapshot(emu: Any) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "veh": [],
        "seh": [],
        "seh_records": [],
        "seh_available": False,
        "unhandled_exception_filter": hex_value(
            _safe_int_call(emu, "get_unhandled_exception_handler")
        ),
    }
    get_veh = getattr(emu, "get_veh_handlers", None)
    if callable(get_veh):
        try:
            snapshot["veh"] = [hex_value(_int_value(handler)) for handler in list(get_veh())[:MAX_HANDLERS]]
        except Exception:
            logger.debug("dispatch diagnostic: VEH lookup failed", exc_info=True)
    if _arch_name(emu) != "x86":
        return snapshot
    try:
        from speakeasy.windows import seh32

        for registration, _next_registration, handler in seh32.registrations(emu):
            snapshot["seh"].append(hex_value(handler))
            record = {
                "registration": hex_value(registration),
                "handler": hex_value(handler),
                "handler_provenance": address_provenance(emu, handler),
            }
            snapshot["seh_records"].append(record)
            if len(snapshot["seh"]) >= MAX_HANDLERS:
                break
        snapshot["seh_available"] = True
    except Exception:
        logger.debug("dispatch diagnostic: SEH chain walk failed", exc_info=True)
    return snapshot


def exception_raise_observation(
    emu: Any,
    *,
    code: Any,
    flags: Any,
    number_of_arguments: Any,
    arguments_address: Any,
    parameters: Any,
    dispatch_enabled: Any,
) -> dict[str, Any]:
    """Describe a RaiseException payload and the guest handler chain at raise time."""
    raw_params = list(parameters or ())
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "raise_exception",
        "exception_code": hex_value(_int_value(code)),
        "exception_flags": hex_value(_int_value(flags)),
        "noncontinuable": bool(_int_value(flags) not in (None, 0)),
        "number_of_arguments": _int_value(number_of_arguments),
        "arguments_address": hex_value(_int_value(arguments_address)),
        "parameters": [hex_value(_int_value(value)) for value in raw_params[:DISPATCH_PROVENANCE_MAX_ARGUMENTS]],
        "parameters_truncated": len(raw_params) > DISPATCH_PROVENANCE_MAX_ARGUMENTS,
        "dispatch_enabled": bool(dispatch_enabled),
        "architecture": _arch_name(emu),
        "pointer_size": _ptr_size(emu) or None,
        "caller": _registers(emu),
        "guest_handlers": _guest_handler_snapshot(emu),
    }


def exception_dispatch_observation(
    emu: Any,
    *,
    code: Any,
    faulting_address: Any,
    handled: Any,
    handler: Any = None,
) -> dict[str, Any]:
    """Describe an exception that was offered to the guest handler chain."""
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "exception_dispatch",
        "exception_code": hex_value(_int_value(code)),
        "faulting_address": hex_value(_int_value(faulting_address)),
        "handler": hex_value(_int_value(handler)),
        "handled": None if handled is None else bool(handled),
        "architecture": _arch_name(emu),
        "pointer_size": _ptr_size(emu) or None,
        "guest_handlers": _guest_handler_snapshot(emu),
        "registers": _registers(emu),
        "stack_words": _bounded_stack_words(
            emu, _safe_int_call(emu, "get_stack_ptr"), DISPATCH_PROVENANCE_MAX_STACK_WORDS
        ),
    }


def _stack_mapping(emu: Any, esp: int | None) -> tuple[dict[str, Any], int | None, int | None]:
    if esp is None:
        return {"mapped": False, "address": None}, None, None
    mapping = None
    get_map = getattr(emu, "get_address_map", None)
    if callable(get_map):
        try:
            mapping = get_map(esp)
        except Exception:
            mapping = None
    if mapping is None:
        return {"mapped": False, "address": hex_value(esp)}, None, None
    base = _int_value(getattr(mapping, "base", None))
    size = _int_value(getattr(mapping, "size", None))
    top = base + size if base is not None and size is not None else None
    return {
        "mapped": True,
        "base": hex_value(base),
        "size": hex_value(size),
        "top": hex_value(top),
        "tag": _bounded_text(getattr(mapping, "tag", None), 128),
        "protection": hex_value(getattr(mapping, "prot", None)),
        "protection_text": _protection_text(getattr(mapping, "prot", None)),
    }, base, top


def _guard_pages(emu: Any, base: int | None, top: int | None) -> list[dict[str, Any]]:
    guard_pages = getattr(emu, "guard_pages", None)
    if not isinstance(guard_pages, dict):
        return []
    entries: list[dict[str, Any]] = []
    for page, perms in guard_pages.items():
        page_int = _int_value(page)
        if page_int is None:
            continue
        if base is not None and top is not None and not (base <= page_int < top):
            continue
        entries.append({"page": hex_value(page_int), "restore_perms": hex_value(perms)})
        if len(entries) >= MAX_GUARD_PAGES:
            break
    return entries


def entry_frame_observation(emu: Any, run: Any) -> dict[str, Any]:
    """Describe the stack frame of a run before its guest code starts."""
    esp = _read_register(emu, _arch.X86_REG_ESP, _arch.AMD64_REG_RSP)
    ebp = _read_register(emu, _arch.X86_REG_EBP, _arch.AMD64_REG_RBP)
    eip = _safe_int_call(emu, "get_pc")
    stack_mapping, base, top = _stack_mapping(emu, esp)
    args, truncated = _argument_values(getattr(run, "args", None))
    thread = getattr(emu, "curr_thread", None)
    stack_commit = _int_value(getattr(thread, "stack_commit", None))
    stack_base = _int_value(getattr(thread, "stack_base", None))
    stack_limit = None
    if stack_base is not None and stack_commit is not None and stack_commit > 0:
        stack_limit = max(stack_base - stack_commit, base) if base is not None else stack_base - stack_commit
    entry_return = stack_word(emu, esp)
    run_type = getattr(run, "type", None)
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "entry_frame",
        "run_type": _bounded_text(getattr(run_type, "value", run_type), 64),
        "run_name": _bounded_text(getattr(run, "name", None), 128),
        "start_address": hex_value(_int_value(getattr(run, "start_addr", None))),
        "architecture": _arch_name(emu),
        "pointer_size": _ptr_size(emu) or None,
        "esp": hex_value(esp),
        "ebp": hex_value(ebp),
        "eip": hex_value(eip),
        "stack_mapping": stack_mapping,
        "stack_top": hex_value(top),
        "stack_limit": hex_value(stack_limit),
        "stack_commit_bytes": stack_commit,
        "thread": {
            "tid": _int_value(getattr(thread, "tid", None)),
            "stack_base": hex_value(stack_base),
            "stack_commit": hex_value(stack_commit),
        },
        "guard_pages": _guard_pages(emu, base, top),
        "width_bits": _ptr_size(emu) * 8 or None,
        "top_stack_words": _bounded_stack_words(emu, esp, DISPATCH_PROVENANCE_MAX_STACK_WORDS),
        "stack_probes": stack_probes(emu, esp),
        "entry_return_address": entry_return["value"],
        "entry_return_address_provenance": entry_return,
        "arguments": args,
        "arguments_truncated": truncated,
    }


def _frame_to_dict(frame: Any) -> dict[str, Any] | None:
    if frame is None:
        return None
    return {
        "stack_pointer": hex_value(_int_value(getattr(frame, "stack_pointer", None))),
        "return_address": hex_value(_int_value(getattr(frame, "return_address", None))),
        "call_pc": hex_value(_int_value(getattr(frame, "call_pc", None))),
        "function": hex_value(_int_value(getattr(frame, "function", None))),
        "argc": _int_value(getattr(frame, "argc", None)),
        "convention": convention_name(getattr(frame, "convention", None)),
        "result": hex_value(_int_value(getattr(frame, "result", None))),
    }


def _callback_provenance(emu: Any) -> dict[str, Any]:
    active = getattr(emu, "_active_api_frame", None)
    run = None
    get_run = getattr(emu, "get_current_run", None)
    if callable(get_run):
        try:
            run = get_run()
        except Exception:
            run = None
    frames: list[dict[str, Any]] = []
    for frame in list(getattr(run, "guest_callbacks", None) or [])[:MAX_TRACE_ENTRIES]:
        serialized = _frame_to_dict(frame)
        if serialized is not None:
            frames.append(serialized)
    last_api = getattr(emu, "_last_api_trace", None)
    last_return = None
    if isinstance(last_api, dict):
        last_return = last_api.get("return_address")
    return {
        "active_api_frame": _frame_to_dict(active),
        "guest_callback_frames": frames,
        "last_api": last_api if isinstance(last_api, dict) else None,
        "last_api_return_provenance": address_provenance(emu, last_return),
    }


def _is_fault_description(description: Any) -> bool:
    if not isinstance(description, str):
        return False
    folded = description.casefold()
    return any(marker in folded for marker in _FAULT_DESCRIPTIONS)


def fault_provenance(
    emu: Any,
    *,
    pc: Any,
    address: Any,
    access_type: Any,
    description: Any = None,
) -> dict[str, Any]:
    """Describe the fault PC/address, stack window, guard state and callbacks."""
    pc_int = _int_value(pc)
    address_int = _int_value(address)
    esp = _read_register(emu, _arch.X86_REG_ESP, _arch.AMD64_REG_RSP)
    ebp = _read_register(emu, _arch.X86_REG_EBP, _arch.AMD64_REG_RBP)
    guard_page = None
    if address_int is not None and address_int >= 0:
        page = address_int & ~0xFFF
        guard_pages = getattr(emu, "guard_pages", None)
        if isinstance(guard_pages, dict) and page in guard_pages:
            guard_page = {
                "page": hex_value(page),
                "restore_perms": hex_value(guard_pages[page]),
                "guarded": True,
            }
    module = _module_from_addr(emu, pc_int) if pc_int is not None else None
    sections: list[dict[str, Any]] = []
    if module is not None:
        module_base = _int_value(getattr(module, "base", None))
        for section in list(getattr(module, "sections", None) or [])[:DISPATCH_PROVENANCE_MAX_SECTIONS]:
            section_va = _int_value(getattr(section, "virtual_address", None))
            section_size = _int_value(getattr(section, "virtual_size", None))
            perms = _int_value(getattr(section, "perms", None))
            contains = False
            if module_base is not None and section_va is not None and section_size is not None and pc_int is not None:
                offset = pc_int - module_base
                contains = section_va <= offset < section_va + section_size
            sections.append(
                {
                    "name": _bounded_text(getattr(section, "name", None), 32),
                    "virtual_address": hex_value(section_va),
                    "virtual_size": hex_value(section_size),
                    "perms": hex_value(perms),
                    "protection": _protection_text(perms),
                    "executable": bool(perms is not None and perms & common.PERM_MEM_EXEC),
                    "contains_pc": contains,
                }
            )
    return {
        "kind": OBSERVATION_KIND,
        "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
        "diagnostic": "fault",
        "description": _bounded_text(description),
        "access_type": _bounded_text(access_type, 32),
        "pc_provenance": address_provenance(emu, pc_int),
        "address_provenance": address_provenance(emu, address_int),
        "nearest_mappings": _nearest_mappings(emu, address_int),
        "module_sections": sections,
        "guard_page": guard_page,
        "stack": {
            "esp": hex_value(esp),
            "ebp": hex_value(ebp),
            "esp_probes": stack_probes(emu, esp),
            "ebp_word": stack_word(emu, ebp),
        },
        "callbacks": _callback_provenance(emu),
        "registers": _registers(emu),
    }


def merge_observation(existing: Any, observation: dict[str, Any] | None) -> dict[str, Any] | None:
    """Add ``dispatch_provenance`` to an existing handler observation."""
    if observation is None:
        return existing if isinstance(existing, dict) else None
    if isinstance(existing, dict):
        merged = dict(existing)
        merged["dispatch_provenance"] = observation
        return merged
    return observation


def _is_shared_no_context(ctx: Any) -> bool:
    """
    Return True for the API layer's shared per-call sentinel.

    ``NO_CONTEXT`` is a dict subclass, so a diagnostic attachment that accepts
    mapping contexts must skip it explicitly; otherwise evidence from a direct
    handler call leaks into later calls that share the sentinel.
    """
    from speakeasy.winenv.api.api import NO_CONTEXT

    return ctx is NO_CONTEXT


def attach_observation(ctx: Any, observation_builder: Any) -> None:
    """Attach one diagnostic observation without affecting handler behaviour."""
    if _is_shared_no_context(ctx):
        return
    try:
        observation = observation_builder() if callable(observation_builder) else observation_builder
        if not isinstance(observation, dict):
            return
        if isinstance(ctx, dict):
            existing = ctx.get("_api_observation")
            ctx["_api_observation"] = merge_observation(existing, observation)
        try:
            if logger.isEnabledFor(logging.INFO):
                logger.info(
                    "dispatch-provenance-diagnostic %s",
                    json.dumps(observation, ensure_ascii=False, sort_keys=True),
                )
        except Exception:
            logger.debug("dispatch diagnostic: observation not JSON-serializable", exc_info=True)
    except Exception:
        logger.debug("dispatch diagnostic: observation failed", exc_info=True)


class DispatchProvenanceRecorder:
    """Bounded per-emulator record of the dispatch evidence of the current run."""

    def __init__(self, max_entries: int = MAX_TRACE_ENTRIES) -> None:
        self.max_entries = max(1, int(max_entries))
        self._api_tail: list[dict[str, Any]] = []
        self._last_api: dict[str, Any] | None = None
        self._entry_frames: list[dict[str, Any]] = []
        self._last_entry_frame: dict[str, Any] | None = None
        self._last_exception: dict[str, Any] | None = None

    def reset_run(self) -> None:
        """Start a new run: clear the per-run API/exception state."""
        self._api_tail = []
        self._last_api = None
        self._last_entry_frame = None
        self._last_exception = None

    def reset(self) -> None:
        """Clear every record, including the entry-frame history."""
        self.reset_run()
        self._entry_frames = []

    def record_api(self, record: dict[str, Any] | None) -> None:
        if not isinstance(record, dict):
            return
        self._api_tail.append(record)
        if len(self._api_tail) > self.max_entries:
            del self._api_tail[: -self.max_entries]
        self._last_api = record

    def record_api_return(self, record: dict[str, Any] | None) -> None:
        if not isinstance(record, dict):
            return
        if isinstance(self._last_api, dict):
            # Keep the frame record that an ApiEvent observation references
            # immutable; the post-dispatch state is a merged copy.
            merged = dict(self._last_api)
            merged.update(record)
            self._last_api = merged
        else:
            self._last_api = record

    def record_entry_frame(self, record: dict[str, Any] | None) -> None:
        if not isinstance(record, dict):
            return
        self._entry_frames.append(record)
        if len(self._entry_frames) > MAX_ENTRY_FRAMES:
            del self._entry_frames[: -MAX_ENTRY_FRAMES]
        self._last_entry_frame = record

    def record_exception(self, record: dict[str, Any] | None) -> None:
        if isinstance(record, dict):
            self._last_exception = record

    def snapshot(self) -> dict[str, Any]:
        return {
            "kind": OBSERVATION_KIND,
            "schema_version": DISPATCH_PROVENANCE_SCHEMA_VERSION,
            "api_tail": list(self._api_tail),
            "last_api": self._last_api,
            "entry_frames": list(self._entry_frames),
            "last_entry_frame": self._last_entry_frame,
            "last_exception": self._last_exception,
        }


def summary_marker(snapshot: Any) -> str | None:
    """Build the compact one-line marker appended to ``context_summary``."""
    if not isinstance(snapshot, dict):
        return None
    parts: list[str] = []
    entry = snapshot.get("last_entry_frame")
    if isinstance(entry, dict):
        parts.append(f"entry={entry.get('run_type')}")
        if entry.get("esp"):
            parts.append(f"entry_sp={entry['esp']}")
        if entry.get("ebp"):
            parts.append(f"entry_ebp={entry['ebp']}")
        if entry.get("stack_top"):
            parts.append(f"stack_top={entry['stack_top']}")
        probe = next(
            (item for item in entry.get("stack_probes") or [] if item.get("offset") == 0x24),
            None,
        )
        if isinstance(probe, dict):
            value = probe.get("value") if probe.get("available") else "unmapped"
            parts.append(f"esp24={value}")
        if entry.get("guard_pages"):
            parts.append(f"guards={len(entry['guard_pages'])}")
    last = snapshot.get("last_api")
    if isinstance(last, dict):
        convention = (last.get("convention") or {}).get("name")
        parts.append(f"abi={convention}/{last.get('argc')}")
        if last.get("entry_stack_pointer"):
            parts.append(f"sp={last['entry_stack_pointer']}")
        if last.get("cleanup_bytes") is not None:
            parts.append(f"cleanup={last['cleanup_bytes']}")
        if last.get("post_stack_pointer"):
            parts.append(f"post_sp={last['post_stack_pointer']}")
        if last.get("stack_balanced") is False:
            parts.append("stack_unbalanced")
    exception = snapshot.get("last_exception")
    if isinstance(exception, dict):
        parts.append(f"exc={exception.get('exception_code')}")
        if exception.get("exception_flags") is not None:
            parts.append(f"flags={exception.get('exception_flags')}")
        handlers = exception.get("guest_handlers") or {}
        parts.append(f"veh={len(handlers.get('veh') or [])}")
        parts.append(f"seh={len(handlers.get('seh') or [])}")
    if not parts:
        return None
    return "; ".join(str(part) for part in parts)[:MAX_MARKER_CHARS]


__all__ = [
    "DispatchProvenanceRecorder",
    "DISPATCH_PROVENANCE_MAX_ARGUMENTS",
    "MAX_TRACE_ENTRIES",
    "OBSERVATION_KIND",
    "DISPATCH_PROVENANCE_SCHEMA_VERSION",
    "address_provenance",
    "api_return_observation",
    "attach_observation",
    "call_frame_observation",
    "cleanup_bytes",
    "convention_name",
    "entry_frame_observation",
    "exception_dispatch_observation",
    "exception_raise_observation",
    "fault_provenance",
    "hex_value",
    "is_traced_api",
    "merge_observation",
    "stack_probes",
    "stack_word",
    "summary_marker",
]
