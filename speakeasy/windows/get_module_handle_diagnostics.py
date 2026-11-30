r"""Read-only ``GetModuleHandle(A/W)`` trace diagnostics for FX-007.

The round2 FX-007 work item (``Loader / Loader.getmodulehandle``, diagnostic mode)
asks for evidence around a ``GetModuleHandleA`` NULL return that the guest then
calls: the report currently stops at ``last_api=kernel32.GetModuleHandleA`` and a
``pc=address=0x0`` fetch, without saying *what* was requested or *why* the handle
was 0.  The representative sample passes a non-NULL pointer to a stack slot that
holds DWORD ``0x402001`` (C string ``"\\x01 @"``), so the missing distinction is
between the Windows NULL-name semantics (return the process image base) and an
unloaded/garbage module name (return 0).

This module adds *evidence*, never behaviour.  It records:

* the requested module name or NULL (raw pointer, decoded A/W string, kind),
* the lookup kind/stage (NULL/current process, full path, name lookup) and the
  matched module or miss reason,
* the returned HMODULE and whether it resolves to a loaded module,
* the LastError before/after the call (the handler never sets it), and
* the caller context (pc/return address/stack pointer/registers), which the
  work order's evidence gap also names.

Every builder is read-only, bounded and best effort; failures are logged at
debug level and never raise into the handler.  Return values, the module table,
LastError, page permissions, exception dispatch and control flow are unchanged.
Observations use the existing loader module-trace contract
(``kind="module_trace_diagnostic"``, ``schema_version=1``) and are attached to
the existing ``_api_observation`` report channel.

The shared ``GetModuleHandle`` handler is also called by ``GetModuleHandleEx``,
which owns its own observation.  ``start_get_module_handle`` therefore returns
``None`` when an observation is already attached, so the Ex trace is preserved.

No environment variables, monkey patches, configuration switches, guest memory
writes, or sample/name/address/SHA special cases are used.  Applicable
architecture: pointer-size driven x86/AMD64; the A/W character width comes from
the caller (``ctx.func_name``), not from this module.
"""

from __future__ import annotations

import logging
from typing import Any

from speakeasy.windows import module_trace_diagnostics as _module_trace

logger = logging.getLogger(__name__)

OBSERVATION_KIND = _module_trace.OBSERVATION_KIND
DOMAIN = "loader_module_handle"
HANDLER = "kernel32.GetModuleHandle"
FALLBACK_API_NAME = "kernel32.GetModuleHandle"


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _parse_hex(value: Any) -> int | None:
    if isinstance(value, str):
        try:
            return int(value, 16)
        except ValueError:
            return None
    return _int_value(value)


def _bounded_text(value: Any) -> str | None:
    if value is None:
        return None
    try:
        text = str(value).replace("\x00", "")
        text = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
    except Exception:
        return None
    return text[: _module_trace.MAX_TEXT_CHARS]


def _read_text(emu: Any, address: Any, char_width: int) -> str | None:
    """Best-effort bounded C-string preview for an ANSI/UTF-16 API argument."""
    address_int = _int_value(address)
    if address_int is None or address_int <= 0 or char_width not in (1, 2):
        return None
    try:
        data = bytes(emu.mem_read(address_int, _module_trace.MAX_TEXT_BYTES))
    except Exception:
        return None
    if char_width == 1:
        raw = data.split(b"\x00", 1)[0]
        return _bounded_text(raw.decode("utf-8", "replace"))
    text = data.decode("utf-16le", "replace").split("\x00", 1)[0]
    return _bounded_text(text)


def _api_name(ctx: Any) -> str:
    if isinstance(ctx, dict):
        name = ctx.get("func_name")
    else:
        name = getattr(ctx, "func_name", None)
    return name if isinstance(name, str) and name else FALLBACK_API_NAME


def _existing_observation(ctx: Any) -> dict[str, Any] | None:
    if isinstance(ctx, dict):
        existing = ctx.get("_api_observation")
    else:
        existing = getattr(ctx, "_api_observation", None)
    return existing if isinstance(existing, dict) else None


def _last_error(emu: Any) -> int | None:
    getter = getattr(emu, "get_last_error", None)
    if not callable(getter):
        return None
    try:
        return _int_value(getter())
    except Exception:
        logger.debug("get_module_handle diagnostic: LastError unavailable", exc_info=True)
        return None


def start_get_module_handle(
    emu: Any,
    ctx: Any,
    argv: Any,
    char_width: int = 1,
) -> dict[str, Any] | None:
    """Snapshot a ``GetModuleHandle(A/W)`` request before the lookup.

    Returns ``None`` when the call must not be observed: an observation is
    already attached (the shared handler is being called from
    ``GetModuleHandleEx``, which reports its own trace), or the snapshot
    itself failed.
    """
    try:
        if _existing_observation(ctx) is not None:
            return None
        values = list(argv or ())
        lp_module_name = values[0] if values else None
        raw = _int_value(lp_module_name)
        request_kind = "null" if not lp_module_name else "name"
        decoded = _read_text(emu, lp_module_name, char_width) if request_kind == "name" else None
        observation: dict[str, Any] = {
            "kind": OBSERVATION_KIND,
            "schema_version": _module_trace.SCHEMA_VERSION,
            "api": _api_name(ctx),
            "domain": DOMAIN,
            "handler": HANDLER,
            "lp_module_name_raw": _module_trace.hex_value(raw),
            "lp_module_name": decoded,
            "request_kind": request_kind,
            "null_semantics": "current_process_image_base" if request_kind == "null" else None,
            "name_pointer": None,
            "module_table_before": _module_trace.module_table(emu),
            "caller": _module_trace.caller_context(emu),
            "last_error_before": _module_trace.hex_value(_last_error(emu)),
            "return_value": None,
            "found": None,
            "lookup_kind": None,
            "lookup_stage": None,
            "normalized_name": None,
            "normalized_path": None,
            "matched_module": None,
            "miss_reason": None,
            "last_error_after": None,
            "last_error_unchanged": None,
        }
        if request_kind == "name":
            # Mapping/module/section/readability of the name pointer itself: a
            # readable stack slot holding a garbage string is not a NULL name.
            observation["name_pointer"] = _module_trace.address_provenance(emu, lp_module_name)
        _module_trace.attach(ctx, observation)
        return observation
    except Exception:
        logger.debug("get_module_handle diagnostic: start snapshot failed", exc_info=True)
        return None


def finish_get_module_handle(
    emu: Any,
    ctx: Any,
    observation: dict[str, Any] | None,
    *,
    return_value: Any,
    lookup_kind: str,
    lookup_stage: str,
    matched_module: Any = None,
    normalized_name: str | None = None,
    normalized_path: str | None = None,
    miss_reason: str | None = None,
) -> dict[str, Any] | None:
    """Record the lookup result, returned HMODULE and post-call LastError.

    ``lookup_kind`` is one of ``null_current_process``/``path``/``name``;
    ``lookup_stage`` records the stage that produced or ended the lookup
    (``current_process_base``/``path_exact``/``get_mod_by_name``/
    ``peb_fallback``/``not_loaded``); ``miss_reason`` is
    ``name_not_loaded``/``path_not_loaded`` or ``None`` on a hit.
    """
    if not isinstance(observation, dict):
        return None
    try:
        return_int = _int_value(return_value)
        last_error_after = _last_error(emu)
        last_error_before = _parse_hex(observation.get("last_error_before"))
        observation["return_value"] = _module_trace.hex_value(return_int)
        observation["found"] = bool(return_int)
        observation["lookup_kind"] = _bounded_text(lookup_kind)
        observation["lookup_stage"] = _bounded_text(lookup_stage)
        observation["normalized_name"] = _bounded_text(normalized_name)
        observation["normalized_path"] = _bounded_text(normalized_path)
        observation["matched_module"] = _module_trace.module_entry(emu, matched_module)
        observation["miss_reason"] = _bounded_text(miss_reason)
        observation["last_error_after"] = _module_trace.hex_value(last_error_after)
        observation["last_error_unchanged"] = last_error_before == last_error_after
        _module_trace.attach(ctx, observation)
    except Exception:
        logger.debug("get_module_handle diagnostic: finish snapshot failed", exc_info=True)
    return observation


__all__ = [
    "DOMAIN",
    "FALLBACK_API_NAME",
    "HANDLER",
    "finish_get_module_handle",
    "start_get_module_handle",
]
