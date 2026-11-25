"""
Read-only GUI message-loop and predicate-BOOL trace diagnostics for FX-010.

The FX-010 work item (``GUI / message_loop``, diagnostic mode) merges three
failure mechanisms whose reports stop at ``last_api``:

* ``user32.GetMessageA/W`` in a normal WinMain pump: an empty queue exposes one
  bounded ``WM_NULL`` idle wakeup (TRUE), and the following empty call ends the
  run with ``gui_message_wait`` at a handler-stub PC in the ``0xfeedf0xx``
  sentinel range.  The report needs the delivered MSG, the queue and idle-policy
  counters, the return meaning and whether the call ended the run, plus the
  GetMessage/DispatchMessage sequence.
* ``user32.DispatchMessageA/W``: the MSG the guest passes and the LRESULT the
  handler returns.
* ``advapi32.IsValidAcl``: the engine has no handler; it is emulated from the
  win32metadata BOOL signature, classified as ``predicate_bool`` (explicit
  ``PREDICATE_BOOL_APIS`` registry), returns FALSE and leaves LastError
  untouched.  The report needs the argument pointer (NULL vs readable ACL), the
  FALSE return provenance, the signature source and the LastError policy.

This module adds *evidence*, never behaviour.  Every builder is read-only,
bounded and best effort; failures are logged at debug level and never raise
into an API handler.  Handler return values, page permissions, exception
dispatch, control flow and the LastError policy are not changed.  Observations
are stored in ``ctx["_api_observation"]`` (the existing ``ApiEvent.observation``
report field) or returned to ``winemu`` for the signature/hook paths.

Observation contract
--------------------
* Every observation is a JSON-safe ``dict`` with a ``kind`` and
  ``schema_version=MESSAGE_LOOP_SCHEMA_VERSION``.
* The message-loop sequence keeps at most ``MAX_SEQUENCE_ENTRIES`` compact
  records on the emulator instance (``_fx010_message_loop_tail``); ACL and
  pointer probes are bounded (``MAX_ACL_BYTES``, ``MESSAGE_LOOP_MAX_PROBE_BYTES``).
* Unknown inputs produce explicit fields (``available=False``, ``readable=False``,
  ``null_pointer=True``, ``None``) rather than guesses.
* No sample SHA/address/family branches, no environment variables, no
  configuration switches, no guest memory writes.

Known limitation (diagnostic mode)
----------------------------------
The CSV test plan asks for "valid ACL=TRUE".  TRUE requires new handler
semantics, which diagnostic mode forbids, so the observation records the
current FALSE return and ``known_limitation="valid_acl_true_requires_handler_semantics"``
instead of fabricating TRUE.

Applicable architecture: pointer-size driven x86/AMD64.  MSG parsing uses the
engine definition (``u32defs.MSG(ptr_size)``), so x86 (28-byte) and x64
(48-byte) layouts follow the existing handler.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from speakeasy.windows import api_diagnostics, api_trace_diagnostics
from speakeasy.winenv.api import sigdb
from speakeasy.winenv.defs.windows import user32 as u32defs

logger = logging.getLogger(__name__)

MESSAGE_LOOP_SCHEMA_VERSION = 1
MESSAGE_OBSERVATION_KIND = "message_loop_diagnostic"
PREDICATE_OBSERVATION_KIND = "signature_predicate_diagnostic"

#: Key used to nest this trace inside a pre-existing observation (FX-004/FX-015).
MERGE_KEY = "message_loop_trace"

MAX_SEQUENCE_ENTRIES = 8
MESSAGE_LOOP_MAX_PROBE_BYTES = 32
MAX_ACL_BYTES = 8
MESSAGE_LOOP_MAX_TEXT_CHARS = 256

KNOWN_LIMITATION_VALID_ACL_TRUE = "valid_acl_true_requires_handler_semantics"

_HANDLER_GET_MESSAGE_APIS = frozenset({"getmessagea", "getmessagew"})
_HANDLER_DISPATCH_MESSAGE_APIS = frozenset({"dispatchmessagea", "dispatchmessagew"})
_SIGNATURE_PREDICATE_DLL = "advapi32"
_SIGNATURE_PREDICATE_API = "isvalidacl"

_WM_NULL = u32defs.WM_NULL
_WM_QUIT = u32defs.WM_QUIT
_MESSAGE_NAMES = {
    _WM_NULL: "WM_NULL",
    _WM_QUIT: "WM_QUIT",
}


def hex_value(value: Any) -> str | None:
    """Render an integer (including bool) as a hex string, else ``None``."""
    return api_trace_diagnostics.hex_value(value)


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _bounded_text(value: Any) -> str | None:
    if value is None:
        return None
    try:
        text = str(value).replace("\x00", "")
        text = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
    except Exception:
        return None
    return text[:MESSAGE_LOOP_MAX_TEXT_CHARS]


def _safe_attr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name, None)
    except Exception:
        return None


def _safe_call(obj: Any, name: str) -> Any:
    method = getattr(obj, name, None)
    if not callable(method):
        return None
    try:
        return method()
    except Exception:
        logger.debug("message loop diagnostic: %s failed", name, exc_info=True)
        return None


def _pointer_size(emu: Any) -> int:
    try:
        return int(emu.get_ptr_size())
    except Exception:
        logger.debug("message loop diagnostic: pointer size unavailable", exc_info=True)
        return 0


def _safe_read(emu: Any, address: Any, size: int = MESSAGE_LOOP_MAX_PROBE_BYTES) -> dict[str, Any]:
    """Best-effort bounded memory read; failures become explicit fields."""
    address_int = _int_value(address)
    if address_int is None or address_int < 0 or size <= 0:
        return {"available": False, "error": "invalid_address"}
    try:
        data = bytes(emu.mem_read(address_int, min(size, MESSAGE_LOOP_MAX_PROBE_BYTES)))
    except Exception as exc:
        return {"available": False, "error": type(exc).__name__}
    return {"available": True, "error": None, "bytes": data}


def _last_error_value(emu: Any) -> int | None:
    value = _safe_call(emu, "get_last_error")
    return _int_value(value)


def _last_error_record(before: Any, after: Any) -> dict[str, Any]:
    before_int = _int_value(before)
    after_int = _int_value(after)
    changed = None
    if before_int is not None and after_int is not None:
        changed = before_int != after_int
    return {
        "before": hex_value(before_int),
        "after": hex_value(after_int),
        "changed": changed,
        "policy": "predicate_bool_leaves_last_error_unchanged",
    }


def _thread_state(emu: Any) -> dict[str, Any]:
    thread = _safe_call(emu, "get_current_thread")
    if thread is None:
        return {"available": False, "tid": None, "pid": None}
    process = _safe_attr(thread, "process")
    return {
        "available": True,
        "tid": _int_value(_safe_attr(thread, "id")),
        "pid": _int_value(_safe_attr(process, "id")),
    }


def _message_queue_state(emu: Any) -> dict[str, Any]:
    thread = _safe_call(emu, "get_current_thread")
    queue = _safe_attr(thread, "message_queue")
    if queue is None:
        return {
            "available": False,
            "length": None,
            "idle_policy": {"max_idle_wakeups": None, "idle_wakeups": None},
        }
    policy = _safe_attr(queue, "idle_policy")
    try:
        length = len(queue)
    except Exception:
        length = None
    return {
        "available": True,
        "length": length,
        "idle_policy": {
            "max_idle_wakeups": _int_value(_safe_attr(policy, "max_idle_wakeups")),
            "idle_wakeups": _int_value(_safe_attr(policy, "idle_wakeups")),
        },
    }


def _message_view(emu: Any, lp_msg: Any) -> dict[str, Any]:
    """Read the guest MSG structure the call received, bounded and read-only."""
    pointer = _int_value(lp_msg)
    view: dict[str, Any] = {
        "available": False,
        "address": hex_value(pointer),
        "readable": False,
        "error": None,
        "fields": None,
        "message_name": None,
    }
    if pointer is None or pointer <= 0:
        view["error"] = "null_pointer"
        return view
    probe = _safe_read(emu, pointer, MESSAGE_LOOP_MAX_PROBE_BYTES)
    if not probe["available"]:
        view["error"] = probe["error"]
        return view
    ptr_size = _pointer_size(emu)
    if ptr_size <= 0:
        view["error"] = "unknown_pointer_size"
        return view
    try:
        msg = u32defs.MSG(ptr_size)
        msg = emu.mem_cast(msg, pointer)
        fields = {
            "hwnd": int(msg.hwnd or 0),
            "message": int(msg.message or 0),
            "wparam": int(msg.wParam or 0),
            "lparam": int(msg.lParam or 0),
            "time": int(msg.time or 0),
            "point_x": int(msg.pt_x or 0),
            "point_y": int(msg.pt_y or 0),
        }
    except Exception as exc:
        view["error"] = type(exc).__name__
        return view
    view.update(
        {
            "available": True,
            "readable": True,
            "fields": fields,
            "message_name": _MESSAGE_NAMES.get(fields["message"]),
        }
    )
    return view


def _run_ending_state(emu: Any) -> tuple[bool, str | None]:
    """
    Return (run is ending after this call, error type if any).

    API handlers can end a run either through ``end_run`` (``is_run_complete``)
    or by recording ``curr_run.error`` and letting the run loop complete the
    run (the GUI idle-policy path). Both count as run-ending for this call.
    """
    run = _safe_attr(emu, "curr_run")
    error = _safe_attr(run, "error")
    ending = bool(_safe_attr(emu, "is_run_complete")) or error is not None
    error_type = None
    if error is not None:
        raw_type = _safe_attr(error, "type")
        if raw_type is not None:
            error_type = _bounded_text(raw_type)
    return ending, error_type


def _sequence_record(
    observation: dict[str, Any],
    *,
    queue_length: int | None,
    idle_wakeups: int | None,
    run_ending: bool,
) -> dict[str, Any]:
    message = observation.get("message") or {}
    fields = message.get("fields") or {}
    return {
        "api": observation.get("api"),
        "return_value": observation.get("return_value"),
        "message": fields.get("message"),
        "queue_length": queue_length,
        "idle_wakeups": idle_wakeups,
        "run_ending": run_ending,
    }


def _append_sequence(emu: Any, record: dict[str, Any]) -> dict[str, Any]:
    """Keep a bounded per-emulator message-loop sequence (diagnostic state only)."""
    tail = getattr(emu, "_fx010_message_loop_tail", None)
    if not isinstance(tail, list):
        tail = None
        try:
            tail = []
            emu._fx010_message_loop_tail = tail
        except Exception:
            tail = None
    count = _int_value(_safe_attr(emu, "_fx010_message_loop_count")) or 0
    count += 1
    try:
        emu._fx010_message_loop_count = count
    except Exception:
        pass
    previous = tail[-1] if tail else None
    if tail is not None:
        tail.append(dict(record))
        if len(tail) > MAX_SEQUENCE_ENTRIES:
            del tail[: -MAX_SEQUENCE_ENTRIES]
        entries = [dict(entry) for entry in tail if isinstance(entry, dict)]
    else:
        entries = [dict(record)]
    return {
        "index": count,
        "previous_api": previous.get("api") if isinstance(previous, dict) else None,
        "previous_return_value": previous.get("return_value") if isinstance(previous, dict) else None,
        "tail": entries,
    }


def message_observation(
    emu: Any,
    api_name: Any,
    argv: Any,
    return_value: Any,
    *,
    call_pc: Any = None,
) -> dict[str, Any] | None:
    """
    Describe one handler-based GUI message-loop call.

    Returns ``None`` for every API other than ``GetMessageA/W`` and
    ``DispatchMessageA/W`` so unrelated calls keep their previous report
    fields.  The returned dict is JSON-safe and bounded.
    """
    name = _bounded_text(api_name) or ""
    short_name = name.rsplit(".", 1)[-1].lower()
    is_get_message = short_name in _HANDLER_GET_MESSAGE_APIS
    is_dispatch = short_name in _HANDLER_DISPATCH_MESSAGE_APIS
    if not (is_get_message or is_dispatch):
        return None

    values = list(argv or [])
    while len(values) < 4:
        values.append(None)
    lp_msg, h_wnd, filter_min, filter_max = values[:4]

    run_ending, run_error = _run_ending_state(emu)
    msg_view = _message_view(emu, lp_msg)
    message_fields = msg_view.get("fields") or {}
    message = message_fields.get("message")

    if is_get_message:
        if run_ending:
            return_meaning = "run_ending_empty_queue"
        elif message == _WM_QUIT:
            return_meaning = "wm_quit"
        elif message == _WM_NULL:
            return_meaning = "wm_null_idle_wakeup"
        else:
            return_meaning = "message_delivered"
        lp_msg_write = (
            "skipped_by_run_ending"
            if run_ending
            else ("written" if _int_value(lp_msg) else "skipped_null_pointer")
        )
        arguments = {
            "lp_msg": hex_value(_int_value(lp_msg)),
            "h_wnd": hex_value(_int_value(h_wnd)),
            "filter_min": hex_value(_int_value(filter_min)),
            "filter_max": hex_value(_int_value(filter_max)),
        }
    else:
        return_meaning = "lresult"
        lp_msg_write = "read_only"
        arguments = {"lp_msg": hex_value(_int_value(lp_msg))}
    msg_view["lp_msg_write"] = lp_msg_write

    queue_state = _message_queue_state(emu)
    observation: dict[str, Any] = {
        "kind": MESSAGE_OBSERVATION_KIND,
        "schema_version": MESSAGE_LOOP_SCHEMA_VERSION,
        "api": name,
        "domain": "gui_message_loop",
        "handler_family": "GetMessage" if is_get_message else "DispatchMessage",
        "arguments": arguments,
        "return_value": hex_value(_int_value(return_value)),
        "return_meaning": return_meaning,
        "run_ending": run_ending,
        "run_error": run_error,
        "message": msg_view,
        "message_queue": queue_state,
        "thread": _thread_state(emu),
        "last_error": hex_value(_last_error_value(emu)),
        "caller": {
            # The dispatch layer knows the call site exactly; direct builder
            # callers fall back to the emulator's previous PC.
            "call_pc": hex_value(_int_value(call_pc) if call_pc is not None else _safe_attr(emu, "prev_pc")),
            "pc": hex_value(_safe_call(emu, "get_pc")),
            "prev_pc": hex_value(_safe_attr(emu, "prev_pc")),
            "return_address": hex_value(_safe_call(emu, "get_ret_address")),
        },
    }
    idle_policy = queue_state.get("idle_policy") or {}
    observation["sequence"] = _append_sequence(
        emu,
        _sequence_record(
            observation,
            queue_length=queue_state.get("length"),
            idle_wakeups=idle_policy.get("idle_wakeups"),
            run_ending=run_ending,
        ),
    )
    return observation


def _acl_view(emu: Any, p_acl: Any) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return (pointer evidence, ACL header) for an ``IsValidAcl`` argument."""
    pointer = _int_value(p_acl)
    mapping = api_diagnostics.address_map_info(emu, pointer)
    evidence: dict[str, Any] = {
        "value": hex_value(pointer),
        "mapped": bool(mapping.get("mapped")),
        "mapping": mapping,
        "readable": False,
        "read_error": None,
        "acl": None,
    }
    if pointer is None or pointer <= 0:
        evidence["read_error"] = "null_pointer"
        return evidence, None
    read = _safe_read(emu, pointer, MAX_ACL_BYTES)
    if not read["available"]:
        evidence["read_error"] = read["error"]
        return evidence, None
    data = read["bytes"][:MAX_ACL_BYTES]
    evidence["readable"] = True
    if len(data) < MAX_ACL_BYTES:
        return evidence, None
    acl = {
        "available": True,
        "revision": data[0],
        "sbz1": data[1],
        "size": int.from_bytes(data[2:4], "little"),
        "ace_count": int.from_bytes(data[4:6], "little"),
        "sbz2": int.from_bytes(data[6:8], "little"),
    }
    evidence["acl"] = acl
    return evidence, acl


def _is_signature_predicate_api(dll: Any, name: Any) -> bool:
    dll_text = _bounded_text(dll) or ""
    name_text = _bounded_text(name) or ""
    try:
        normalized_dll = sigdb.normalize_dll(dll_text)
    except Exception:
        normalized_dll = dll_text.lower()
    return (
        normalized_dll == _SIGNATURE_PREDICATE_DLL
        and name_text.lower() == _SIGNATURE_PREDICATE_API
    )


def signature_predicate_observation(
    emu: Any,
    dll: Any,
    name: Any,
    sig: Any,
    argv: Any,
    return_value: Any,
    call_pc: Any,
    *,
    last_error_before: Any = None,
) -> dict[str, Any] | None:
    """
    Describe a signature-emulated ``advapi32.IsValidAcl`` call.

    Returns ``None`` for every other signature/hook API so unrelated report
    fields are unchanged.  ``last_error_before`` is the thread LastError just
    before the BOOL policy was applied; the current value is read again here.
    """
    if not _is_signature_predicate_api(dll, name):
        return None
    values = list(argv or ())
    p_acl = values[0] if values else None
    params = list(_safe_attr(sig, "params") or [])
    argument_name = _bounded_text(_safe_attr(params[0], "name")) if params else None
    pointer_evidence, acl = _acl_view(emu, p_acl)
    pointer_evidence["acl"] = acl
    try:
        bool_semantics = sigdb.bool_return_semantics(str(dll), str(name), sig)
    except Exception:
        bool_semantics = sigdb.BOOL_SEMANTICS_PREDICATE
    return_int = _int_value(return_value)
    observation: dict[str, Any] = {
        "kind": PREDICATE_OBSERVATION_KIND,
        "schema_version": MESSAGE_LOOP_SCHEMA_VERSION,
        "api": f"{_bounded_text(dll)}.{_bounded_text(name)}",
        "domain": "advapi32_predicate_bool",
        "emulated_from_signature": True,
        "signature_source": _bounded_text(_safe_attr(sig, "source")),
        "signature_return_kind": _bounded_text(_safe_attr(sig, "ret_kind")),
        "signature_set_last_error": bool(_safe_attr(sig, "set_last_error")),
        "bool_semantics": bool_semantics,
        "return_value": hex_value(return_int),
        "return_is_false": None if return_int is None else return_int == 0,
        "arguments": {
            "argument_name": argument_name or "pAcl",
            "p_acl": pointer_evidence["value"],
            "null_pointer": bool(pointer_evidence["read_error"] == "null_pointer"),
        },
        "pointer": pointer_evidence,
        "last_error": _last_error_record(last_error_before, _last_error_value(emu)),
        "caller": {
            "call_pc": hex_value(_int_value(call_pc)),
            "pc": hex_value(_safe_call(emu, "get_pc")),
            "return_address": hex_value(_safe_call(emu, "get_ret_address")),
        },
        "known_limitation": KNOWN_LIMITATION_VALID_ACL_TRUE,
    }
    _log_observation(observation)
    return observation


def merge_observations(primary: Any, extra: Any) -> dict[str, Any] | None:
    """
    Combine a pre-existing observation with the new one without losing fields.

    The FX-010 target APIs and the FX-004/FX-015 APIs are disjoint, so in
    practice one side is ``None``; when both exist, the new trace is nested
    under :data:`MERGE_KEY`.
    """
    if not isinstance(extra, dict):
        return primary if isinstance(primary, dict) else None
    if not isinstance(primary, dict):
        return extra
    merged = dict(primary)
    merged[MERGE_KEY] = extra
    return merged


def attach(ctx: Any, observation: Any) -> None:
    """Attach one observation to an ``ApiContext``/dict without affecting behaviour."""
    if not isinstance(observation, dict):
        return
    try:
        existing = ctx.get("_api_observation") if isinstance(ctx, dict) else getattr(ctx, "_api_observation", None)
        if isinstance(existing, dict):
            existing[MERGE_KEY] = observation
        elif isinstance(ctx, dict):
            ctx["_api_observation"] = observation
        else:
            ctx._api_observation = observation
        _log_observation(observation)
    except Exception:
        logger.debug("message loop diagnostic: observation attachment failed", exc_info=True)


def attach_handler_observation(
    emu: Any,
    ctx: Any,
    api_name: Any,
    argv: Any,
    return_value: Any,
    *,
    call_pc: Any = None,
) -> dict[str, Any] | None:
    """
    Build and attach the message-loop observation after a handler returned.

    Reporting only: the handler already resolved ``return_value``, and this
    function never raises into the dispatch path.  ``call_pc`` is the guest
    call site from the dispatch layer, when it is known.
    """
    try:
        observation = message_observation(emu, api_name, argv, return_value, call_pc=call_pc)
        if observation is None:
            return None
        attach(ctx, observation)
        return observation
    except Exception:
        logger.debug("message loop diagnostic: handler observation failed", exc_info=True)
        return None


def _log_observation(observation: dict[str, Any]) -> None:
    if not logger.isEnabledFor(logging.INFO):
        return
    try:
        logger.info(
            "message-loop-diagnostic %s",
            json.dumps(observation, ensure_ascii=False, sort_keys=True),
        )
    except Exception:
        logger.debug("message loop diagnostic: observation not JSON-serializable", exc_info=True)


__all__ = [
    "KNOWN_LIMITATION_VALID_ACL_TRUE",
    "MAX_ACL_BYTES",
    "MESSAGE_LOOP_MAX_PROBE_BYTES",
    "MAX_SEQUENCE_ENTRIES",
    "MERGE_KEY",
    "MESSAGE_OBSERVATION_KIND",
    "PREDICATE_OBSERVATION_KIND",
    "MESSAGE_LOOP_SCHEMA_VERSION",
    "attach",
    "attach_handler_observation",
    "hex_value",
    "merge_observations",
    "message_observation",
    "signature_predicate_observation",
]
