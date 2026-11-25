"""
FX-007 diagnostic contract tests: PEB.ProcessHeap and CRT handler ABI/width.

The work order is ``mode=diagnostic`` (``api_utility_class/subclass = CRT/unknown``):
it asks for evidence only, never a behaviour change.  The four frozen
sub-mechanisms are:

* SIM-07: ``_DllMain@12`` walks ``fs:[0x30] -> [eax+0x18] (PEB.ProcessHeap)
  -> [eax+0xC]`` and ``PEB.ProcessHeap`` is NULL; ``msvcrt._initterm`` is only
  the last API.
* SIM-08: the ``msvcrt._ftol`` handler declares ``argc=1`` / cdecl, while the
  real x86 ``_ftol`` takes its double from x87 ST0 and has no stack argument.
* SIM-15: ``pncrt!malloc`` has no handler and no signature, so the engine stubs
  it (return 1) and the guest stores through 0x1.
* SIM-18: ``ntohs``/``htons`` take a ``u_short`` and ``memset`` takes a
  ``size_t``; the old baseline did not truncate/limit them and Python raised
  ``OverflowError``.

These tests fail against the pre-FX-007 implementation (no
``crt_abi_diagnostic`` observation and no ``sigdb.explain_lookup``).  Each
"observation" test also asserts the pre-existing return/memory/exception
semantics are unchanged, so the instrumentation cannot hide or alter a
behaviour.

Observation contract
--------------------
* ``kind="crt_abi_diagnostic"``, ``schema_version=1``.
* Attached through the existing ``ctx["_api_observation"]`` channel, which the
  engine reports as ``ApiEvent.observation`` and merges into
  ``ErrorInfo.diagnostics["api_observation"]`` on the handler-error path.
* Read-only: no handler return value, page permission, exception dispatch or
  control-flow change; no sample/address/family special cases.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Generator

import pytest

from speakeasy import Speakeasy
from speakeasy.profiler import GuestCallbackFrame
from speakeasy.winenv import arch as e_arch
from speakeasy.winenv.api import sigdb
from speakeasy.winenv.api.api import NO_CONTEXT, ApiContext, HandlerArgs
from tests.handler_harness import alloc, get_win32_emu, start_process

OBSERVATION_KIND = "crt_abi_diagnostic"
SCHEMA_VERSION = 1
FPSW = e_arch.X86_REG_FPSW


def _observation(ctx) -> dict:
    observation = ctx.get("_api_observation")
    assert isinstance(observation, dict), "handler attached no diagnostic observation"
    assert observation["kind"] == OBSERVATION_KIND
    assert observation["schema_version"] == SCHEMA_VERSION
    # Every observation must be report-safe.
    json.dumps(observation, allow_nan=False)
    return observation


def _invoke(se: Speakeasy, dll: str, name: str, argv: list[int]):
    """
    Call a handler with the context and frame that dispatch builds.

    Returns ``(return_value, context, exception)``; the context is returned even
    when the handler raises, so the error-path observation can be checked.
    """
    emu = se.emu
    mod, func_attrs = emu.get_api_handler(dll, name)
    assert func_attrs, f"no handler for {dll}!{name}"
    _, func, argc, conv, _ = func_attrs
    assert argc == len(argv)
    sig = emu.get_handler_signature(dll, name, argc)
    if sig is None:
        args = HandlerArgs.from_slots(argv)
    else:
        args = HandlerArgs.from_signature(
            sig, emu.get_ptr_size(), emu._render_signature_args(sig, argv), argv
        )
    ctx = ApiContext(func_name=f"{dll}.{name}", args=args)
    previous = emu._active_api_frame
    frame = GuestCallbackFrame(emu.get_stack_ptr(), return_address=0)
    emu._active_api_frame = frame
    exception = None
    rv = None
    try:
        rv = func(mod, emu, list(argv), ctx)
        if isinstance(rv, Generator):
            from speakeasy.windows import guest_callbacks

            rv = guest_callbacks.start_api_handler(emu, frame, rv)
    except Exception as exc:
        exception = exc
    finally:
        emu._active_api_frame = previous
    return rv, ctx, exception


def _double_bits(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def _push_st0(se: Speakeasy, value: float) -> None:
    se.emu.push_fpu_double(_double_bits(value))


def _peb_of(se: Speakeasy):
    emu = get_win32_emu(se)
    process = emu.get_current_process()
    assert process is not None and process.peb is not None
    return process.peb


def _set_process_heap(se: Speakeasy, heap_address: int) -> None:
    peb = _peb_of(se)
    peb.object.ProcessHeap = heap_address
    peb.write_back()


# ---------------------------------------------------------------------------
# PEB.ProcessHeap evidence on the CRT initializer table (SIM-07)
# ---------------------------------------------------------------------------


def test_initterm_observation_records_process_heap_and_table(dll_emu):
    se = dll_emu
    start_process(se)
    heap = alloc(se, b"\xcc" * 0x40)
    se.mem_write(heap + 0xC, (2).to_bytes(4, "little"))
    _set_process_heap(se, heap)
    table = alloc(se, b"\x00" * 16)

    rv, ctx, exception = _invoke(se, "msvcrt", "_initterm", [table, table])

    # Behaviour invariant: an empty initializer table still returns 0.
    assert exception is None
    assert rv == 0
    observation = _observation(ctx)
    assert observation["api"] == "msvcrt._initterm"
    assert observation["diagnostic"] == "initializer_table"

    process_heap = observation["process_heap"]
    assert process_heap["available"] is True
    assert process_heap["process_heap"] == f"0x{heap:x}"
    assert process_heap["process_heap_object_value"] == f"0x{heap:x}"
    assert process_heap["process_heap_memory_value"]["available"] is True
    assert process_heap["process_heap_memory_value"]["value"] == f"0x{heap:x}"
    assert process_heap["peb_address"] == f"0x{_peb_of(se).address:x}"
    assert process_heap["process_heap_field_offset"] is not None
    plus_c = process_heap["process_heap_plus_0xc"]
    assert plus_c["available"] is True
    assert plus_c["read"]["value"] == "0x2"

    initializers = observation["initializer_table"]
    assert initializers["pfbegin"] == f"0x{table:x}"
    assert initializers["pfend"] == f"0x{table:x}"
    assert initializers["entry_count"] == 0
    assert initializers["entry_size"] == 4


def test_initterm_null_process_heap_counterexample(dll_emu):
    se = dll_emu
    start_process(se)
    peb = _peb_of(se)
    # The emulator's default PEB has no ProcessHeap, which is the frozen SIM-07 gap.
    assert int(peb.object.ProcessHeap) == 0
    table = alloc(se, b"\x00" * 16)

    rv, ctx, exception = _invoke(se, "msvcrt", "_initterm", [table, table])

    assert exception is None
    assert rv == 0
    process_heap = _observation(ctx)["process_heap"]
    assert process_heap["process_heap"] == "0x0"
    assert process_heap["process_heap_object_value"] == "0x0"
    assert process_heap["process_heap_plus_0xc"]["available"] is False
    assert process_heap["process_heap_plus_0xc"]["reason"] == "null_process_heap"


# ---------------------------------------------------------------------------
# _ftol x87/stack ABI evidence (SIM-08)
# ---------------------------------------------------------------------------


def test_ftol_observation_records_st0_and_stack_argument(dll_emu):
    se = dll_emu
    _push_st0(se, 1.5)
    fpsw_before = se.emu.reg_read(FPSW)

    rv, ctx, exception = _invoke(se, "msvcrt", "_ftol", [7])

    # Behaviour invariant: the handler keeps reading the stack slot; it does not
    # pop or consume ST0.
    assert exception is None
    assert rv == 7
    assert se.emu.reg_read(FPSW) == fpsw_before
    observation = _observation(ctx)
    assert observation["diagnostic"] == "ftol_abi"
    abi = observation["ftol_abi"]
    assert abi["declared_argc"] == 1
    assert abi["calling_convention"] == "cdecl"
    assert abi["stack_argument"] == "0x7"
    assert abi["stack_argument_conversion"] == 7
    st0 = abi["x87_st0"]
    assert st0["available"] is True
    assert st0["double_bits"] == f"0x{_double_bits(1.5):x}"
    assert st0["is_nan"] is False
    assert st0["is_infinite"] is False
    # msvcrt! _ftol has no signature declaration, which is why the handler's
    # argc/ABI cannot be cross-checked from the database.
    assert observation["signature"]["available"] is False


def test_ftol_nan_counterexample_keeps_stack_argument_result(dll_emu):
    se = dll_emu
    _push_st0(se, float("nan"))

    rv, ctx, exception = _invoke(se, "msvcrt", "_ftol", [3])

    assert exception is None
    assert rv == 3
    st0 = _observation(ctx)["ftol_abi"]["x87_st0"]
    assert st0["is_nan"] is True
    assert st0["value"] == "nan"


# ---------------------------------------------------------------------------
# memset count width evidence (SIM-18)
# ---------------------------------------------------------------------------


def test_memset_observation_records_count_and_keeps_fill(dll_emu):
    se = dll_emu
    buf = alloc(se, b"\xcc" * 5)

    rv, ctx, exception = _invoke(se, "msvcrt", "memset", [buf, 0x41, 4])

    assert exception is None
    assert rv == buf
    assert se.mem_read(buf, 5) == b"\x41\x41\x41\x41\xcc"
    observation = _observation(ctx)
    assert observation["diagnostic"] == "memset_arguments"
    arguments = observation["memset_arguments"]
    assert arguments["dest"] == f"0x{buf:x}"
    assert arguments["value"] == "0x41"
    assert arguments["count"] == "0x4"
    assert arguments["fill_byte"] == "0x41"
    assert arguments["count_fits_index"] is True
    assert arguments["count_overflows_index"] is False
    # msvcrt! memset has no signature declaration in the bundled database.
    assert observation["signature"]["available"] is False


@pytest.mark.parametrize("emu_name", ["dll_emu", "dll64_emu"])
def test_memset_overwide_count_keeps_overflow_error(request, emu_name):
    se = request.getfixturevalue(emu_name)
    buf = alloc(se, b"\xcc" * 5)

    rv, ctx, exception = _invoke(se, "msvcrt", "memset", [buf, 0x41, 1 << 64])

    # Behaviour invariant: the existing Python conversion still raises, and the
    # destination buffer is not written.
    assert rv is None
    assert isinstance(exception, OverflowError)
    assert se.mem_read(buf, 5) == b"\xcc" * 5
    arguments = _observation(ctx)["memset_arguments"]
    assert arguments["count"] == f"0x{1 << 64:x}"
    assert arguments["count_fits_index"] is False
    assert arguments["count_overflows_index"] is True
    assert arguments["count_slot_bits"] in (32, 64)


# ---------------------------------------------------------------------------
# ntohs/htons 16-bit width evidence (SIM-18)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("api", ["ntohs", "htons"])
@pytest.mark.parametrize(
    "raw, expected, truncated",
    [
        (0x1FFFF, 0xFFFF, True),
        (0x1234, 0x3412, False),
        (0xFFFF, 0xFFFF, False),
        (0x0, 0x0, False),
    ],
)
def test_byte_order_observation_records_16bit_truncation(dll_emu, api, raw, expected, truncated):
    se = dll_emu

    rv, ctx, exception = _invoke(se, "ws2_32", api, [raw])

    # Behaviour invariant: the handler masks to 16 bits before the socket swap.
    assert exception is None
    assert rv == expected
    observation = _observation(ctx)
    assert observation["diagnostic"] == "byte_order"
    byte_order = observation["byte_order"]
    assert byte_order["raw_value"] == f"0x{raw:x}"
    assert byte_order["parameter_width_bits"] == 16
    assert byte_order["low16"] == f"0x{raw & 0xFFFF:x}"
    assert byte_order["truncated"] is truncated
    assert byte_order["return_value"] == f"0x{expected:x}"
    signature = observation["signature"]
    assert signature["available"] is True
    assert signature["parameters"][0]["name"] == ("netshort" if api == "ntohs" else "hostshort")
    assert signature["parameters"][0]["code"] == "u16"
    assert signature["parameters"][0]["bits"] == 16
    assert signature["returns"]["code"] == "u16"


def test_byte_order_observation_amd64_pointer_size(dll64_emu):
    """The same observation is pointer-size driven on the AMD64 fixture."""
    se = dll64_emu
    start_process(se)

    rv, ctx, exception = _invoke(se, "ws2_32", "ntohs", [0x1FFFF])

    assert exception is None
    assert rv == 0xFFFF
    observation = _observation(ctx)
    assert observation["architecture"] == "x64"
    assert observation["pointer_size"] == 8
    process_heap = observation["process_heap"]
    assert process_heap["available"] is True
    assert process_heap["process_heap_field_offset"] == "0x30"
    byte_order = observation["byte_order"]
    assert byte_order["raw_slot_bits"] == 64
    assert byte_order["parameter_width_bits"] == 16
    assert byte_order["truncated"] is True


# ---------------------------------------------------------------------------
# malloc request/return evidence (SIM-15 support)
# ---------------------------------------------------------------------------


def test_malloc_observation_records_requested_size_and_block(dll_emu):
    se = dll_emu

    rv, ctx, exception = _invoke(se, "msvcrt", "malloc", [0x80])

    assert exception is None
    assert rv
    observation = _observation(ctx)
    assert observation["diagnostic"] == "malloc_result"
    result = observation["malloc_result"]
    assert result["requested_size"] == "0x80"
    assert result["return_value"] == f"0x{rv:x}"
    assert result["returned_status"] == "mapped"
    assert result["returned_mapping"]["mapped"] is True
    assert observation["signature"]["available"] is False


def test_pncrt_malloc_has_no_handler_or_signature(dll_emu):
    """The stub that returns BOOL 1 is explained by the absent handler/declaration."""
    se = dll_emu
    emu = get_win32_emu(se)

    assert emu.get_api_handler("pncrt", "malloc") == (None, None)
    assert emu.lookup_api_signature("pncrt", "malloc") is None
    assert emu.has_api_signature("pncrt", "malloc") is False
    # The real msvcrt handler is unaffected and still carries argc=1.
    mod, attrs = emu.get_api_handler("msvcrt", "malloc")
    assert mod is not None and attrs is not None
    assert attrs[2] == 1


# ---------------------------------------------------------------------------
# Signature provenance: explain_lookup (pncrt.malloc / widths)
# ---------------------------------------------------------------------------


def test_sigdb_explain_lookup_reports_sources_and_parameters():
    db = sigdb.get_default_database()
    if not db.available:
        pytest.skip("bundled signature database not generated")

    explanation = db.explain_lookup("ws2_32", "ntohs", "x86")
    assert explanation["found"] is True
    assert explanation["matched_source"] == "win32metadata"
    assert explanation["normalized_dll"] == "ws2_32"
    assert explanation["signature"]["parameters"][0]["name"] == "netshort"
    assert explanation["signature"]["parameters"][0]["code"] == "u16"
    assert explanation["signature"]["parameters"][0]["bits"] == 16
    assert explanation["signature"]["returns"]["code"] == "u16"
    assert explanation["signature"]["calling_convention"] == "stdcall"
    assert any(source["found"] for source in explanation["sources"])

    for dll, func in (("pncrt", "malloc"), ("msvcrt", "memset"), ("msvcrt", "_ftol")):
        missing = db.explain_lookup(dll, func, "x86")
        assert missing["found"] is False, f"{dll}!{func} unexpectedly declared"
        assert missing["signature"] is None
        assert all(source["found"] is False for source in missing["sources"])

    # Counterexample: a name that no source declares.
    unknown = db.explain_lookup("msvcrt", "ThisExportDoesNotExist", "x86")
    assert unknown["found"] is False


def test_sigdb_lookup_unchanged_by_explain():
    db = sigdb.get_default_database()
    if not db.available:
        pytest.skip("bundled signature database not generated")

    ntohs = db.lookup("ws2_32", "ntohs", "x86")
    assert ntohs is not None
    before = (ntohs.name, ntohs.dll, ntohs.ret, ntohs.conv, tuple((p.name, p.code) for p in ntohs.params))
    db.explain_lookup("ws2_32", "ntohs", "x86")
    after_sig = db.lookup("ws2_32", "ntohs", "x86")
    after = (
        after_sig.name,
        after_sig.dll,
        after_sig.ret,
        after_sig.conv,
        tuple((p.name, p.code) for p in after_sig.params),
    )
    assert after == before
    assert db.lookup("pncrt", "malloc", "x86") is None
    assert db.lookup("pncrt", "malloc", "x86") is None


# ---------------------------------------------------------------------------
# Shared-context safety
# ---------------------------------------------------------------------------


def test_observation_not_attached_to_shared_no_context(dll_emu):
    """A handler called with NO_CONTEXT must not leak evidence into the shared dict."""
    se = dll_emu
    mod, attrs = se.emu.get_api_handler("ws2_32", "ntohs")
    _, func, _, _, _ = attrs

    assert "_api_observation" not in NO_CONTEXT
    rv = func(mod, se.emu, [0x1FFFF], NO_CONTEXT)
    assert rv == 0xFFFF
    assert "_api_observation" not in NO_CONTEXT
