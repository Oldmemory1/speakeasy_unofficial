"""FX-007 diagnostic contract: GetModuleHandle(A/W) request, lookup and LastError evidence.

The round2 work order classifies ``kernel32.GetModuleHandleA`` returning 0 followed by a
``pc=address=0x0`` fetch as ``Loader / Loader.getmodulehandle`` and asks for evidence only:

* the requested module name or NULL,
* the lookup kind/stage and result (found / not found / miss reason),
* the returned HMODULE,
* the LastError before and after the call,
* caller context (the evidence gap also names "caller intent"),

so that a 0 return can be told apart from the NULL-name semantics (which returns the
current process image base).  Handler return values, the module table, page permissions,
exception dispatch and control flow must not change; an existing observation from the
shared ``GetModuleHandleEx`` handler must be preserved.

The tests fail against the pre-FX-007 implementation (no GetModuleHandle observation at
all) and pass once the read-only observation is attached.  The kind/schema below are the
existing loader module-trace contract, which this FX extends with new fields.
"""

from __future__ import annotations

import json
import lzma
from pathlib import Path

import pytest

from speakeasy import Speakeasy
from speakeasy.profiler import Run
from tests.handler_harness import start_process

OBSERVATION_KIND = "module_trace_diagnostic"
SCHEMA_VERSION = 1
DOMAIN = "loader_module_handle"

ERROR_INVALID_PARAMETER = 87

_NEXT_PAGE = [0x1E800000]

# The representative sample passes a stack slot that holds this DWORD; its little-endian
# bytes (01 20 40 00) form the C string "\x01 @" - a non-NULL garbage module name.
SAMPLE_STACK_SLOT_DWORD = 0x402001
SAMPLE_GARBAGE_NAME = "\x01 @"

# Unmapped in the pytest engine layout; used by the LoadLibraryA counterexample path.
COUNTEREXAMPLE_UNMAPPED_POINTER = 0xCD772006


@pytest.fixture
def engine(config):
    """Speakeasy with the test DLL loaded and a current process/thread."""
    se = Speakeasy(config=config)
    try:
        se.load_module(data=_dll_bytes())
        se.emu.curr_run = Run()
        start_process(se)
        yield se
    finally:
        se.shutdown()


def _dll_bytes() -> bytes:
    with lzma.open(Path(__file__).resolve().parent / "bins" / "dll_test_x86.dll.xz") as fh:
        return fh.read()


def _kernel32(emu):
    return emu.api.load_api_handler("kernel32")


def _alloc_bytes(emu, data: bytes, tag: str = "fx007.test") -> int:
    base = _NEXT_PAGE[0]
    _NEXT_PAGE[0] += 0x1000
    addr = emu.mem_map(0x1000, base=base, tag=tag)
    emu.mem_write(addr, data)
    return addr


def _alloc_ansi(emu, text: str) -> int:
    return _alloc_bytes(emu, text.encode("ascii") + b"\x00", tag="fx007.test.ansi")


def _alloc_wide(emu, text: str) -> int:
    return _alloc_bytes(emu, text.encode("utf-16le") + b"\x00\x00", tag="fx007.test.wide")


def _call_get_module_handle(emu, lp_module_name: int, func_name: str):
    ctx = {"func_name": func_name}
    rv = _kernel32(emu).GetModuleHandle(emu, [lp_module_name], ctx)
    return rv, ctx


def _observation(ctx):
    observation = ctx.get("_api_observation")
    assert isinstance(observation, dict), "handler attached no diagnostic observation"
    return observation


def _assert_common(observation, api_name: str) -> None:
    assert observation["kind"] == OBSERVATION_KIND
    assert observation["schema_version"] == SCHEMA_VERSION
    assert observation["api"] == api_name
    assert observation["domain"] == DOMAIN
    assert observation["handler"] == "kernel32.GetModuleHandle"
    for key in (
        "lp_module_name_raw",
        "lp_module_name",
        "request_kind",
        "null_semantics",
        "module_table_before",
        "caller",
        "last_error_before",
        "return_value",
        "found",
        "lookup_kind",
        "lookup_stage",
        "normalized_name",
        "normalized_path",
        "matched_module",
        "miss_reason",
        "last_error_after",
        "last_error_unchanged",
    ):
        assert key in observation, f"missing observation field {key!r}"
    assert "registers" in observation["caller"]
    # The whole observation must survive the report's JSON serialization.
    json.dumps(observation, ensure_ascii=False)


# ---------------------------------------------------------------------------
# NULL name: returns the current process image base, not NULL
# ---------------------------------------------------------------------------


def test_null_name_returns_process_base_and_reports_null_semantics(engine):
    emu = engine.emu
    proc = emu.get_current_process()
    proc_base = proc.base
    assert proc_base

    rv, ctx = _call_get_module_handle(emu, 0, "kernel32.GetModuleHandleA")

    # Behaviour baseline: NULL still returns the current process image base.
    assert rv == proc_base

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lp_module_name_raw"] == "0x0"
    assert observation["lp_module_name"] is None
    assert observation["request_kind"] == "null"
    assert observation["null_semantics"] == "current_process_image_base"
    assert observation["lookup_kind"] == "null_current_process"
    assert observation["lookup_stage"] == "current_process_base"
    assert observation["found"] is True
    assert observation["return_value"] == hex(rv)
    assert observation["matched_module"] is not None
    assert observation["matched_module"]["base"] == hex(rv)
    assert observation["miss_reason"] is None
    assert observation["last_error_before"] == observation["last_error_after"]
    assert observation["last_error_unchanged"] is True


# ---------------------------------------------------------------------------
# Loaded module name (A and W): lookup result and matched module
# ---------------------------------------------------------------------------


def test_loaded_ansi_name_reports_lookup_result(engine):
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    name_ptr = _alloc_ansi(emu, "kernel32.dll")

    rv, ctx = _call_get_module_handle(emu, name_ptr, "kernel32.GetModuleHandleA")
    assert rv == kernel32.base

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lp_module_name_raw"] == hex(name_ptr)
    assert observation["lp_module_name"] == "kernel32.dll"
    assert observation["request_kind"] == "name"
    assert observation["null_semantics"] is None
    assert observation["found"] is True
    assert observation["lookup_kind"] == "name"
    assert observation["lookup_stage"] in ("get_mod_by_name", "peb_fallback")
    assert observation["normalized_name"] == "kernel32"
    assert observation["normalized_path"] is None
    assert observation["matched_module"]["base"] == hex(kernel32.base)
    assert observation["matched_module"]["name"].lower() == "kernel32.dll"
    assert observation["return_value"] == hex(rv)
    assert observation["miss_reason"] is None
    assert observation["last_error_unchanged"] is True


def test_loaded_wide_name_decodes_request(engine):
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    name_ptr = _alloc_wide(emu, "kernel32.dll")

    rv, ctx = _call_get_module_handle(emu, name_ptr, "kernel32.GetModuleHandleW")
    assert rv == kernel32.base

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleW")
    assert observation["lp_module_name"] == "kernel32.dll"
    assert observation["request_kind"] == "name"
    assert observation["found"] is True
    assert observation["matched_module"]["base"] == hex(kernel32.base)


# ---------------------------------------------------------------------------
# Unloaded / garbage name: 0 with an explicit miss reason (the sample's case)
# ---------------------------------------------------------------------------


def test_unloaded_name_returns_zero_and_reports_miss_reason(engine):
    emu = engine.emu
    name_ptr = _alloc_ansi(emu, "fx007_definitely_not_loaded.dll")

    rv, ctx = _call_get_module_handle(emu, name_ptr, "kernel32.GetModuleHandleA")
    assert rv == 0

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lp_module_name"] == "fx007_definitely_not_loaded.dll"
    assert observation["request_kind"] == "name"
    assert observation["found"] is False
    assert observation["lookup_kind"] == "name"
    assert observation["lookup_stage"] == "not_loaded"
    assert observation["matched_module"] is None
    assert observation["miss_reason"] == "name_not_loaded"
    assert observation["return_value"] == "0x0"
    assert observation["last_error_unchanged"] is True


def test_garbage_stack_name_is_distinct_from_null_semantics(engine):
    r"""The representative sample passes a stack slot holding 0x402001 -> "\x01 @".

    The handler must still return 0, but the observation must show a non-NULL name and a
    name miss, so a consumer can distinguish it from ``GetModuleHandle(NULL)``.
    """
    emu = engine.emu
    slot = _alloc_bytes(
        emu,
        SAMPLE_STACK_SLOT_DWORD.to_bytes(4, "little"),
        tag="fx007.test.sample-slot",
    )
    # The guest passes the address of the slot; the handler reads the slot bytes as a string.
    name_ptr = slot

    rv, ctx = _call_get_module_handle(emu, name_ptr, "kernel32.GetModuleHandleA")
    assert rv == 0

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lp_module_name"] == SAMPLE_GARBAGE_NAME
    assert observation["request_kind"] == "name"
    assert observation["found"] is False
    assert observation["lookup_kind"] == "name"
    assert observation["lookup_stage"] == "not_loaded"
    assert observation["miss_reason"] == "name_not_loaded"
    assert observation["return_value"] == "0x0"
    # The raw pointer provenance is evidence, not a lookup success.
    pointer = observation["name_pointer"]
    assert pointer["address"] == hex(name_ptr)
    assert pointer["readable"] is True
    assert pointer["read_probe"].startswith("01204000")


# ---------------------------------------------------------------------------
# Full-path lookup: path branch, hit and miss
# ---------------------------------------------------------------------------


def test_path_lookup_hit_reports_path_stage(engine):
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    path_ptr = _alloc_ansi(emu, kernel32.emu_path)

    rv, ctx = _call_get_module_handle(emu, path_ptr, "kernel32.GetModuleHandleA")
    assert rv == kernel32.base

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lp_module_name"] == kernel32.emu_path
    assert observation["lookup_kind"] == "path"
    assert observation["lookup_stage"] == "path_exact"
    assert observation["normalized_path"] == kernel32.emu_path
    assert observation["found"] is True
    assert observation["matched_module"]["base"] == hex(kernel32.base)
    assert observation["miss_reason"] is None


def test_path_lookup_without_extension_still_hits(engine):
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    assert kernel32.emu_path.lower().endswith(".dll")
    path_ptr = _alloc_ansi(emu, kernel32.emu_path[:-4])

    rv, ctx = _call_get_module_handle(emu, path_ptr, "kernel32.GetModuleHandleA")
    assert rv == kernel32.base

    observation = _observation(ctx)
    assert observation["lookup_kind"] == "path"
    assert observation["normalized_path"] == kernel32.emu_path
    assert observation["found"] is True


def test_path_lookup_miss_reports_path_reason(engine):
    emu = engine.emu
    missing_path = r"C:\Windows\system32\fx007_definitely_not_loaded.dll"
    path_ptr = _alloc_ansi(emu, missing_path)

    rv, ctx = _call_get_module_handle(emu, path_ptr, "kernel32.GetModuleHandleA")
    assert rv == 0

    observation = _observation(ctx)
    _assert_common(observation, "kernel32.GetModuleHandleA")
    assert observation["lookup_kind"] == "path"
    assert observation["lookup_stage"] == "path_exact"
    assert observation["normalized_path"] == missing_path
    assert observation["found"] is False
    assert observation["matched_module"] is None
    assert observation["miss_reason"] == "path_not_loaded"
    assert observation["return_value"] == "0x0"


# ---------------------------------------------------------------------------
# Shared handler and adjacent paths must be unaffected
# ---------------------------------------------------------------------------


def test_get_module_handle_ex_keeps_its_own_observation(engine):
    """GetModuleHandleEx delegates to the shared handler; its trace must survive."""
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    name_ptr = _alloc_wide(emu, "kernel32.dll")
    ph_module = _alloc_bytes(emu, b"\x00" * 4, tag="fx007.test.ph")

    ctx = {"func_name": "kernel32.GetModuleHandleExW"}
    rv = _kernel32(emu).GetModuleHandleEx(emu, [0, name_ptr, ph_module], ctx)
    assert rv == kernel32.base

    observation = _observation(ctx)
    assert observation["kind"] == OBSERVATION_KIND
    assert observation["api"] == "kernel32.GetModuleHandleExW"
    assert observation["handler"] == "kernel32.GetModuleHandleEx"
    assert "ph_module" in observation
    # The nested shared-handler call must not replace the Ex observation.
    assert "request_kind" not in observation


def test_load_library_unmapped_name_pointer_behavior_unchanged(engine):
    """Counterexample SHA's LoadLibraryA unmapped-name behavior stays as-is."""
    emu = engine.emu
    assert emu.is_address_valid(COUNTEREXAMPLE_UNMAPPED_POINTER) is False
    assert emu.get_last_error() == 0

    ctx = {"func_name": "kernel32.LoadLibraryA"}
    rv = _kernel32(emu).LoadLibrary(emu, [COUNTEREXAMPLE_UNMAPPED_POINTER], ctx)

    # Behaviour baseline: 0 with ERROR_INVALID_PARAMETER, as in the stored sample report
    # (LoadLibraryA(name=0xcd772006) returned 0 last_error=0x57).
    assert rv == 0
    assert emu.get_last_error() == ERROR_INVALID_PARAMETER

    observation = _observation(ctx)
    assert observation["kind"] == OBSERVATION_KIND
    assert observation["domain"] == "loader_load"
    assert observation["api"] == "kernel32.LoadLibraryA"
    assert observation["lp_lib_file_name"] is None
    assert observation["return_value"] == "0x0"
    assert observation["miss_reason"] == "returned_null"
    # The GetModuleHandle fields did not leak into the LoadLibrary observation.
    assert "request_kind" not in observation
    assert "lookup_stage" not in observation


def test_get_module_handle_returns_are_unchanged_for_all_branches(engine):
    """One mixed pass: the pre-existing return contract for every branch."""
    emu = engine.emu
    kernel32 = emu.get_mod_by_name("kernel32")
    assert kernel32 is not None
    proc = emu.get_current_process()

    assert _call_get_module_handle(emu, 0, "kernel32.GetModuleHandleA")[0] == proc.base
    hit_ptr = _alloc_ansi(emu, "kernel32")
    assert _call_get_module_handle(emu, hit_ptr, "kernel32.GetModuleHandleA")[0] == kernel32.base
    miss_ptr = _alloc_ansi(emu, "fx007_definitely_not_loaded.dll")
    assert _call_get_module_handle(emu, miss_ptr, "kernel32.GetModuleHandleA")[0] == 0
    path_ptr = _alloc_ansi(emu, kernel32.emu_path)
    assert _call_get_module_handle(emu, path_ptr, "kernel32.GetModuleHandleA")[0] == kernel32.base
