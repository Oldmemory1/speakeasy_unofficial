"""
FX-009 contract tests: import-sentinel fetch dispatch and deferred trampoline.

Work order ``FX-009`` (``Loader / Loader.getprocaddress``,
``root_cause_class=sentinel_fetch_not_dispatched``) requires:

* a fetch whose PC is an ``import_table`` dispatch sentinel to run the API
  handler for that sentinel (the positive dispatch contract),
* a fetch into the reserved import-sentinel range that is not a registered
  dispatch sentinel to stay a controlled ``invalid_fetch`` and carry explicit
  import-dispatch provenance instead of executing the sentinel page,
* the FX-008 sentinel-derived data-read path to keep its behaviour
  (counterexample ``2b75e6ba``),
* the deferred-dispatch trampoline (``DEFERRED_DISPATCH_ADDR``) to never run
  the zero bytes of the mapped reserved page (``a69921e6``'s
  ``invalid_read 0xfeedf002/0x4`` shape).

The ``import_dispatch`` helper is imported inside the tests that need it so
this module also runs against the pre-fix engine during the red phase.
"""

from __future__ import annotations

import struct

from speakeasy import Speakeasy, common
from speakeasy.windows import common as wincommon
from speakeasy.windows.winemu import DEFERRED_DISPATCH_ADDR

RESERVED = wincommon.EMU_RESERVED
RESERVED_END = wincommon.EMU_RESERVED_END


def _run_jump(config, address: int):
    """Run ``mov eax, address; jmp eax`` and return the first report run."""
    se = Speakeasy(config=config)
    try:
        code = b"\xb8" + struct.pack("<I", address) + b"\xff\xe0"
        base = se.load_shellcode(data=code, arch="x86")
        se.run_shellcode(base)
        return se.get_report().runs[0]
    finally:
        se.shutdown()


def _read_byte_code(address: int) -> bytes:
    """x86: ``mov ecx, imm32``; ``mov al, byte ptr [ecx]``; ``ret``."""
    return b"\xb9" + struct.pack("<I", address) + b"\x8a\x01\xc3"


# ---------------------------------------------------------------------------
# Pure helper contract (import_dispatch)
# ---------------------------------------------------------------------------


def test_resolve_reserved_fetch_exact_sentinel() -> None:
    from speakeasy.windows import import_dispatch

    table = {0xFEEDF00C: ("kernel32", "GetTickCount")}
    resolution = import_dispatch.resolve_reserved_fetch(
        0xFEEDF00C, table, RESERVED, RESERVED_END, 4
    )

    assert resolution.in_reserved_range is True
    assert resolution.sentinel == 0xFEEDF00C
    assert resolution.module == "kernel32"
    assert resolution.function == "GetTickCount"
    assert resolution.offset == 0


def test_resolve_reserved_fetch_unregistered_address() -> None:
    from speakeasy.windows import import_dispatch

    # An empty table cannot dispatch any address in the range.
    empty = import_dispatch.resolve_reserved_fetch(0xFEEDF120, {}, RESERVED, RESERVED_END, 4)
    assert empty.in_reserved_range is True
    assert empty.sentinel is None
    assert empty.module is None
    assert empty.function is None

    # A byte-offset address inside a registered sentinel's pointer slot is
    # still not a dispatch address; the overlap is reported, not dispatched.
    table = {0xFEEDF040: ("kernel32", "CompareStringA")}
    overlap = import_dispatch.resolve_reserved_fetch(0xFEEDF043, table, RESERVED, RESERVED_END, 4)
    assert overlap.in_reserved_range is True
    assert overlap.sentinel is None
    assert overlap.overlapping_sentinel == 0xFEEDF040
    assert overlap.overlap_offset == 3


def test_resolve_reserved_fetch_outside_and_unknown_input() -> None:
    from speakeasy.windows import import_dispatch

    table = {0xFEEDF00C: ("kernel32", "GetTickCount")}

    outside = import_dispatch.resolve_reserved_fetch(0x401000, table, RESERVED, RESERVED_END, 4)
    assert outside.in_reserved_range is False
    assert outside.sentinel is None

    assert import_dispatch.resolve_reserved_fetch(None, table, RESERVED, RESERVED_END, 4).sentinel is None
    assert import_dispatch.resolve_reserved_fetch(0xFEEDF120, table, 0x400000, 0x300000, 4).in_reserved_range is False
    assert import_dispatch.resolve_reserved_fetch(0xFEEDF120, table, RESERVED, RESERVED_END, 0).sentinel is None


def test_sentinel_fetch_observation_fields() -> None:
    from speakeasy.windows import import_dispatch

    table = {0xFEEDF040: ("kernel32", "CompareStringA")}
    observation = import_dispatch.sentinel_fetch_observation(
        0xFEEDF043, table, RESERVED, RESERVED_END, 4
    )

    assert observation is not None
    assert observation["kind"] == "import_dispatch_diagnostic"
    assert observation["schema_version"] == 1
    assert observation["address"] == "0xfeedf043"
    assert observation["in_reserved_range"] is True
    assert observation["exact_match"] is False
    assert observation["import_table_size"] == 1
    assert observation["overlapping_sentinel"] == "0xfeedf040"
    assert observation["overlap_offset"] == 3

    # Addresses outside the reserved range have no sentinel-dispatch record.
    assert import_dispatch.sentinel_fetch_observation(0x401000, table, RESERVED, RESERVED_END, 4) is None


# ---------------------------------------------------------------------------
# Engine behaviour
# ---------------------------------------------------------------------------


def test_fetch_of_registered_sentinel_dispatches_api_handler(config) -> None:
    """The positive contract: a fetch of an import_table sentinel runs its handler."""
    se = Speakeasy(config=config)
    try:
        base = se.load_shellcode(data=b"\x90" * 6 + b"\xc3", arch="x86")
        sentinel = se.emu._alloc_import_sentinel("kernel32", "GetTickCount")
        assert se.emu.import_table[sentinel] == ("kernel32", "GetTickCount")
        code = b"\xb8" + struct.pack("<I", sentinel) + b"\xff\xd0\xc3"
        se.emu.mem_write(base, code)
        se.run_shellcode(base)
        run = se.get_report().runs[0]
    finally:
        se.shutdown()

    assert run.error is None, getattr(run.error, "type", run.error)
    apis = [event for event in run.events if event.event == "api"]
    assert [event.api_name for event in apis] == ["kernel32.GetTickCount"]
    assert apis[0].provenance is not None
    assert int(apis[0].provenance["handler_pc"], 16) == sentinel


def test_unregistered_reserved_fetch_is_controlled_invalid_fetch_with_provenance(config) -> None:
    run = _run_jump(config, 0xFEEDF120)

    assert run.error is not None
    assert run.error.type == "invalid_fetch"
    assert run.error.pc == 0xFEEDF120
    assert run.error.address == 0xFEEDF120
    assert run.error.diagnostics is not None
    assert "dispatch_provenance" in run.error.diagnostics

    observation = run.error.diagnostics["import_dispatch"]
    assert observation["kind"] == "import_dispatch_diagnostic"
    assert observation["in_reserved_range"] is True
    assert observation["exact_match"] is False
    assert observation["import_table_size"] == 0


def test_unregistered_address_near_a_sentinel_is_not_dispatched(config) -> None:
    """Only exact dispatch sentinels dispatch; near addresses stay controlled faults."""
    se = Speakeasy(config=config)
    try:
        base = se.load_shellcode(data=b"\x90" * 6 + b"\xc3", arch="x86")
        sentinel = se.emu._alloc_import_sentinel("kernel32", "GetTickCount")
        address = sentinel - 1
        code = b"\xb8" + struct.pack("<I", address) + b"\xff\xe0"
        se.emu.mem_write(base, code)
        se.run_shellcode(base)
        run = se.get_report().runs[0]
    finally:
        se.shutdown()

    assert run.error is not None
    assert run.error.type == "invalid_fetch"
    assert run.error.pc == address
    assert run.error.address == address
    assert not [event for event in run.events if event.event == "api"]
    observation = run.error.diagnostics["import_dispatch"]
    assert observation["exact_match"] is False
    assert observation["import_table_size"] == 1


def test_sentinel_derived_data_read_path_is_unchanged(config) -> None:
    """Counterexample 2b75e6ba: the FX-008 sentinel data read still completes."""
    se = Speakeasy(config=config)
    try:
        base = se.load_shellcode(data=_read_byte_code(0xFEED0105), arch="x86")
        sentinel = se.emu._resolve_import_target("D3DXOF.dll", "DirectXFileCreate")
        assert RESERVED <= sentinel < RESERVED_END, hex(sentinel)
        assert se.emu.import_table.get(sentinel) is not None
        se.run_shellcode(base)
        run = se.get_report().runs[0]
    finally:
        se.shutdown()

    assert run.error is None, getattr(run.error, "type", run.error)


def test_deferred_dispatch_trampoline_never_executes_the_reserved_page(config) -> None:
    """
    A mapped reserved page plus a pending deferred fault must not run zero bytes.

    This reproduces the engine state behind ``a69921e6``'s ``invalid_read
    pc=0xfeedf002 address=0x4``: the reserved page is mapped, a deferred
    protected-fault trampoline is pending, and execution reaches
    ``DEFERRED_DISPATCH_ADDR``. The pending fault must be consumed there; the
    page's zero bytes must never execute.
    """
    se = Speakeasy(config=config)
    try:
        code = (
            b"\xb8\x04\x00\x00\x00"
            + b"\xb8"
            + struct.pack("<I", DEFERRED_DISPATCH_ADDR)
            + b"\xff\xe0"
        )
        base = se.load_shellcode(data=code, arch="x86")
        emu = se.emu
        fault_page = emu.mem_map(0x1000, perms=common.PERM_MEM_READ | common.PERM_MEM_WRITE)
        emu.mem_write(fault_page, b"\x90")
        armed = []

        def arm(engine, address, size):
            if address == base and not armed:
                armed.append(True)
                # Model the handled-fetch path that leaves the reserved page
                # mapped while the deferred protected-fault trampoline is
                # pending, including the deferred-work hook that a memory
                # fault enables before the trampoline runs.
                engine._map_reserved_range()
                engine._defer_protected_fault("invalid_protect_fetch", "fetch", fault_page)
                engine.enable_deferred_work_hook()
            return True

        se.add_code_hook(arm, begin=base, end=base)
        se.run_shellcode(base)
        run = se.get_report().runs[0]
    finally:
        se.shutdown()

    assert armed
    assert run.error is not None
    assert run.error.type != "invalid_read"
    assert run.error.type == "invalid_protect_fetch"
    assert run.error.pc == fault_page
    assert run.error.address == fault_page
