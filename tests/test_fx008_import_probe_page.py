"""FX-008 contract tests: sentinel-derived import probe page data reads.

Work order ``FX-008`` (``Loader / Loader.getprocaddress``,
``root_cause_class=sentinel_address_outside_module``) requires that a guest
data read of an address derived from a ``0xfeedf0xx`` import sentinel - the
page-aligned ``0xfeed0000`` and ``0xfeed0105`` named by the test plan - hits an
import/probe page with defined content, or fails with import provenance,
instead of a raw ``invalid_read``.

The engine allocates import dispatch sentinels in the reserved range
(``EMU_RESERVED = 0xFEEDF000``). A guest that treats the sentinel bytes as a
module base can mask or byte-swap them into the 64 KiB block that contains the
sentinels but lies below the reserved range (``0xFEED0000``). Those pages are
the synthetic import-probe page family and must be readable.

These tests cover:

* the pure region helper that maps a sentinel-derived address to its page,
* a real engine run that reads ``0xfeed0000``/``0xfeed0105`` after the engine
  resolves a missing export to a reserved sentinel (pre-fix: raw
  ``invalid_read``; post-fix: the read completes),
* negative controls: reads below the sentinel block and at the reserved range
  end still fault, and a fetch of a non-dispatch reserved address still
  terminates as ``invalid_fetch`` (the FX-009 counterexample shape).
"""

from __future__ import annotations

import struct

import pytest

from speakeasy import Speakeasy
from speakeasy.windows import common as wincommon


def _read_byte_code(address: int) -> bytes:
    """x86: ``mov ecx, imm32``; ``mov al, byte ptr [ecx]``; ``ret``."""
    return b"\xb9" + struct.pack("<I", address) + b"\x8a\x01\xc3"


def _missing_export_sentinel(se: Speakeasy) -> int:
    """Resolve a synthetic module's missing export exactly as IAT binding does.

    ``D3DXOF.dll!DirectXFileCreate`` is the representative sample's missing
    export. ``_resolve_import_target`` is the engine path that fills an IAT slot
    in this situation (a non-``PeLoader`` module with a name import that has no
    export); it returns a reserved dispatch sentinel, not a dynamic-arena entry.
    """
    sentinel = se.emu._resolve_import_target("D3DXOF.dll", "DirectXFileCreate")
    assert wincommon.EMU_RESERVED <= sentinel < wincommon.EMU_RESERVED_END, hex(sentinel)
    assert se.emu.import_table.get(sentinel) is not None
    return sentinel


def _run_read(config, address: int):
    se = Speakeasy(config=config)
    try:
        base = se.load_shellcode(data=_read_byte_code(address), arch="x86")
        _missing_export_sentinel(se)
        se.run_shellcode(base)
        return se.get_report().runs[0]
    finally:
        se.shutdown()


def test_probe_page_base_covers_the_sentinel_block_below_the_reserved_range() -> None:
    # Imported here so the behavioral contract below can run against the
    # pre-fix engine during the red phase.
    from speakeasy.windows.import_sentinel import import_probe_page_base

    reserved = wincommon.EMU_RESERVED
    assert reserved == 0xFEEDF000

    # The work order's two probe addresses, plus the rest of the 64 KiB block.
    assert import_probe_page_base(0xFEED0000, reserved) == 0xFEED0000
    assert import_probe_page_base(0xFEED0105, reserved) == 0xFEED0000
    assert import_probe_page_base(0xFEED0FFF, reserved) == 0xFEED0000
    assert import_probe_page_base(0xFEEDEFFF, reserved) == 0xFEEDE000

    # Outside the sentinel block, or the reserved range that has its own
    # dispatch/probe path, the helper declines.
    assert import_probe_page_base(0xFEECFFFF, reserved) is None
    assert import_probe_page_base(0x00401000, reserved) is None
    assert import_probe_page_base(reserved, reserved) is None
    assert import_probe_page_base(wincommon.EMU_RESERVED_END, reserved) is None

    # Unknown or invalid input never raises.
    assert import_probe_page_base(0xFEED0105, reserved, 0) is None
    assert import_probe_page_base(0xFEED0105, reserved, 0x0FFF) is None
    assert import_probe_page_base(None, reserved) is None


@pytest.mark.parametrize("address", [0xFEED0000, 0xFEED0105])
def test_sentinel_derived_page_read_is_served_not_a_raw_invalid_read(config, address: int) -> None:
    run = _run_read(config, address)

    assert run.error is None, getattr(run.error, "type", run.error)
    # The zero-filled probe page returns defined content and the guest reaches
    # its normal return path (the shellcode's ``ret``).
    assert run.return_value == 0


@pytest.mark.parametrize(
    "address",
    [0xFEECFFFF, wincommon.EMU_RESERVED_END],
    ids=["below_sentinel_block", "reserved_range_end"],
)
def test_reads_outside_the_sentinel_block_keep_invalid_read_semantics(config, address: int) -> None:
    run = _run_read(config, address)

    assert run.error is not None
    assert run.error.type == "invalid_read"
    assert run.error.address == address


def test_reserved_non_dispatch_fetch_keeps_invalid_fetch_semantics(config) -> None:
    """FX-009 counterexample shape: a reserved fetch that is not a dispatch sentinel."""
    address = 0xFEEDF043
    se = Speakeasy(config=config)
    try:
        code = b"\xb8" + struct.pack("<I", address) + b"\xff\xe0"  # mov eax, address; jmp eax
        base = se.load_shellcode(data=code, arch="x86")
        assert se.emu.import_table.get(address) is None
        se.run_shellcode(base)
        run = se.get_report().runs[0]
    finally:
        se.shutdown()

    assert run.error is not None
    assert run.error.type == "invalid_fetch"
    assert run.error.address == address
