"""Read-time code shape for import hook sentinels.

Guest programs sometimes inspect the bytes behind an imported function pointer
before calling it. Speakeasy normally leaves the sentinel page zero-filled
because calls are intercepted from the unmapped page. Returning a canonical
Windows function prologue for data reads preserves that call interception while
avoiding a false anti-hook branch based solely on the zero page.
"""

from __future__ import annotations

from collections.abc import Mapping

from speakeasy.winenv import arch

_X86_PROLOGUE = b"\x8b\xff"  # mov edi, edi
_AMD64_PROLOGUE = b"\x48\x8b\xc4"  # mov rax, rsp

# Size of the block that holds the import sentinels. A guest that treats a
# sentinel as a module base recovers this block's base by keeping the high 16
# bits of the sentinel, so the whole block is the synthetic module surface.
IMPORT_PROBE_SEGMENT_SIZE = 0x10000


def import_probe_prefix(machine_arch: int) -> bytes:
    """Return a read-only function prologue for the emulated architecture."""
    if machine_arch == arch.ARCH_X86:
        return _X86_PROLOGUE
    if machine_arch == arch.ARCH_AMD64:
        return _AMD64_PROLOGUE
    return b""


def find_import_sentinel(
    import_table: Mapping[int, object],
    address: int,
    size: int,
    pointer_size: int,
) -> int | None:
    """Return an import sentinel overlapped by a guest data read, if any."""
    read_end = address + max(size, 0)
    for sentinel in import_table:
        if sentinel <= address < sentinel + pointer_size:
            return sentinel
        if address < sentinel < read_end:
            return sentinel
    return None


def import_probe_page_base(
    address: int,
    reserved_start: int,
    page_size: int = 0x1000,
) -> int | None:
    """Return the import-probe page that serves a sentinel-derived data read.

    Import dispatch sentinels live in the reserved range that starts at
    ``reserved_start`` (``winemu.EMU_RESERVED``). A guest can inspect the
    sentinel bytes as a module base and mask or byte-swap them into the 64 KiB
    block that contains the sentinels but lies below the reserved range. For the
    local ``0xFEEDF000`` layout, the block base is ``0xFEED0000``; the
    representative FX-008 sample derives it and reads ``0xFEED0105``. Those
    reads target the synthetic import-probe page family, which is zero-filled
    like the reserved sentinel page, rather than an arbitrary unmapped address.

    Args:
        address: Guest data-read address.
        reserved_start: Start of the reserved import-sentinel range; expected to
            be page-aligned (``winemu.EMU_RESERVED``).
        page_size: Emulated page size; must be a positive power of two.

    Returns:
        The page-aligned base of the import-probe page when ``address`` is in
        the sentinel block below ``reserved_start``, else ``None``.

    The decision only uses the synthetic address layout, so it applies to x86
    and AMD64 alike. Unknown or invalid input returns ``None`` and never
    raises.
    """
    if not isinstance(address, int) or not isinstance(reserved_start, int):
        return None
    if page_size <= 0 or page_size & (page_size - 1):
        return None
    segment_start = reserved_start & ~(IMPORT_PROBE_SEGMENT_SIZE - 1)
    if not segment_start <= address < reserved_start:
        return None
    return address & ~(page_size - 1)


__all__ = [
    "IMPORT_PROBE_SEGMENT_SIZE",
    "find_import_sentinel",
    "import_probe_page_base",
    "import_probe_prefix",
]
