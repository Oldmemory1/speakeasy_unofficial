"""
Contract tests for image .text write-copy (FX-011).

``MemoryProtection / image_page_cow`` (``image_text_page_write_fault``): a
guest write to a load-time read-only executable image-section page (a
``.text``-style section) must create a private writable page, keep the
file-backed image bytes, and continue execution instead of reporting
``invalid_protect_write``.

The tests build a minimal PE32/PE32+ whose entry point writes one byte inside
its own ``.text`` section (within the section's declared extent, in the same
page as the executing instruction) and then writes a marker to the writable
``.data`` section.  The positive cases prove:

* the run completes without an error and both stores landed;
* the page carries engine write permission and keeps its guest-visible
  ``PAGE_EXECUTE_READ`` value;
* the pre-write page bytes are preserved as the file-backed original
  (``get_image_write_copy_original``);
* an independent ``ProcessAddressSpace`` view of the same PE still reads the
  original byte (other views do not observe the private copy).

Negative cases keep the existing semantics:

* an explicit guest ``VirtualProtect`` request on the page (including one that
  re-applies the load-time value) is authoritative: the later write faults;
* a write into the zero-filled tail of the section's last page, outside the
  section's declared extent, is not file-backed section content: it faults.
"""

from __future__ import annotations

import struct

import pytest

from speakeasy import Speakeasy, common
from speakeasy.windows.page_protection import apply_page_protection
from speakeasy.windows.process_memory import ProcessAddressSpace
from tests.pe_builder import build_pe

PAGE_SIZE = 0x1000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
TEXT_EXTENT = 0x200

# Inside the .text section extent and the same page as the entry point.
COW_TARGET_RVA = TEXT_RVA + 0x1F0
COW_ORIGINAL = 0x00
COW_WRITTEN = 0x5A
MARKER_RVA = DATA_RVA
MARKER_WRITTEN = 0x77

PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20


def _mov_byte_ptr_imm8(arch: int, base: int, target_rva: int, value: int) -> bytes:
    """``mov byte ptr [absolute target], value`` for the requested architecture."""
    target = base + target_rva
    if arch == 32:
        return b"\xB8" + struct.pack("<I", target) + b"\xC6\x00" + bytes((value,))
    return b"\x48\xB8" + struct.pack("<Q", target) + b"\xC6\x00" + bytes((value,))


def _build_text(arch: int, target_rva: int) -> bytes:
    def text(base: int, _iat) -> bytes:
        code = _mov_byte_ptr_imm8(arch, base, target_rva, COW_WRITTEN)
        code += _mov_byte_ptr_imm8(arch, base, MARKER_RVA, MARKER_WRITTEN)
        code += b"\xC3"  # ret
        # Pad so the declared section extent covers the copy target and the
        # page is a .text page for the loader.
        assert len(code) <= TEXT_EXTENT
        return code + b"\x00" * (TEXT_EXTENT - len(code))

    return text


def _build_pe(arch: int, target_rva: int = COW_TARGET_RVA) -> bytes:
    image, _iat = build_pe(arch, text=_build_text(arch, target_rva), data=b"\x00")
    return image


def _run_pe(config, arch: int, target_rva: int = COW_TARGET_RVA):
    """Load and run the synthetic PE; the caller owns ``observations["se"]``."""
    pe = _build_pe(arch, target_rva)
    se = Speakeasy(config=config, argv=[])
    try:
        module = se.load_module(data=pe)
        emu = se.emu
        text_va = module.base + TEXT_RVA
        target_va = module.base + target_rva
        page = text_va & ~(PAGE_SIZE - 1)
        pre_write_page = bytes(emu.mem_read(page, PAGE_SIZE))

        # Independent view of the same image: it must keep the original bytes.
        view = ProcessAddressSpace(pid=1, pointer_bits=arch, page_size=PAGE_SIZE)
        view.map_pe_image(pe)

        se.run_module(module)
        report = se.get_report()
        return {
            "se": se,
            "emu": emu,
            "view": view,
            "module": module,
            "report": report,
            "page": page,
            "text_va": text_va,
            "target_va": target_va,
            "data_va": module.base + DATA_RVA,
            "pre_write_page": pre_write_page,
        }
    except BaseException:
        se.shutdown()
        raise


@pytest.mark.parametrize("arch", (32, 64))
def test_text_page_write_is_copied_and_execution_continues(config, arch) -> None:
    obs = _run_pe(config, arch)
    try:
        [entry] = obs["report"].runs
        assert entry.error is None, entry.error

        emu = obs["emu"]
        page = obs["page"]
        target_va = obs["target_va"]

        # The dropped store was replayed and the guest continued to .data.
        assert emu.mem_read(target_va, 1) == bytes((COW_WRITTEN,))
        assert emu.mem_read(obs["data_va"], 1) == bytes((MARKER_WRITTEN,))

        # The page is a private writable copy of the read-only image page; the
        # guest-visible Win32 protection stays the section's load-time value.
        assert emu.get_address_perms(page) & common.PERM_MEM_WRITE
        assert emu.get_address_win_protection(page) == PAGE_EXECUTE_READ

        # The pre-write bytes are preserved as the file-backed original.
        original = emu.get_image_write_copy_original(target_va)
        assert original is not None
        assert original == obs["pre_write_page"]
        offset = target_va - page
        assert original[offset] == COW_ORIGINAL
        assert emu.mem_read(page, PAGE_SIZE)[offset] == COW_WRITTEN

        # Another view of the same PE still reads the original image content.
        assert obs["view"].read(target_va, 1) == bytes((COW_ORIGINAL,))
    finally:
        obs["se"].shutdown()


@pytest.mark.parametrize("arch", (32, 64))
@pytest.mark.parametrize("protect", (PAGE_EXECUTE_READ, PAGE_EXECUTE))
def test_explicit_protection_request_blocks_copy(config, arch, protect) -> None:
    """A shared protection helper request owns the page, even with the same value."""
    pe = _build_pe(arch)
    with Speakeasy(config=config, argv=[]) as se:
        module = se.load_module(data=pe)
        emu = se.emu
        target_va = module.base + COW_TARGET_RVA
        result = apply_page_protection(emu, target_va, 1, protect)
        assert result.success
        assert emu.get_address_win_protection(module.base + TEXT_RVA) == protect

        se.run_module(module)
        [entry] = se.get_report().runs
        assert entry.error is not None
        assert entry.error.type == "invalid_protect_write"
        assert entry.error.address == target_va
        assert entry.error.access_type == "write"
        # No private copy: the store did not land and the page stays read-only.
        assert emu.mem_read(target_va, 1) == bytes((COW_ORIGINAL,))
        assert not emu.get_address_perms(module.base + TEXT_RVA) & common.PERM_MEM_WRITE


def test_section_padding_write_outside_extent_keeps_fault(config) -> None:
    """A write in the section's zero-filled page tail is not image content."""
    padding_target = TEXT_RVA + 0xF00
    obs = _run_pe(config, 32, target_rva=padding_target)

    [entry] = obs["report"].runs
    assert entry.error is not None
    assert entry.error.type == "invalid_protect_write"
    assert entry.error.address == obs["module"].base + padding_target
    assert entry.error.access_type == "write"
    # The padding store did not land and the page kept its section protection.
    assert obs["emu"].mem_read(obs["module"].base + padding_target, 1) == bytes((COW_ORIGINAL,))
    assert obs["emu"].get_address_win_protection(obs["page"]) == PAGE_EXECUTE_READ
