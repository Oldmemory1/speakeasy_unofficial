"""
FX-010 contract tests: an unmapped LoadLibraryA name pointer faults at the API boundary.

The representative sample calls ``LoadLibraryA(name=0xcd772006)`` while the name
page is unmapped.  The pre-fix handler checked ``emu.is_address_valid`` and
returned 0 with ``ERROR_INVALID_PARAMETER``; the guest kept the same pointer and
faulted later in unpacked code (``pc=0x5b20b``, ``addr=0xcd772006``).  Windows
reads the caller's string inside the loader, so the access violation belongs to
the API call boundary.  The handler records the typed fault
(``get_handler_fault`` -> ``guest_callbacks.fail``) at the call site and ends
the run; the dispatched caller receives no result.  A NULL ``lpLibFileName``
keeps the existing 0/``ERROR_INVALID_PARAMETER`` path.

The outer event-first pipeline installs a wildcard API hook that catches a
handler exception before the engine converts it, so the fault is recorded in
the handler rather than raised through ``_handle_api_with_handler``.
"""

from __future__ import annotations

import struct

from speakeasy import Speakeasy


def dword(value: int) -> bytes:
    return struct.pack("<I", value)


def api_events(run):
    return [event for event in run.events if event.event == "api"]


def test_load_library_unmapped_name_pointer_faults_at_api_boundary(config):
    """The handler reads the name, so the fault is attributed to the API call site."""
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        bad = 0x10  # unmapped in the pytest engine layout
        load_library = se.emu.get_proc("kernel32", "LoadLibraryA")
        stub = b"\x68" + dword(bad)  # push lpLibFileName
        stub += b"\xb8" + dword(load_library)  # mov eax, LoadLibraryA
        stub += b"\xff\xd0"  # call eax
        stub += b"\xc3"
        se.mem_write(code, stub)

        se.run_shellcode(code)

        run = se.get_report().runs[0]
        error = run.error
        assert error is not None, "the unmapped name must not be returned as 0"
        assert error.type == "invalid_read"
        assert error.access_type == "read"
        assert error.address == bad
        assert (error.pc, error.instr) == (code + len(stub) - 3, "call eax")
        events = api_events(run)
        assert [event.api_name for event in events] == ["kernel32.LoadLibraryA"]
        assert events[0].return_value is None


def test_load_library_null_name_keeps_zero_result(config):
    """NULL keeps the existing 0/ERROR_INVALID_PARAMETER behavior."""
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        data = se.mem_alloc(0x1000)
        out = data + 0x100
        load_library = se.emu.get_proc("kernel32", "LoadLibraryA")
        stub = b"\x68" + dword(0)  # push NULL
        stub += b"\xb8" + dword(load_library)  # mov eax, LoadLibraryA
        stub += b"\xff\xd0"  # call eax
        stub += b"\xa3" + dword(out)  # mov [out], eax
        stub += b"\xc3"
        se.mem_write(code, stub)

        se.run_shellcode(code)

        run = se.get_report().runs[0]
        assert run.error is None
        assert struct.unpack("<I", se.mem_read(out, 4))[0] == 0
        events = api_events(run)
        assert [event.api_name for event in events] == ["kernel32.LoadLibraryA"]
        assert events[0].return_value == 0
