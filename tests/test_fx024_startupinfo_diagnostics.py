"""
Contract tests for the FX-024 GetStartupInfoW invalid-pointer diagnostics.

FX-024 is a diagnostic work item for the raised-budget rerun of
``45ec57f2...``: the report ends with an ``invalid_read`` at ``0x18``
(``cmp dword ptr [esi + 0x18], -1``, ``esi=0``) right after
``kernel32.GetStartupInfoW``.  The evidence gap is the target provenance of
``lpStartupInfo``, the STARTUPINFO bytes the handler wrote, the value
provenance of the fault-time registers, and whether the fault was delivered to
the guest exception chain.

These tests pin the additive contract:

* a valid ``lpStartupInfo`` keeps the exact STARTUPINFO write (``cb``,
  ``lpDesktop``/``lpTitle`` string pointers, standard handles 0/1/2) and adds
  the read-only record;
* an unmapped ``lpStartupInfo`` keeps the original handler fault (the direct
  handler call raises ``uc.UcError``) while the record shows the target as
  unmapped/not writable;
* ``error_diagnostics`` adds ``register_provenance`` and the per-run
  ``startupinfo`` record without changing existing fields;
* ``seh_disposition`` reports ``handled``/``exception_code``/handler chain from
  the recorded exception dispatch, and marks whether it matches the error
  fault.

No handler return value, memory permission, exception dispatch or control
flow is changed.  No environment variables, monkey patches or address/SHA
special cases are used.
"""

from __future__ import annotations

import pytest
import unicorn as uc

import speakeasy.winenv.arch as _arch
from speakeasy import common
from speakeasy.windows import api_trace_diagnostics, startupinfo_diagnostics
from speakeasy.winenv.defs.windows import kernel32 as k32defs
from tests.handler_harness import alloc, call, start_process

# An address outside the mappings the handler harness creates.
UNMAPPED = 0x30000000


# ---------------------------------------------------------------------------
# Explicit read-only emulator double for the pure error-diagnostics helpers
# ---------------------------------------------------------------------------


class _FakeMapping:
    def __init__(self, base, size, tag, prot=0, shared=False):
        self.base = base
        self.size = size
        self.tag = tag
        self.prot = prot
        self.shared = shared


class _FakeEmu:
    """Minimal read-only interface used by ``api_trace_diagnostics``."""

    def __init__(self, *, arch=_arch.ARCH_X86, registers=None):
        self.ptr_size = 4 if arch == _arch.ARCH_X86 else 8
        self.pc = 0x1001BA25
        self.prev_pc = 0x403018
        self.stack_pointer = 0x12FF9B0
        self.return_address = 0x12FF9D0
        self.arch = arch
        self.last_error = 0
        self.memory = {}
        self.mappings = []
        self.registers = dict(registers or {})

    def get_ptr_size(self):
        return self.ptr_size

    def get_pc(self):
        return self.pc

    def get_stack_ptr(self):
        return self.stack_pointer

    def get_ret_address(self):
        return self.return_address

    def get_arch(self):
        return self.arch

    def get_last_error(self):
        return self.last_error

    def reg_read(self, register):
        return self.registers[register]

    def mem_read(self, address, size):
        data = bytearray()
        for offset in range(size):
            if address + offset not in self.memory:
                raise ValueError(f"unmapped 0x{address + offset:x}")
            data.append(self.memory[address + offset])
        return bytes(data)

    def get_address_map(self, address):
        for mapping in self.mappings:
            if mapping.base <= address < mapping.base + mapping.size:
                return mapping
        return None


def _x86_register_values() -> dict[int, int]:
    return {
        _arch.X86_REG_EAX: 0x0,
        _arch.X86_REG_EBX: 0x0,
        _arch.X86_REG_ECX: 0x2B06E6E4,
        _arch.X86_REG_EDX: 0x0,
        _arch.X86_REG_ESI: 0x0,
        _arch.X86_REG_EDI: 0x0,
        _arch.X86_REG_EBP: 0x12FF9B0,
        _arch.X86_REG_ESP: 0x12FF9B0,
        _arch.X86_REG_EIP: 0x1001BA25,
    }


def _last_api_trace(esi: str = "0x0") -> dict:
    """Compact FX-016 last-API trace as it appears in ``ErrorInfo.diagnostics``."""
    return {
        "api": "kernel32.GetStartupInfoW",
        "call_pc": "0x1001b960",
        "handler_pc": "0xfeedf0a8",
        "previous_pc": "0x1001b960",
        "return_address": "0x1001b966",
        "arguments": [{"index": 0, "value": "0x12ffd0c", "display": None}],
        "return_value": None,
        "last_error": "0x0",
        "registers": {
            "eax": "0x0",
            "ebx": "0x0",
            "ecx": "0x2b06e6e4",
            "edx": "0x0",
            "esi": esi,
            "edi": "0x0",
            "ebp": "0x12ff9b0",
            "esp": "0x12ff9b0",
            "eip": "0x1001b966",
        },
    }


def _startupinfo_snapshot() -> dict:
    return {
        "kind": startupinfo_diagnostics.OBSERVATION_KIND,
        "schema_version": startupinfo_diagnostics.STARTUPINFO_SCHEMA_VERSION,
        "count": 1,
        "last": {
            "kind": startupinfo_diagnostics.OBSERVATION_KIND,
            "schema_version": startupinfo_diagnostics.STARTUPINFO_SCHEMA_VERSION,
            "api": "kernel32.GetStartupInfoW",
            "lp_startup_info": "0x12ffd0c",
            "pointer_size": 4,
            "target": {
                "lp_startup_info": "0x12ffd0c",
                "write_size": 0x44,
                "mapped": True,
                "writable": True,
                "readable": True,
                "executable": False,
                "covers_write": True,
            },
            "write": {"attempted": True, "succeeded": True, "size": 0x44},
            "written": {"available": True, "cb": 0x44, "lpDesktop": "0x10201f58", "lpTitle": "0x10201f40"},
            "read_back": {"available": True, "cb": 0x44, "lpDesktop": "0x10201f58", "lpTitle": "0x10201f40"},
        },
        "records": [],
    }


# ---------------------------------------------------------------------------
# Handler integration: valid and invalid lpStartupInfo
# ---------------------------------------------------------------------------


def test_get_startup_info_valid_pointer_writes_unchanged_and_records(dll_emu) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    template = k32defs.STARTUPINFO(dll_emu.get_ptr_size())
    addr = alloc(dll_emu, b"\xcc" * template.sizeof())

    rv, _ = call(dll_emu, "kernel32", "GetStartupInfoW", [addr])

    assert rv is None
    written = dll_emu.mem_cast(template, addr)
    proc = emu.get_current_process()
    assert written.cb == template.sizeof()
    assert written.lpDesktop and written.lpTitle
    assert emu.read_mem_string(written.lpDesktop, 2) == proc.get_desktop_name()
    assert emu.read_mem_string(written.lpTitle, 2) == (proc.title or proc.path)
    assert (written.hStdInput, written.hStdOutput, written.hStdError) == (0, 1, 2)

    snapshot = emu.get_startupinfo_diagnostics()
    assert snapshot["kind"] == startupinfo_diagnostics.OBSERVATION_KIND
    assert snapshot["schema_version"] == startupinfo_diagnostics.STARTUPINFO_SCHEMA_VERSION
    last = snapshot["last"]
    assert last["api"] == "kernel32.GetStartupInfoW"
    assert last["lp_startup_info"] == f"0x{addr:x}"
    assert last["target"]["mapped"] is True
    assert last["target"]["writable"] is True
    assert last["target"]["covers_write"] is True
    assert last["write"] == {"attempted": True, "succeeded": True, "size": template.sizeof()}
    assert last["written"]["available"] is True
    assert last["written"]["cb"] == template.sizeof()
    assert last["written"]["lpDesktop"] == f"0x{written.lpDesktop:x}"
    assert last["written"]["lpTitle"] == f"0x{written.lpTitle:x}"
    assert last["written"]["hStdInput"] == "0x0"
    assert last["written"]["hStdOutput"] == "0x1"
    assert last["written"]["hStdError"] == "0x2"
    assert last["read_back"]["available"] is True
    assert last["read_back"]["cb"] == template.sizeof()
    assert last["read_back"]["lpDesktop"] == f"0x{written.lpDesktop:x}"


def test_get_startup_info_unmapped_pointer_keeps_fault_and_records_target(dll_emu) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    assert emu.get_address_map(UNMAPPED) is None

    with pytest.raises(uc.UcError):
        call(dll_emu, "kernel32", "GetStartupInfoW", [UNMAPPED])

    snapshot = emu.get_startupinfo_diagnostics()
    last = snapshot["last"]
    assert last["lp_startup_info"] == f"0x{UNMAPPED:x}"
    assert last["target"]["mapped"] is False
    assert last["target"]["writable"] is False
    assert last["target"]["covers_write"] is False
    assert last["write"]["attempted"] is True
    assert last["write"]["succeeded"] is None
    assert "read_back" not in last


def test_get_startup_info_read_only_pointer_records_unwritable_target(dll_emu) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    addr = dll_emu.mem_alloc(0x1000, base=0x40000000)
    dll_emu.mem_write(addr, b"\xcc" * 0x100)
    emu.mem_protect(addr, 0x1000, common.PERM_MEM_READ)

    rv, _ = call(dll_emu, "kernel32", "GetStartupInfoW", [addr])

    assert rv is None
    last = emu.get_startupinfo_diagnostics()["last"]
    assert last["target"]["mapped"] is True
    assert last["target"]["readable"] is True
    assert last["target"]["writable"] is False
    assert last["target"]["covers_write"] is True
    # The engine API write path (uc_mem_write) does not enforce the read-only
    # page protection, so the handler write completes. The record keeps both
    # facts: an unwritable target and a completed write/read-back.
    assert last["write"]["succeeded"] is True
    assert last["read_back"]["available"] is True
    assert last["read_back"]["cb"] == last["written"]["cb"]


# ---------------------------------------------------------------------------
# Error diagnostics: register provenance and startupinfo attachment
# ---------------------------------------------------------------------------


def test_error_diagnostics_reports_register_provenance_and_startupinfo() -> None:
    emu = _FakeEmu(registers=_x86_register_values())
    startupinfo = _startupinfo_snapshot()

    diagnostics = api_trace_diagnostics.error_diagnostics(
        emu,
        description="invalid_read",
        address=0x18,
        access_type="read",
        pc=0x1001BA25,
        pc_module=None,
        last_api=_last_api_trace(),
        api_tail=[_last_api_trace()],
        startupinfo=startupinfo,
    )

    assert diagnostics["startupinfo"] == startupinfo
    provenance = diagnostics["register_provenance"]
    assert provenance["kind"] == api_trace_diagnostics.PROVENANCE_KIND
    esi = provenance["registers"]["esi"]
    assert esi["value"] == "0x0"
    assert esi["last_api_return_value"] == "0x0"
    assert esi["changed_since_last_api_return"] is False
    assert esi["source"] == "last_api_return"
    assert provenance["last_api"]["api"] == "kernel32.GetStartupInfoW"
    assert provenance["last_api"]["call_pc"] == "0x1001b960"
    assert provenance["last_write_instruction"] is None
    assert provenance["last_write_instruction_available"] is False


def test_register_provenance_marks_value_changed_after_last_api() -> None:
    emu = _FakeEmu(registers=_x86_register_values())

    diagnostics = api_trace_diagnostics.error_diagnostics(
        emu,
        description="invalid_read",
        address=0x18,
        access_type="read",
        pc=0x1001BA25,
        pc_module=None,
        last_api=_last_api_trace(esi="0x40"),
        api_tail=[],
    )

    esi = diagnostics["register_provenance"]["registers"]["esi"]
    assert esi["value"] == "0x0"
    assert esi["last_api_return_value"] == "0x40"
    assert esi["changed_since_last_api_return"] is True
    assert esi["source"] == "changed_after_last_api_return"
    assert "startupinfo" not in diagnostics


def test_register_provenance_without_last_api_is_explicit() -> None:
    emu = _FakeEmu(registers=_x86_register_values())

    diagnostics = api_trace_diagnostics.error_diagnostics(
        emu,
        description="invalid_read",
        address=0x18,
        access_type="read",
        pc=0x1001BA25,
        pc_module=None,
    )

    esi = diagnostics["register_provenance"]["registers"]["esi"]
    assert esi["last_api_return_value"] is None
    assert esi["changed_since_last_api_return"] is None
    assert esi["source"] == "unavailable"
    assert diagnostics["register_provenance"]["last_api"] is None


def test_compact_trace_carries_bounded_registers() -> None:
    provenance = {
        "api": "kernel32.GetStartupInfoW",
        "arguments": [{"index": 0, "value": "0x12ffd0c", "display": None}],
        "return_value": None,
        "registers": {"esi": "0x0", "eip": "0x1001b966"},
    }

    compact = api_trace_diagnostics.compact_trace(provenance)

    assert compact["registers"] == {"esi": "0x0", "eip": "0x1001b966"}


# ---------------------------------------------------------------------------
# Exception disposition derived from the recorded dispatch
# ---------------------------------------------------------------------------


def _last_exception() -> dict:
    return {
        "kind": "dispatch_provenance_diagnostic",
        "schema_version": 1,
        "diagnostic": "exception_dispatch",
        "exception_code": "0xc0000005",
        "faulting_address": "0x18",
        "handler": None,
        "handled": True,
        "guest_handlers": {
            "veh": [],
            "seh": ["0x100118f0", "0x100118f0", "0x100118f0"],
            "seh_available": True,
            "unhandled_exception_filter": "0x402fe0",
        },
    }


def test_seh_disposition_reports_handled_fault() -> None:
    disposition = api_trace_diagnostics.seh_disposition(_last_exception(), fault_address=0x18)

    assert disposition["delivered"] is True
    assert disposition["handled"] is True
    assert disposition["exception_code"] == "0xc0000005"
    assert disposition["faulting_address"] == "0x18"
    assert disposition["seh_handler"] is None
    assert disposition["seh_handler_chain"] == ["0x100118f0", "0x100118f0", "0x100118f0"]
    assert disposition["handler_attribution"] == "not_recorded"
    assert disposition["matches_error_fault"] is True
    assert disposition["source"] == "dispatch_provenance.last_exception"


def test_seh_disposition_marks_a_stale_dispatch() -> None:
    disposition = api_trace_diagnostics.seh_disposition(_last_exception(), fault_address=0x3C)

    assert disposition["handled"] is True
    assert disposition["matches_error_fault"] is False


def test_seh_disposition_without_dispatch_is_explicit() -> None:
    disposition = api_trace_diagnostics.seh_disposition(None, fault_address=0x18)

    assert disposition["delivered"] is False
    assert disposition["handled"] is None
    assert disposition["exception_code"] is None
    assert disposition["seh_handler_chain"] == []
    assert disposition["matches_error_fault"] is None
    assert disposition["source"] == "unavailable"


# ---------------------------------------------------------------------------
# Per-run recorder
# ---------------------------------------------------------------------------


def test_recorder_resets_and_bounds_records() -> None:
    recorder = startupinfo_diagnostics.StartupInfoDiagnosticsRecorder(max_records=2)
    for index in range(3):
        recorder.record({"api": f"call-{index}"})
    snapshot = recorder.snapshot()
    assert snapshot["count"] == 2
    assert [record["api"] for record in snapshot["records"]] == ["call-1", "call-2"]
    assert snapshot["last"]["api"] == "call-2"

    recorder.reset_run()
    assert recorder.snapshot()["count"] == 0
    assert recorder.snapshot()["last"] is None
