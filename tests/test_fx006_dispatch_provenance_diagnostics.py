"""
Contract tests for the FX-006 dispatch/stack provenance diagnostics.

FX-006 is a diagnostic work item: it adds read-only evidence for the exception
dispatch, API-return ABI, run-entry stack and fault-time module/callback
provenance of nine low-confidence samples.  These tests pin the additive
contract and the unchanged behaviour:

* every API call carries `argc`, calling convention, entry ESP, return address
  and the convention-derived stack cleanup; GetModuleHandleW (stdcall/1) must
  report ret 4 and msvcrt.sin (float/1) must leave the caller pop in place;
* RaiseException records code/flags/count/parameters and the guest VEH/SEH/UEF
  snapshot, while its existing return/dispatch behaviour is unchanged;
* DLL/thread entry frames report ESP/EBP, stack mapping bounds and the
  `[esp+0x24]` probe;
* a real stack overflow still terminates and reports the fault stack window;
* guard-page state and module/callback provenance are explicit;
* the recorder is bounded and JSON-safe.

No batch sample is executed here.  No environment variables, monkey patches,
address/SHA special cases or handler semantic changes are used.
"""

from __future__ import annotations

import json
import struct

from speakeasy import Speakeasy
from speakeasy.windows import dispatch_provenance_diagnostics as diagnostics
from tests.guest_harness import get_api, guest_call

# ---------------------------------------------------------------------------
# x86 shellcode builder
# ---------------------------------------------------------------------------


class _X86Asm:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.patches: list[tuple[int, str, int]] = []

    def imm32(self, key: str, addend: int = 0) -> None:
        offset = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.patches.append((offset, key, addend))

    def push_imm32(self, value: int) -> None:
        self.buf += b"\x68" + struct.pack("<I", value & 0xFFFFFFFF)

    def push_abs(self, key: str, addend: int = 0) -> None:
        self.buf += b"\x68"
        self.imm32(key, addend)

    def mov_eax_abs(self, key: str) -> None:
        self.buf += b"\xb8"
        self.imm32(key)

    def mov_eax_imm32(self, value: int) -> None:
        self.buf += b"\xb8" + struct.pack("<I", value & 0xFFFFFFFF)

    def mov_ptr_abs_eax(self, key: str) -> None:
        self.buf += b"\xa3"
        self.imm32(key)

    def mov_ptr_abs_ecx(self, key: str) -> None:
        self.buf += b"\x89\x0d"
        self.imm32(key)

    def mov_ptr_abs_esp(self, key: str) -> None:
        self.buf += b"\x89\x25"
        self.imm32(key)

    def call_eax(self) -> None:
        self.buf += b"\xff\xd0"

    def ret(self) -> None:
        self.buf += b"\xc3"

    def pop_ecx(self) -> None:
        self.buf += b"\x59"

    def xor_eax(self) -> None:
        self.buf += b"\x31\xc0"

    def push_fs0(self) -> None:
        self.buf += b"\x64\xff\x35\x00\x00\x00\x00"

    def pop_fs0(self) -> None:
        self.buf += b"\x64\x8f\x05\x00\x00\x00\x00"

    def mov_fs0_esp(self) -> None:
        self.buf += b"\x64\x89\x25\x00\x00\x00\x00"

    def mov_eax_fs0(self) -> None:
        self.buf += b"\x64\xa1\x00\x00\x00\x00"

    def mov_fs0_eax(self) -> None:
        self.buf += b"\x64\xa3\x00\x00\x00\x00"


def _run_asms(config, asm: _X86Asm, *, api_calls=(), buffers=None, data_slots=None, trailer: bytes = b""):
    """Assemble, patch and run x86 shellcode; return (report, prov, values, reads)."""
    code = bytes(asm.buf) + trailer
    data_offset = len(code)
    code += b"\x00" * 64
    se = Speakeasy(config=config)
    try:
        sc_addr = se.load_shellcode(data=code, arch="x86")
        emu = se.emu
        assert emu is not None
        values: dict[str, int] = {"data": sc_addr + data_offset, "sc": sc_addr}
        for key, slot in (data_slots or {}).items():
            values[key] = sc_addr + data_offset + slot
        for key, dll, name in api_calls:
            values[key] = emu.get_proc(dll, name)
        for key, payload in (buffers or {}).items():
            address = emu.mem_map(max(len(payload), 1), tag=f"test.fx006.{key}")
            if payload:
                emu.mem_write(address, payload)
            values[key] = address
        for offset, key, addend in asm.patches:
            emu.mem_write(sc_addr + offset, struct.pack("<I", (values[key] + addend) & 0xFFFFFFFF))
        se.run_shellcode(sc_addr)
        prov = emu.get_dispatch_provenance()
        report = se.get_report()
        reads = {}
        for key, value in values.items():
            if key in ("data", "sc"):
                continue
            try:
                reads[key] = int.from_bytes(se.mem_read(value, 4), "little")
            except Exception:
                continue
        return report, prov, values, reads
    finally:
        se.shutdown()


def _api_event(report, names):
    wanted = {name.lower() for name in names}
    matches = [
        event
        for event in (report.entry_points[0].events or [])
        if getattr(event, "event", None) == "api" and event.api_name.lower() in wanted
    ]
    assert matches, f"no API event for {sorted(wanted)}"
    return matches[-1]


def _frame_observation(event):
    observation = event.observation
    assert isinstance(observation, dict), "API event observation is missing"
    if observation.get("diagnostic") == "api_call_frame":
        frame = observation
    else:
        frame = observation.get("dispatch_provenance")
    assert isinstance(frame, dict), "dispatch_provenance observation is missing"
    assert frame["kind"] == diagnostics.OBSERVATION_KIND
    assert frame["diagnostic"] == "api_call_frame"
    return frame


# ---------------------------------------------------------------------------
# Pure helper contract
# ---------------------------------------------------------------------------


class _FakeMapping:
    def __init__(self, base, size, tag, prot=0, is_image=False):
        self.base = base
        self.size = size
        self.tag = tag
        self.prot = prot
        self.is_image = is_image


class _FakeEmu:
    def __init__(self, *, mappings=None, memory=None, ptr_size=4, arch="x86"):
        self.mappings = list(mappings or [])
        self.memory = dict(memory or {})
        self.ptr_size = ptr_size
        self.arch = arch

    def get_ptr_size(self):
        return self.ptr_size

    def get_arch(self):
        return self.arch

    def get_address_map(self, address):
        for mapping in self.mappings:
            if mapping.base <= address < mapping.base + mapping.size:
                return mapping
        return None

    def get_mem_maps(self):
        return list(self.mappings)

    def get_module_from_addr(self, address):
        return None

    def mem_read(self, address, size):
        data = bytearray()
        for offset in range(size):
            if address + offset not in self.memory:
                raise ValueError(f"unmapped 0x{address + offset:x}")
            data.append(self.memory[address + offset])
        return bytes(data)


def test_helpers_are_explicit_on_unknown_and_unreadable_state() -> None:
    emu = _FakeEmu()

    provenance = diagnostics.address_provenance(emu, 0xFEED0000)
    assert provenance["mapped"] is False
    assert provenance["address"] == "0xfeed0000"

    word = diagnostics.stack_word(emu, 0x5000)
    assert word["available"] is False
    assert word["address"] == "0x5000"

    probes = diagnostics.stack_probes(emu, 0x5000, (0, 4, 0x24))
    assert [probe["offset"] for probe in probes] == [0, 4, 0x24]
    assert all(probe["available"] is False for probe in probes)
    json.dumps({"provenance": provenance, "word": word, "probes": probes}, ensure_ascii=False)


def test_recorder_is_bounded_and_json_safe() -> None:
    recorder = diagnostics.DispatchProvenanceRecorder(max_entries=2)
    for index in range(5):
        recorder.record_api({"api": f"kernel32.Test{index}", "index": index})
    snapshot = recorder.snapshot()
    assert len(snapshot["api_tail"]) == 2
    assert snapshot["last_api"]["api"] == "kernel32.Test4"
    json.dumps(snapshot, ensure_ascii=False)


# ---------------------------------------------------------------------------
# API ABI: GetModuleHandleW (stdcall / 1 / ret 4) and msvcrt.sin (float / 1)
# ---------------------------------------------------------------------------


def test_getmodulehandlew_reports_stdcall_ret4_and_restores_guest_stack(config) -> None:
    asm = _X86Asm()
    asm.mov_ptr_abs_esp("pre")  # ESP before the argument push
    asm.push_imm32(0)  # lpModuleName = NULL
    asm.mov_eax_abs("api0")
    asm.call_eax()
    asm.mov_ptr_abs_eax("retval")
    asm.mov_ptr_abs_esp("post")
    asm.ret()

    report, prov, values, reads = _run_asms(
        config,
        asm,
        api_calls=[("api0", "kernel32", "GetModuleHandleW")],
        data_slots={"pre": 0, "retval": 4, "post": 8},
    )

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    assert reads["retval"] != 0
    assert reads["pre"] == reads["post"], "the engine must remove the return address and the argument"

    event = _api_event(report, {"kernel32.GetModuleHandleW", "kernel32.GetModuleHandle"})
    frame = _frame_observation(event)
    assert frame["architecture"] == "x86"
    assert frame["convention"]["name"] == "stdcall"
    assert frame["argc"] == 1
    assert frame["expected_cleanup_bytes"] == 4
    assert frame["expected_delta_bytes"] == 8
    assert frame["entry_stack_pointer"] == hex(reads["pre"] - 8)
    assert frame["return_address"] is not None
    assert frame["return_address_provenance"]["mapped"] is True
    assert frame["stack_pointer_at_return"] == frame["entry_stack_pointer"]

    post = prov["last_api"]
    assert post["api"].lower().endswith(("getmodulehandlew", "getmodulehandle"))
    assert post["post_stack_pointer"] == hex(reads["post"])
    assert post["post_pc"] == frame["return_address"]
    assert post["returned_to_caller"] is True
    assert post["stack_balanced"] is True
    assert post["actual_delta_bytes"] == 8
    json.dumps(prov, ensure_ascii=False)


def test_msvcrt_sin_reports_float_caller_cleanup_and_guest_pop(config) -> None:
    asm = _X86Asm()
    asm.push_imm32(0x3FF00000)  # double 1.0, high dword
    asm.push_imm32(0)  # low dword
    asm.mov_ptr_abs_esp("pre")
    asm.mov_eax_abs("api0")
    asm.call_eax()
    asm.mov_ptr_abs_esp("post_handler")
    asm.pop_ecx()
    asm.mov_ptr_abs_ecx("low")
    asm.pop_ecx()
    asm.mov_ptr_abs_ecx("high")
    asm.mov_ptr_abs_esp("post_pops")
    asm.ret()

    report, prov, values, reads = _run_asms(
        config,
        asm,
        api_calls=[("api0", "msvcrt", "sin")],
        data_slots={
            "pre": 0,
            "post_handler": 4,
            "low": 8,
            "high": 12,
            "post_pops": 16,
        },
    )

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    # The caller owns the 8-byte double argument: the engine must not remove it.
    assert reads["post_handler"] == reads["pre"]
    assert reads["low"] == 0
    assert reads["high"] == 0x3FF00000
    assert reads["post_pops"] == reads["pre"] + 8

    event = _api_event(report, {"msvcrt.sin"})
    frame = _frame_observation(event)
    assert frame["convention"]["name"] == "float"
    assert frame["argc"] == 1
    assert frame["expected_cleanup_bytes"] == 0
    assert frame["expected_delta_bytes"] == 4
    assert frame["entry_stack_pointer"] == hex(reads["pre"] - 4)
    assert frame["stack_pointer_at_return"] == frame["entry_stack_pointer"]

    post = prov["last_api"]
    assert post["api"] == "msvcrt.sin"
    assert post["post_stack_pointer"] == hex(reads["post_handler"])
    assert post["stack_balanced"] is True
    assert post["actual_delta_bytes"] == 4


# ---------------------------------------------------------------------------
# RaiseException: inline SEH observation and unchanged behaviour
# ---------------------------------------------------------------------------


def _raise_exception_asm(*, install_seh: bool) -> _X86Asm:
    asm = _X86Asm()
    if install_seh:
        asm.push_abs("handler")  # push handler
        asm.push_fs0()  # push fs:[0]
        asm.mov_fs0_esp()  # mov fs:[0], esp
    asm.push_imm32(0)  # lpArguments
    asm.push_imm32(0)  # nNumberOfArguments
    asm.push_imm32(0)  # dwExceptionFlags
    asm.push_imm32(0xE06D7363)  # dwExceptionCode
    asm.mov_eax_abs("api0")
    asm.call_eax()
    asm.mov_ptr_abs_eax("retval")
    if install_seh:
        asm.pop_ecx()  # drop handler
        asm.pop_fs0()  # restore fs:[0]
    asm.ret()
    return asm


HANDLER_CONTINUE_SEARCH = b"\xb8\x01\x00\x00\x00\xc3"  # mov eax, 1; ret


def _run_raise_exception(config, *, install_seh: bool):
    asm = _raise_exception_asm(install_seh=install_seh)
    code = bytes(asm.buf) + HANDLER_CONTINUE_SEARCH
    data_offset = len(code)
    code += b"\x00" * 64
    se = Speakeasy(config=config)
    try:
        sc_addr = se.load_shellcode(data=code, arch="x86")
        emu = se.emu
        assert emu is not None
        values = {
            "data": sc_addr + data_offset,
            "retval": sc_addr + data_offset,
            "api0": emu.get_proc("kernel32", "RaiseException"),
            "handler": sc_addr + data_offset - len(HANDLER_CONTINUE_SEARCH),
        }
        for offset, key, addend in asm.patches:
            emu.mem_write(sc_addr + offset, struct.pack("<I", (values[key] + addend) & 0xFFFFFFFF))
        se.run_shellcode(sc_addr)
        prov = emu.get_dispatch_provenance()
        report = se.get_report()
        retval = int.from_bytes(se.mem_read(values["data"], 4), "little")
        return report, prov, values, retval
    finally:
        se.shutdown()


def test_inline_seh_raiseexception_records_code_flags_parameters_and_handler(config) -> None:
    report, prov, values, retval = _run_raise_exception(config, install_seh=True)

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    assert retval == 0

    event = _api_event(report, {"kernel32.RaiseException"})
    observation = event.observation
    assert observation["kind"] == diagnostics.OBSERVATION_KIND
    assert observation["diagnostic"] == "raise_exception"
    assert observation["exception_code"] == "0xe06d7363"
    assert observation["exception_flags"] == "0x0"
    assert observation["number_of_arguments"] == 0
    assert observation["parameters"] == []
    assert observation["noncontinuable"] is False
    assert observation["dispatch_enabled"] is True
    assert [int(handler, 16) for handler in observation["guest_handlers"]["seh"]] == [values["handler"]]
    assert observation["guest_handlers"]["veh"] == []
    assert observation["guest_handlers"]["unhandled_exception_filter"] in (None, "0x0")

    frame = observation["dispatch_provenance"]
    assert frame["diagnostic"] == "api_call_frame"
    assert frame["convention"]["name"] == "stdcall"
    assert frame["argc"] == 4
    assert frame["expected_cleanup_bytes"] == 16
    assert prov["last_exception"]["exception_code"] == "0xe06d7363"
    json.dumps(observation, ensure_ascii=False)


def test_raiseexception_without_handlers_still_returns_zero_and_continues(config) -> None:
    report, prov, values, retval = _run_raise_exception(config, install_seh=False)

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    assert retval == 0
    observation = _api_event(report, {"kernel32.RaiseException"}).observation
    assert observation["guest_handlers"]["seh"] == []
    assert observation["guest_handlers"]["veh"] == []
    assert observation["noncontinuable"] is False
    # The negative control must not fabricate a handler or an exception offer.
    assert prov["last_exception"] is None


# ---------------------------------------------------------------------------
# __CxxThrowException: existing non-continuable behaviour is unchanged
# ---------------------------------------------------------------------------


def test_cxx_throw_keeps_unhandled_behaviour_and_records_exception_dispatch(config) -> None:
    handler_code = b"\x31\xc0\xc3"  # xor eax, eax (EXCEPTION_CONTINUE_SEARCH); ret
    with Speakeasy(config=config) as se:
        base = se.load_shellcode(data=b"\xcc" * 0x2000, arch="x86")
        handler = base + 0x1000
        se.mem_write(handler, handler_code)
        add_veh = get_api(se, "kernel32", "AddVectoredExceptionHandler")
        throw = get_api(se, "msvcrt", "_CxxThrowException")
        code = guest_call(4, add_veh, 1, handler)
        code += guest_call(4, throw, 0x1234, 0)
        code += b"\xb8\x42\x00\x00\x00\xc3"  # mov eax, 42; ret (must not run)
        se.mem_write(base, code)

        se.run_shellcode(base)
        prov = se.emu.get_dispatch_provenance()
        run = se.get_report().runs[0]

        assert run.error is not None
        assert run.error.type == "unhandled_exception"
        exception_events = [event for event in run.events if event.event == "exception"]
        assert exception_events
        assert exception_events[-1].exception_code == 0xE06D7363

        last = prov["last_exception"]
        assert last["exception_code"] == "0xe06d7363"
        assert [int(value, 16) for value in last["guest_handlers"]["veh"]] == [handler]
        assert last["handled"] is None


# ---------------------------------------------------------------------------
# Entry frames: DllMain and thread entry
# ---------------------------------------------------------------------------


def test_dll_entry_frame_reports_stack_bounds_commit_guard_and_esp_plus_24(config, load_test_bin) -> None:
    with Speakeasy(config=config) as se:
        module = se.load_module(data=load_test_bin("dll_test_x86.dll.xz"))
        se.run_module(module)
        prov = se.emu.get_dispatch_provenance()
        report = se.get_report()

    assert all(run.error is None for run in report.runs)
    frame = next(frame for frame in prov["entry_frames"] if frame["run_type"] == "dll_entry")
    assert frame["kind"] == diagnostics.OBSERVATION_KIND
    assert frame["diagnostic"] == "entry_frame"
    assert frame["architecture"] == "x86"
    assert frame["run_name"] == "DLL_PROCESS_ATTACH"
    assert int(frame["esp"], 16) > 0
    assert int(frame["ebp"], 16) > 0
    assert frame["stack_mapping"]["mapped"] is True
    assert int(frame["stack_top"], 16) > int(frame["esp"], 16)
    assert frame["stack_commit_bytes"] is not None
    assert isinstance(frame["guard_pages"], list)
    assert frame["top_stack_words"], "entry stack words are missing"
    assert [argument["value"] for argument in frame["arguments"][:3]] == [
        hex(module.base),
        "0x1",
        "0x0",
    ]
    probe_offsets = [probe["offset"] for probe in frame["stack_probes"]]
    assert 0x24 in probe_offsets, "the DLL entry test_plan requires the [esp+0x24] probe"
    probe = next(item for item in frame["stack_probes"] if item["offset"] == 0x24)
    assert "available" in probe
    assert "mapped" in probe
    assert frame["entry_return_address"] is not None
    json.dumps(frame, ensure_ascii=False)


def test_thread_entry_top_stack_word_is_the_engine_return_address(config) -> None:
    asm = _X86Asm()
    # CreateThread(NULL, 0, thread_proc, NULL, 0, NULL)
    asm.push_imm32(0)  # lpThreadId
    asm.push_imm32(0)  # dwCreationFlags
    asm.push_imm32(0)  # lpParameter
    asm.push_abs("sc", addend=0)  # lpStartAddress, patched with the procedure offset below
    asm.push_imm32(0)  # dwStackSize
    asm.push_imm32(0)  # lpThreadAttributes
    asm.mov_eax_abs("api0")
    asm.call_eax()
    asm.ret()
    thread_proc_offset = len(asm.buf)
    asm.ret()  # thread procedure: return to the engine
    # The start-address patch was recorded before the procedure offset was known;
    # rewrite its addend now.
    offset, key, _addend = asm.patches[0]
    asm.patches[0] = (offset, key, thread_proc_offset)

    report, prov, values, reads = _run_asms(
        config, asm, api_calls=[("api0", "kernel32", "CreateThread")]
    )

    assert all(run.error is None for run in report.runs)
    frame = next(frame for frame in prov["entry_frames"] if frame["run_type"] == "thread")
    assert frame["diagnostic"] == "entry_frame"
    assert frame["entry_return_address"] is not None
    assert frame["entry_return_address_provenance"]["value"] == frame["entry_return_address"]
    assert frame["entry_return_address_provenance"]["address"] == frame["esp"]
    assert frame["top_stack_words"]
    assert frame["top_stack_words"][0]["value"] == frame["entry_return_address"]
    assert frame["arguments"] and frame["arguments"][0]["value"] is not None


# ---------------------------------------------------------------------------
# Stack overflow / guard / module provenance
# ---------------------------------------------------------------------------


def test_recursive_stack_overflow_still_terminates_and_reports_stack_window(config) -> None:
    # call to itself (rel32 = -5) grows the stack by one return address per iteration.
    with Speakeasy(config=config) as se:
        base = se.load_shellcode(data=b"\xe8\xfb\xff\xff\xff", arch="x86")
        se.run_shellcode(base)
        report = se.get_report()

    run = report.runs[0]
    assert run.error is not None, "a genuine stack overflow must keep failing"
    assert run.error.type in {"invalid_write", "invalid_read", "invalid_fetch"}
    error_diag = run.error.diagnostics
    assert error_diag is not None
    dispatch_diag = error_diag["dispatch_provenance"]
    fault = dispatch_diag["fault_provenance"]
    assert fault["diagnostic"] == "fault"
    assert fault["stack"]["esp_probes"], "fault-time stack probes are missing"
    assert fault["stack"]["esp"] is not None
    assert dispatch_diag["last_entry_frame"]["run_type"] == "shellcode"
    assert fault["nearest_mappings"]["below"] is not None or fault["address_provenance"]["mapped"] is False
    json.dumps(error_diag, ensure_ascii=False)


def test_guard_page_state_is_reported_without_changing_protection(config) -> None:
    with Speakeasy(config=config) as se:
        se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        emu = se.emu
        page = emu.mem_map(0x1000, tag="test.fx006.guard")
        emu.set_guard_pages(page, 0x1000, 0x04)  # PERM_MEM_RW
        recorded = diagnostics.fault_provenance(emu, pc=page, address=page, access_type="read")
        assert recorded["guard_page"] is not None
        assert recorded["guard_page"]["page"] == hex(page)
        assert recorded["guard_page"]["guarded"] is True
        assert emu.guard_pages.get(page) == 0x04, "diagnostics must not consume the guard state"
        json.dumps(recorded, ensure_ascii=False)


def test_module_mapping_and_callback_provenance(config, load_test_bin) -> None:
    with Speakeasy(config=config) as se:
        module = se.load_module(data=load_test_bin("dll_test_x86.dll.xz"))
        emu = se.emu
        address = module.base + 0x1000
        recorded = diagnostics.fault_provenance(emu, pc=address, address=address, access_type="read")
        assert recorded["pc_provenance"]["module"] == module.name
        assert recorded["pc_provenance"]["module_base"] == hex(module.base)
        assert recorded["module_sections"], "image sections are missing"
        section = next(section for section in recorded["module_sections"] if section["contains_pc"])
        assert section["name"]
        assert "executable" in section
        assert recorded["callbacks"]["active_api_frame"] is None
        json.dumps(recorded, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Error-report marker
# ---------------------------------------------------------------------------


def test_error_context_summary_carries_the_dispatch_marker(config) -> None:
    with Speakeasy(config=config) as se:
        base = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        get_module = se.emu.get_proc("kernel32", "GetModuleHandleW")
        code = b"\x6a\x00\xb8" + struct.pack("<I", get_module) + b"\xff\xd0"
        code += b"\xb8\xef\xbe\xad\xde\xff\xe0"  # jmp 0xdeadbeef
        se.mem_write(base, code)
        se.run_shellcode(base)
        report = se.get_report()

    error = report.runs[0].error
    assert error is not None
    assert "last_api=" in error.context_summary
    assert error.diagnostics is not None
    assert "dispatch_provenance" in error.diagnostics
