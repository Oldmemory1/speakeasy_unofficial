"""
Contract tests for the FX-008 object-state diagnostics.

FX-008 is a diagnostic work item: it adds read-only evidence for three object
tables and the SEH chain of four low-confidence samples:

* ``shell32.SHGetMalloc``: the ``ppMalloc`` argument, the interface pointer the
  handler wrote, the IMalloc base and the ``Release`` (+0x8 on x86) / ``Free``
  (+0x14 on x86) vtable slots, including the guest dereference chain
  ``[[ppMalloc]] -> vtable -> slot``;
* ``kernel32.EnterCriticalSection``: the guest CRITICAL_SECTION owner,
  recursion count, lock count and the uninitialized/unreadable classification
  around the existing branch, including the cross-thread ``ApiEmuError`` path;
* ``kernel32.DeleteCriticalSection``: the TEB ExceptionList head and the
  registered ``Next``/``Handler`` records at the last API before f6500417's
  guest-side SEH-unwinder fault (FX-006 owns the dispatch itself);
* ``user32.UpdateWindow``: the hWnd value, window-object lookup, window-class
  lookup and ``wclass`` presence for the invalid-handle / destroyed-window /
  valid-window outcomes.

The tests pin the additive contract and the unchanged behaviour:

* the handlers keep their existing return values, guest memory writes and
  exception paths (S_OK, TRUE/FALSE + last error, ApiEmuError, AttributeError);
* SHGetMalloc's returned vtables are callable from guest code (Free/Release);
* observations are JSON-safe, merged under one report key and never raise.

No batch sample is executed here.  No environment variables, monkey patches,
address/SHA special cases or handler semantic changes are used.
"""

from __future__ import annotations

import json
import struct
import types
from collections.abc import Generator
from typing import Any

from speakeasy import Speakeasy
from speakeasy.errors import ApiEmuError
from speakeasy.profiler import GuestCallbackFrame
from speakeasy.windows import guest_callbacks, objman
from speakeasy.windows import object_state_diagnostics as diagnostics
from speakeasy.winenv import arch as e_arch
from speakeasy.winenv.api.api import ApiContext, HandlerArgs
from speakeasy.winenv.defs.windows import windows as windefs
from tests.handler_harness import alloc, get_win32_emu, start_process

OBSERVATION_KEY = "object_state"


# ---------------------------------------------------------------------------
# Direct handler calls that keep the ApiContext
# ---------------------------------------------------------------------------


def _call_capture(se: Speakeasy, dll: str, name: str, argv: list[int], *, capture_exception: bool = False):
    """
    Call a handler with the dispatch context and return ``(result, ctx)``.

    With ``capture_exception`` an exception is returned instead of raised so the
    test can inspect the observation a handler attached before raising.
    """
    emu = se.emu
    mod, func_attrs = emu.get_api_handler(dll, name)
    _, func, argc, conv, _ = func_attrs
    if argc == e_arch.VAR_ARGS:
        emu.set_func_args(emu.stack_base, 0, *argv, conv=conv)
        argv = []
    assert argc in (e_arch.VAR_ARGS, len(argv))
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
    error: BaseException | None = None
    rv: Any = None
    try:
        rv = func(mod, emu, list(argv), ctx)
        if isinstance(rv, Generator):
            rv = guest_callbacks.start_api_handler(emu, frame, rv)
    except BaseException as exc:
        if not capture_exception:
            raise
        error = exc
    finally:
        emu._active_api_frame = previous
    if capture_exception:
        return error, ctx
    return rv, ctx


def _observation(ctx: ApiContext) -> dict[str, Any]:
    attached = ctx.get("_api_observation")
    assert isinstance(attached, dict), "handler did not attach an observation"
    observation = attached[OBSERVATION_KEY]
    # The report field must be JSON-safe.
    json.dumps(observation, ensure_ascii=False, sort_keys=True)
    return observation


def _api_event(report, api_name: str):
    events = report.entry_points[0].events or []
    matches = [
        event
        for event in events
        if getattr(event, "event", None) == "api" and getattr(event, "api_name", None) == api_name
    ]
    assert matches, f"no {api_name} event recorded"
    return matches[-1]


def _api_names(report) -> list[str]:
    events = report.entry_points[0].events or []
    return [
        getattr(event, "api_name", "") or ""
        for event in events
        if getattr(event, "event", None) == "api"
    ]


def _read_bytes(se: Speakeasy, address: int, size: int) -> bytes:
    return se.mem_read(address, size)


def _read_u32(se: Speakeasy, address: int) -> int:
    return int.from_bytes(se.mem_read(address, 4), "little")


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

    def push_abs(self, key: str) -> None:
        self.buf += b"\x68"
        self.imm32(key)

    def push_eax(self) -> None:
        self.buf += b"\x50"

    def mov_eax_abs(self, key: str) -> None:
        self.buf += b"\xb8"
        self.imm32(key)

    def mov_eax_from_abs(self, key: str) -> None:
        self.buf += b"\xa1"
        self.imm32(key)

    def mov_eax_from_eax(self) -> None:
        self.buf += b"\x8b\x00"

    def mov_ecx_from_eax(self) -> None:
        self.buf += b"\x8b\x08"

    def mov_ptr_abs_eax(self, key: str) -> None:
        self.buf += b"\xa3"
        self.imm32(key)

    def mov_ptr_abs_ecx(self, key: str) -> None:
        self.buf += b"\x89\x0d"
        self.imm32(key)

    def mov_u32_ptr_eax(self, value: int) -> None:
        self.buf += b"\xc7\x00" + struct.pack("<I", value & 0xFFFFFFFF)

    def mov_u32_ptr_eax_disp8(self, disp: int, value: int) -> None:
        self.buf += b"\xc7\x40" + bytes([disp]) + struct.pack("<I", value & 0xFFFFFFFF)

    def mov_fs0_eax(self) -> None:
        # mov dword ptr fs:[0], eax  (ModRM 0x05 = [disp32], reg=EAX)
        self.buf += b"\x64\x89\x05\x00\x00\x00\x00"

    def call_eax(self) -> None:
        self.buf += b"\xff\xd0"

    def call_ptr_ecx_disp8(self, disp: int) -> None:
        self.buf += b"\xff\x51" + bytes([disp])

    def ret(self) -> None:
        self.buf += b"\xc3"


def _run_shellcode(config, asm: _X86Asm, *, api_calls, data_size: int = 64, data_slots=None):
    """Assemble, patch and run x86 shellcode; return ``(report, emu, values)``."""
    code = bytes(asm.buf)
    data_offset = len(code)
    code += b"\x00" * data_size

    se = Speakeasy(config=config)
    try:
        sc_addr = se.load_shellcode(data=code, arch="x86")
        emu = se.emu
        assert emu is not None
        values: dict[str, int] = {"data": sc_addr + data_offset}
        for key, offset in (data_slots or {}).items():
            values[key] = sc_addr + data_offset + offset
        for key, dll, name in api_calls:
            values[key] = emu.get_proc(dll, name)
        assert all(values.values())
        for offset, key, addend in asm.patches:
            emu.mem_write(sc_addr + offset, struct.pack("<I", (values[key] + addend) & 0xFFFFFFFF))
        se.run_shellcode(sc_addr)
        values["thread_id"] = getattr(getattr(emu, "curr_thread", None), "tid", None)
        return se.get_report(), emu, values
    finally:
        se.shutdown()


# ---------------------------------------------------------------------------
# Module contract
# ---------------------------------------------------------------------------


def test_module_exposes_explicit_read_only_interface() -> None:
    assert diagnostics.OBJECT_STATE_SCHEMA_VERSION == 1
    assert diagnostics.OBSERVATION_KIND == "object_state_diagnostic"
    assert diagnostics.OBSERVATION_KEY == OBSERVATION_KEY
    for name in (
        "attach_observation",
        "critical_section_observation",
        "shgetmalloc_observation",
        "teb_exception_list_observation",
        "window_object_observation",
    ):
        assert callable(getattr(diagnostics, name))


def test_attach_observation_merges_and_never_raises() -> None:
    ctx = ApiContext(func_name="test.api")

    diagnostics.attach_observation(ctx, lambda: {"one": 1})
    diagnostics.attach_observation(ctx, lambda: {"two": 2})
    assert ctx["_api_observation"][OBSERVATION_KEY] == {"one": 1, "two": 2}

    diagnostics.attach_observation(ctx, lambda: 1 / 0)
    assert ctx["_api_observation"][OBSERVATION_KEY] == {"one": 1, "two": 2}

    diagnostics.attach_observation(None, lambda: {"ignored": True})


# ---------------------------------------------------------------------------
# SHGetMalloc: interface pointer and IMalloc vtable slots
# ---------------------------------------------------------------------------


def test_shgetmalloc_null_output_keeps_success_and_reports_nothing_written(dll_emu) -> None:
    se = dll_emu
    start_process(se)

    rv, ctx = _call_capture(se, "shell32", "SHGetMalloc", [0])

    assert rv == windefs.S_OK
    observation = _observation(ctx)
    assert observation["diagnostic"] == "shgetmalloc"
    assert observation["pp_malloc"]["value"] is None
    assert observation["interface"]["base"] is None
    assert observation["writes"] == {"pp_malloc": False, "interface_pointer": None}


def test_shgetmalloc_writes_usable_free_and_release_vtable_slots(config) -> None:
    asm = _X86Asm()
    # ppMalloc output slot, SHGetMalloc return value, written interface pointer,
    # vtable base the guest reads from [interface].
    asm.push_abs("pp_malloc")
    asm.mov_eax_abs("shgetmalloc")
    asm.call_eax()
    asm.mov_ptr_abs_eax("rv")
    asm.mov_eax_from_abs("pp_malloc")
    asm.mov_ptr_abs_eax("interface_pointer")
    asm.mov_ecx_from_eax()
    asm.mov_ptr_abs_ecx("vtable")
    # Free(this=interface, pv=0): vtable slot 5 = +0x14 on x86.
    asm.push_imm32(0)
    asm.push_eax()
    asm.call_ptr_ecx_disp8(0x14)
    # Release(this=interface): vtable slot 2 = +0x8 on x86.
    asm.mov_eax_from_abs("interface_pointer")
    asm.mov_ecx_from_eax()
    asm.push_eax()
    asm.call_ptr_ecx_disp8(0x08)
    asm.ret()

    report, emu, values = _run_shellcode(
        config,
        asm,
        api_calls=[("shgetmalloc", "shell32", "SHGetMalloc")],
        data_size=32,
        data_slots={"pp_malloc": 0, "rv": 4, "interface_pointer": 8, "vtable": 12},
    )

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    pp_malloc = values["pp_malloc"]
    # The run wrote SHGetMalloc's return value and the interface pointer.
    assert _read_u32(emu, values["rv"]) == windefs.S_OK
    interface_pointer = _read_u32(emu, values["interface_pointer"])
    vtable = _read_u32(emu, values["vtable"])
    assert interface_pointer != 0
    assert vtable != 0
    assert _read_u32(emu, pp_malloc) == interface_pointer
    assert _read_u32(emu, interface_pointer) == vtable

    names = _api_names(report)
    assert any(name.endswith("IMalloc.Free") for name in names), names
    assert any(name.endswith("IUnknown.Release") for name in names), names

    event = _api_event(report, "shell32.SHGetMalloc")
    observation = event.observation[OBSERVATION_KEY]
    json.dumps(observation, ensure_ascii=False, sort_keys=True)
    assert observation["kind"] == diagnostics.OBSERVATION_KIND
    assert observation["diagnostic"] == "shgetmalloc"
    assert observation["pp_malloc"]["value"] == hex(pp_malloc)
    assert observation["writes"]["pp_malloc"] is True
    assert observation["writes"]["interface_pointer"] == hex(interface_pointer)

    interface = observation["interface"]
    assert interface["name"] == "IMalloc"
    assert interface["base"] == hex(vtable)
    release = interface["vtable"]["Release"]
    free = interface["vtable"]["Free"]
    assert release["offset"] == "0x8"
    assert free["offset"] == "0x14"
    assert release["slot"]["nonzero"] is True
    assert free["slot"]["nonzero"] is True
    assert int(release["slot"]["value"], 16) != 0
    assert int(free["slot"]["value"], 16) != 0

    guest = interface["guest_dereference"]
    assert guest["interface_pointer"]["value"] == hex(interface_pointer)
    assert guest["vtable_pointer"]["value"] == hex(vtable)
    assert guest["release_target"]["address"] == hex(vtable + 0x8)
    assert guest["free_target"]["address"] == hex(vtable + 0x14)
    assert guest["release_target"]["slot"]["value"] == release["slot"]["value"]
    assert guest["free_target"]["slot"]["value"] == free["slot"]["value"]


# ---------------------------------------------------------------------------
# CRITICAL_SECTION owner/recursion diagnostics
# ---------------------------------------------------------------------------


def _init_critical_section(se: Speakeasy, cs: int) -> None:
    rv, _ = _call_capture(se, "kernel32", "InitializeCriticalSectionAndSpinCount", [cs, 0])
    assert rv == 1


def test_enter_critical_section_reports_owner_and_recursion(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    emu = get_win32_emu(se)
    cs = alloc(se, b"\x00" * 64)
    _init_critical_section(se, cs)
    tid = emu.curr_thread.tid

    rv, _ = _call_capture(se, "kernel32", "EnterCriticalSection", [cs])
    assert rv is None
    rv, ctx = _call_capture(se, "kernel32", "EnterCriticalSection", [cs])
    assert rv is None

    observation = _observation(ctx)
    assert observation["diagnostic"] == "critical_section"
    assert observation["outcome"] == "reentrant"
    assert observation["requesting_thread_id"] == tid
    assert observation["classification"]["initialized"] is True
    assert observation["classification"]["owner_matches_requester"] is True
    assert observation["before"]["owning_thread"] == tid
    assert observation["before"]["recursion_count"] == 1
    assert observation["after"]["owning_thread"] == tid
    assert observation["after"]["recursion_count"] == 2
    # The existing guest-visible state is unchanged.
    assert _read_u32(se, cs + 8) == 2
    assert _read_u32(se, cs + 4) == 1


def test_enter_critical_section_cross_thread_keeps_error_and_reports_owner(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    emu = get_win32_emu(se)
    cs = alloc(se, b"\x00" * 64)
    _init_critical_section(se, cs)
    owner = emu.curr_thread
    _call_capture(se, "kernel32", "EnterCriticalSection", [cs])
    assert _read_u32(se, cs + 0xC) == owner.tid

    contender = objman.Thread(emu, stack_base=emu.stack_base, stack_commit=0x4000)
    emu.om.add_object(contender)
    emu.curr_process.threads.append(contender)
    emu.curr_thread = contender
    try:
        error, ctx = _call_capture(
            se, "kernel32", "EnterCriticalSection", [cs], capture_exception=True
        )
    finally:
        emu.curr_thread = owner

    assert isinstance(error, ApiEmuError)
    assert "cannot block on a lock owned by another thread" in str(error)
    observation = _observation(ctx)
    assert observation["outcome"] == "cross_thread_blocked"
    assert observation["contention"] == "owned_by_other_thread"
    assert observation["requesting_thread_id"] == contender.tid
    assert observation["before"]["owning_thread"] == owner.tid
    assert observation["classification"]["owner_matches_requester"] is False
    # The failed enter did not change the guest-visible owner/recursion.
    assert _read_u32(se, cs + 0xC) == owner.tid
    assert _read_u32(se, cs + 8) == 1


def test_enter_uninitialized_critical_section_reports_state_and_keeps_outcome(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    cs = alloc(se, b"\x00" * 64)
    assert se.mem_read(cs, 64) == b"\x00" * 64

    error, ctx = _call_capture(se, "kernel32", "EnterCriticalSection", [cs], capture_exception=True)

    observation = _observation(ctx)
    assert observation["diagnostic"] == "critical_section"
    assert observation["classification"]["initialized"] is False
    assert observation["classification"]["all_zero"] is True
    assert observation["contention"] == "uninitialized"
    # Pre-existing behaviour is preserved: a zeroed CS is not the unlocked marker,
    # so the existing cross-thread branch raises ApiEmuError.
    assert isinstance(error, ApiEmuError)


# ---------------------------------------------------------------------------
# TEB.ExceptionList / registered SEH records at the last API
# ---------------------------------------------------------------------------


def test_delete_critical_section_reports_teb_exception_list(config) -> None:
    asm = _X86Asm()
    asm.mov_eax_abs("record")
    asm.mov_u32_ptr_eax(0xFFFFFFFF)
    asm.mov_u32_ptr_eax_disp8(0x04, 0x40404040)
    asm.mov_fs0_eax()
    asm.push_abs("cs")
    asm.mov_eax_abs("delete_critical_section")
    asm.call_eax()
    asm.ret()

    report, emu, values = _run_shellcode(
        config,
        asm,
        api_calls=[("delete_critical_section", "kernel32", "DeleteCriticalSection")],
        data_size=96,
        data_slots={"cs": 0, "record": 64},
    )

    entry = report.entry_points[0]
    assert entry.error is None, entry.error
    cs = values["cs"]
    record = values["record"]
    assert _read_bytes(emu, cs, 64) == b"\x00" * 64

    event = _api_event(report, "kernel32.DeleteCriticalSection")
    observation = event.observation[OBSERVATION_KEY]
    json.dumps(observation, ensure_ascii=False, sort_keys=True)
    assert observation["diagnostic"] == "exception_list"
    assert observation["available"] is True
    assert observation["exception_list_head"] == hex(record)
    assert observation["stop_reason"] == "terminator"
    assert observation["records"]
    first = observation["records"][0]
    assert first["address"] == hex(record)
    assert first["next"] == "0xffffffff"
    assert first["handler"] == "0x40404040"
    assert observation["thread_id"] == values["thread_id"]


def test_delete_critical_section_without_teb_reports_unavailable(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    cs = alloc(se, b"\x00" * 64)

    rv, ctx = _call_capture(se, "kernel32", "DeleteCriticalSection", [cs])

    assert rv is None
    observation = _observation(ctx)
    assert observation["diagnostic"] == "exception_list"
    assert observation["available"] is False
    assert observation["stop_reason"] in {"no_teb", "no_thread", "unreadable"}


# ---------------------------------------------------------------------------
# UpdateWindow: hWnd -> window object -> window class -> wclass
# ---------------------------------------------------------------------------


def _create_window(se: Speakeasy, class_name: str = "FX008WindowClass", *, wndproc=None) -> int:
    emu = get_win32_emu(se)
    emu.sessman.create_window_class(types.SimpleNamespace(lpfnWndProc=0), class_name)
    return emu.sessman.create_window(class_name=class_name, wndproc=wndproc)


def test_update_window_invalid_handle_keeps_false_and_reports_missing_window(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    emu = get_win32_emu(se)
    invalid = 0x00DEAD00

    rv, ctx = _call_capture(se, "user32", "UpdateWindow", [invalid])

    assert not rv
    assert emu.get_last_error() == windefs.ERROR_INVALID_WINDOW_HANDLE
    observation = _observation(ctx)
    assert observation["diagnostic"] == "window_object"
    assert observation["hwnd"] == hex(invalid)
    assert observation["classification"] == "missing_window"
    assert observation["window"]["found"] is False
    assert observation["window"]["handle_open"] is False


def test_update_window_valid_window_keeps_true_and_reports_object(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    hwnd = _create_window(se)

    rv, ctx = _call_capture(se, "user32", "UpdateWindow", [hwnd])

    assert bool(rv) is True
    observation = _observation(ctx)
    assert observation["classification"] == "usable"
    window = observation["window"]
    assert window["found"] is True
    assert window["handle_open"] is True
    assert window["class_name"] == "FX008WindowClass"
    assert observation["window_class"]["found"] is True
    assert observation["window_class"]["wclass_present"] is True


def test_update_window_after_destroy_keeps_false_and_reports_closed_handle(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    hwnd = _create_window(se)
    rv, _ = _call_capture(se, "user32", "DestroyWindow", [hwnd])
    assert rv == 1

    rv, ctx = _call_capture(se, "user32", "UpdateWindow", [hwnd])

    assert not rv
    observation = _observation(ctx)
    assert observation["classification"] == "missing_window"
    assert observation["window"]["found"] is False
    assert observation["window"]["handle_open"] is False
    assert observation["window"]["destroyed_or_absent"] is True


def test_update_window_missing_wclass_keeps_attribute_error_and_reports_state(dll_emu) -> None:
    se = dll_emu
    start_process(se)
    emu = get_win32_emu(se)
    hwnd = _create_window(se, wndproc=0x401000)
    window_class = emu.sessman.get_window_class("FX008WindowClass")
    assert window_class is not None
    window_class.wclass = None

    error, ctx = _call_capture(se, "user32", "UpdateWindow", [hwnd], capture_exception=True)

    # The pre-existing handler path is preserved: it still dereferences
    # wclass.lpfnWndProc and raises AttributeError on the None class object.
    assert isinstance(error, AttributeError)
    assert "NoneType" in str(error)
    observation = _observation(ctx)
    assert observation["classification"] == "missing_wclass"
    assert observation["window"]["found"] is True
    assert observation["window_class"]["found"] is True
    assert observation["window_class"]["wclass_present"] is False
    assert observation["window_class"]["wndproc_available"] is False
