"""
FX-010 diagnostic contract tests: GUI message loop and IsValidAcl predicate BOOL.

The work order (``GUI / message_loop``, diagnostic mode) asks for evidence only:

* ``GetMessage``/``DispatchMessage`` sequence and idle policy: which MSG the
  guest received, whether the queue was empty, the idle-wakeup accounting, the
  return value and whether the call ended the run with ``gui_message_wait``.
* ``IsValidAcl``: the argument pointer (NULL vs readable ACL), the FALSE
  predicate return, and the fact that the predicate-BOOL policy leaves
  ``LastError`` untouched.

Every observation is read-only.  These tests assert the new evidence *and* the
pre-existing behaviour on the same calls: handler return values, the empty
queue ``gui_message_wait`` termination, WM_QUIT delivery and queue semantics
must stay exactly as they are.

The CSV test plan asks for ``IsValidAcl(NULL)=FALSE`` and "valid ACL=TRUE".
TRUE for a valid ACL needs new handler semantics, which diagnostic mode
forbids; the valid-ACL test therefore asserts the current FALSE return and the
explicit observation limitation, and never fabricates TRUE.

These tests fail against the pre-FX-010 implementation (``ApiEvent.observation``
is ``None`` for these calls) and pass once the read-only observations are
attached.  The tests use only the public engine API, so the base worktree fails
on assertions rather than on a missing module import.
"""

from __future__ import annotations

import struct

from speakeasy import Speakeasy
from speakeasy.winenv.defs.windows import user32 as u32defs

WM_USER = 0x0400
WM_QUIT = u32defs.WM_QUIT
WM_NULL = u32defs.WM_NULL

OBSERVATION_KIND = "message_loop_diagnostic"
PREDICATE_OBSERVATION_KIND = "signature_predicate_diagnostic"
MERGE_KEY = "message_loop_trace"

# Data-region offsets used by the shellcode below.
RV0 = 0x00
RV1 = 0x04
RV2 = 0x08
MSG_OFF = 0x20
ACL_OFF = 0x20


class _X86Asm:
    """Tiny x86 emitter: pushes, API calls and stores into the data region."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.patches: list[tuple[int, tuple, int]] = []

    def _imm32(self, key: tuple, addend: int = 0) -> None:
        offset = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.patches.append((offset, key, addend))

    def push_imm32(self, value: int) -> None:
        self.buf += b"\x68" + struct.pack("<I", value & 0xFFFFFFFF)

    def push_eax(self) -> None:
        self.buf += b"\x50"

    def push_data(self, offset: int) -> None:
        # Push the absolute address of the data region (a pointer argument).
        self.buf += b"\x68"
        self._imm32(("data",), offset)

    def mov_eax_api(self, dll: str, name: str) -> None:
        self.buf += b"\xB8"
        self._imm32(("api", dll, name))

    def call_eax(self) -> None:
        self.buf += b"\xFF\xD0"

    def store_eax(self, offset: int) -> None:
        self.buf += b"\xA3"
        self._imm32(("data",), offset)

    def ret(self) -> None:
        self.buf += b"\xC3"


def _run_x86(config, asm: _X86Asm, data: bytes, read_offsets: tuple[int, ...]):
    """Load ``asm`` plus a data region as x86 shellcode, run it, return slots/report."""
    code = bytes(asm.buf) + data
    data_off = len(asm.buf)

    se = Speakeasy(config=config)
    try:
        sc = se.load_shellcode(data=code, arch="x86")
        emu = se.emu
        assert emu is not None
        data_addr = sc + data_off
        values = {("data",): data_addr}
        for offset, key, addend in asm.patches:
            if key[0] == "api":
                _, dll, name = key
                addr = emu.get_proc(dll, name)
                assert addr, f"get_proc failed for {dll}!{name}"
                values[key] = addr
            target = values[key] + addend
            emu.mem_write(sc + offset, struct.pack("<I", target & 0xFFFFFFFF))

        se.run_shellcode(sc)
        report = se.get_report()
        slots = {
            offset: int.from_bytes(emu.mem_read(data_addr + offset, 4), "little")
            for offset in read_offsets
        }
        return slots, report
    finally:
        se.shutdown()


def _events(report):
    entry = report.entry_points[0]
    return [e for e in (entry.events or []) if getattr(e, "event", None) == "api"]


def _events_named(report, api_name: str):
    return [e for e in _events(report) if getattr(e, "api_name", None) == api_name]


def _observation(event, kind: str = OBSERVATION_KIND):
    observation = getattr(event, "observation", None)
    assert isinstance(observation, dict), (
        f"{getattr(event, 'api_name', '?')} event has no observation "
        "(pre-FX-010 implementation)"
    )
    if observation.get("kind") == kind:
        return observation
    nested = observation.get(MERGE_KEY)
    assert isinstance(nested, dict) and nested.get("kind") == kind, (
        f"no {kind!r} observation (top-level kind="
        f"{observation.get('kind')!r}, keys={sorted(observation)})"
    )
    return nested


def _summary(report):
    entry = report.entry_points[0]
    error = entry.error
    return {
        "error_type": None if error is None else str(error.type),
        "pc": None if error is None else error.pc,
    }


# ---------------------------------------------------------------------------
# GetMessage: empty-queue idle policy
# ---------------------------------------------------------------------------


def _two_empty_get_messages() -> _X86Asm:
    asm = _X86Asm()
    for slot in (RV0, RV1):
        asm.push_imm32(0)  # wMsgFilterMax
        asm.push_imm32(0)  # wMsgFilterMin
        asm.push_imm32(0)  # hWnd
        asm.push_data(MSG_OFF)  # lpMsg
        asm.mov_eax_api("user32", "GetMessageA")
        asm.call_eax()
        asm.store_eax(slot)
    asm.ret()
    return asm


def test_empty_queue_get_message_observations_and_gui_message_wait(config):
    slots, report = _run_x86(config, _two_empty_get_messages(), b"\x00" * 0x40, (RV0, RV1))

    # Behaviour baseline: the first empty call is the bounded WM_NULL idle
    # wakeup (TRUE); the second call still ends the run with gui_message_wait.
    assert slots[RV0] == 1
    assert slots[RV1] == 1
    summary = _summary(report)
    assert summary["error_type"] == "gui_message_wait"
    assert summary["pc"] is not None

    events = _events_named(report, "user32.GetMessageA")
    assert len(events) == 2, [e.api_name for e in _events(report)]

    first = _observation(events[0])
    assert first["kind"] == OBSERVATION_KIND
    assert first["schema_version"] == 1
    assert first["api"] == "user32.GetMessageA"
    assert first["domain"] == "gui_message_loop"
    assert first["handler_family"] == "GetMessage"
    assert first["return_value"] == "0x1"
    assert first["return_meaning"] == "wm_null_idle_wakeup"
    assert first["run_ending"] is False
    assert first["message"]["available"] is True
    assert first["message"]["readable"] is True
    assert first["message"]["fields"]["message"] == WM_NULL
    assert first["message"]["message_name"] == "WM_NULL"
    assert first["message"]["lp_msg_write"] == "written"
    assert first["message_queue"]["available"] is True
    assert first["message_queue"]["length"] == 0
    assert first["message_queue"]["idle_policy"]["max_idle_wakeups"] == 1
    assert first["message_queue"]["idle_policy"]["idle_wakeups"] == 1
    assert first["thread"]["available"] is True
    assert isinstance(first["thread"]["tid"], int)
    assert first["sequence"]["index"] == 1
    assert first["sequence"]["previous_api"] is None
    assert first["caller"]["call_pc"] is not None

    second = _observation(events[1])
    assert second["return_meaning"] == "run_ending_empty_queue"
    assert second["run_ending"] is True
    # The handler returns before writing lpMsg when the idle policy ends the run.
    assert second["message"]["lp_msg_write"] == "skipped_by_run_ending"
    assert second["message_queue"]["idle_policy"]["idle_wakeups"] == 1
    assert second["sequence"]["index"] == 2
    assert second["sequence"]["previous_api"] == "user32.GetMessageA"
    assert second["sequence"]["tail"][-1]["api"] == "user32.GetMessageA"


# ---------------------------------------------------------------------------
# GetMessage: WM_QUIT and a posted message keep the pump going
# ---------------------------------------------------------------------------


def test_get_message_wm_quit_observation_keeps_false_return(config):
    asm = _X86Asm()
    asm.push_imm32(0)  # nExitCode
    asm.mov_eax_api("user32", "PostQuitMessage")
    asm.call_eax()
    asm.push_imm32(0)
    asm.push_imm32(0)
    asm.push_imm32(0)
    asm.push_data(MSG_OFF)
    asm.mov_eax_api("user32", "GetMessageA")
    asm.call_eax()
    asm.store_eax(RV0)
    asm.ret()

    slots, report = _run_x86(config, asm, b"\x00" * 0x40, (RV0,))

    # Behaviour baseline: WM_QUIT is delivered and GetMessage returns FALSE;
    # the run completes normally.
    assert slots[RV0] == 0
    assert _summary(report)["error_type"] is None

    events = _events_named(report, "user32.GetMessageA")
    assert len(events) == 1
    observation = _observation(events[0])
    assert observation["return_value"] == "0x0"
    assert observation["return_meaning"] == "wm_quit"
    assert observation["run_ending"] is False
    assert observation["message"]["fields"]["message"] == WM_QUIT
    assert observation["message"]["message_name"] == "WM_QUIT"
    assert observation["message_queue"]["length"] == 0
    assert observation["message_queue"]["idle_policy"]["idle_wakeups"] == 0


def test_get_message_posted_message_observation_keeps_true_return(config):
    asm = _X86Asm()
    asm.mov_eax_api("kernel32", "GetCurrentThreadId")
    asm.call_eax()
    asm.push_imm32(0x1234)  # lParam
    asm.push_imm32(0x5678)  # wParam
    asm.push_imm32(WM_USER)  # Msg
    asm.push_eax()  # idThread
    asm.mov_eax_api("user32", "PostThreadMessageA")
    asm.call_eax()
    asm.store_eax(RV0)

    asm.push_imm32(0)
    asm.push_imm32(0)
    asm.push_imm32(0)
    asm.push_data(MSG_OFF)
    asm.mov_eax_api("user32", "GetMessageA")
    asm.call_eax()
    asm.store_eax(RV1)
    asm.ret()

    slots, report = _run_x86(config, asm, b"\x00" * 0x40, (RV0, RV1))

    # Behaviour baseline: the posted message is delivered and GetMessage is TRUE.
    assert slots[RV0] == 1
    assert slots[RV1] == 1
    assert _summary(report)["error_type"] is None

    events = _events_named(report, "user32.GetMessageA")
    assert len(events) == 1
    observation = _observation(events[0])
    assert observation["return_meaning"] == "message_delivered"
    fields = observation["message"]["fields"]
    assert fields["message"] == WM_USER
    assert fields["wparam"] == 0x5678
    assert fields["lparam"] == 0x1234
    assert observation["message_queue"]["length"] == 0
    assert observation["message_queue"]["idle_policy"]["idle_wakeups"] == 0

    # Other APIs keep their previous (absent) observation.
    for event in _events(report):
        if getattr(event, "api_name", None) != "user32.GetMessageA":
            assert getattr(event, "observation", None) is None


# ---------------------------------------------------------------------------
# DispatchMessage
# ---------------------------------------------------------------------------


def test_dispatch_message_observation_reports_msg_and_lresult(config):
    msg = struct.pack("<7I", 0x1234, WM_USER, 0xAA, 0xBB, 0, 0, 0)
    data = bytearray(0x40)
    data[MSG_OFF : MSG_OFF + len(msg)] = msg

    asm = _X86Asm()
    asm.push_data(MSG_OFF)
    asm.mov_eax_api("user32", "DispatchMessageA")
    asm.call_eax()
    asm.store_eax(RV0)
    asm.ret()

    slots, report = _run_x86(config, asm, bytes(data), (RV0,))

    # Behaviour baseline: a message with no window procedure returns 0.
    assert slots[RV0] == 0
    assert _summary(report)["error_type"] is None

    events = _events_named(report, "user32.DispatchMessageA")
    assert len(events) == 1
    observation = _observation(events[0])
    assert observation["api"] == "user32.DispatchMessageA"
    assert observation["handler_family"] == "DispatchMessage"
    assert observation["return_value"] == "0x0"
    assert observation["message"]["lp_msg_write"] == "read_only"
    assert observation["message"]["fields"] == {
        "hwnd": 0x1234,
        "message": WM_USER,
        "wparam": 0xAA,
        "lparam": 0xBB,
        "time": 0,
        "point_x": 0,
        "point_y": 0,
    }
    assert observation["message_queue"]["length"] == 0


# ---------------------------------------------------------------------------
# IsValidAcl: signature-emulated predicate BOOL
# ---------------------------------------------------------------------------


def _two_is_valid_acl_calls() -> _X86Asm:
    asm = _X86Asm()
    asm.push_imm32(0x1234)  # SetLastError(0x1234)
    asm.mov_eax_api("kernel32", "SetLastError")
    asm.call_eax()

    asm.push_imm32(0)  # IsValidAcl(NULL)
    asm.mov_eax_api("advapi32", "IsValidAcl")
    asm.call_eax()
    asm.store_eax(RV0)

    asm.push_data(ACL_OFF)  # IsValidAcl(valid synthetic ACL)
    asm.mov_eax_api("advapi32", "IsValidAcl")
    asm.call_eax()
    asm.store_eax(RV1)

    asm.mov_eax_api("kernel32", "GetLastError")
    asm.call_eax()
    asm.store_eax(RV2)
    asm.ret()
    return asm


def _acl_data() -> bytes:
    # ACL: revision 2, Sbz1 0, size 8, ace count 0, Sbz2 0.
    data = bytearray(0x40)
    data[ACL_OFF : ACL_OFF + 8] = b"\x02\x00\x08\x00\x00\x00\x00\x00"
    return bytes(data)


def test_is_valid_acl_null_and_valid_acl_current_semantics(config):
    slots, report = _run_x86(config, _two_is_valid_acl_calls(), _acl_data(), (RV0, RV1, RV2))

    # Behaviour baseline (diagnostic mode does not change it): both calls return
    # FALSE and the predicate leaves LastError untouched.
    assert slots[RV0] == 0, "IsValidAcl(NULL) must stay FALSE"
    assert slots[RV1] == 0, "valid ACL still returns FALSE (known limitation)"
    assert slots[RV2] == 0x1234, "predicate BOOL must not change LastError"
    assert _summary(report)["error_type"] is None

    events = _events_named(report, "advapi32.IsValidAcl")
    assert len(events) == 2

    null_observation = _observation(events[0], PREDICATE_OBSERVATION_KIND)
    assert null_observation["kind"] == PREDICATE_OBSERVATION_KIND
    assert null_observation["schema_version"] == 1
    assert null_observation["api"] == "advapi32.IsValidAcl"
    assert null_observation["domain"] == "advapi32_predicate_bool"
    assert null_observation["emulated_from_signature"] is True
    assert null_observation["signature_return_kind"] == "b"
    assert null_observation["signature_set_last_error"] is False
    assert null_observation["signature_source"] == "win32metadata"
    assert null_observation["bool_semantics"] == "predicate_bool"
    assert null_observation["return_value"] == "0x0"
    assert null_observation["return_is_false"] is True
    assert null_observation["arguments"]["argument_name"] == "pAcl"
    assert null_observation["arguments"]["null_pointer"] is True
    assert null_observation["pointer"]["mapped"] is False
    assert null_observation["pointer"]["readable"] is False
    assert null_observation["pointer"]["acl"] is None
    assert null_observation["last_error"]["before"] == "0x1234"
    assert null_observation["last_error"]["after"] == "0x1234"
    assert null_observation["last_error"]["changed"] is False
    assert null_observation["last_error"]["policy"] == "predicate_bool_leaves_last_error_unchanged"
    assert null_observation["known_limitation"] == "valid_acl_true_requires_handler_semantics"

    valid_observation = _observation(events[1], PREDICATE_OBSERVATION_KIND)
    assert valid_observation["arguments"]["null_pointer"] is False
    assert valid_observation["pointer"]["mapped"] is True
    assert valid_observation["pointer"]["readable"] is True
    acl = valid_observation["pointer"]["acl"]
    assert acl["available"] is True
    assert acl["revision"] == 2
    assert acl["size"] == 8
    assert acl["ace_count"] == 0
    assert valid_observation["return_value"] == "0x0"
    assert valid_observation["last_error"]["before"] == "0x1234"
    assert valid_observation["last_error"]["after"] == "0x1234"
    assert valid_observation["last_error"]["changed"] is False
    # The CSV's "valid ACL=TRUE" requires handler semantics; diagnostic mode
    # must not fake it, so the observation records the limitation explicitly.
    assert valid_observation["known_limitation"] == "valid_acl_true_requires_handler_semantics"


def test_non_fx010_apis_keep_no_fx010_observation(config):
    """
    Scope precision: unrelated APIs must not gain an FX-010 observation.

    Other diagnostics may already attach their own observation (for example the
    FX-016 ``api_trace_diagnostic`` on ``SetLastError``); only FX-010 markers
    are forbidden here.
    """
    asm = _X86Asm()
    asm.push_imm32(0)  # SetLastError(0)
    asm.mov_eax_api("kernel32", "SetLastError")
    asm.call_eax()
    asm.mov_eax_api("kernel32", "GetLastError")
    asm.call_eax()
    asm.store_eax(RV0)
    asm.ret()

    _slots, report = _run_x86(config, asm, b"\x00" * 0x20, (RV0,))
    assert _events(report), "the run recorded no API events"
    for event in _events(report):
        observation = getattr(event, "observation", None)
        assert not isinstance(observation, dict) or (
            observation.get("kind") not in (OBSERVATION_KIND, PREDICATE_OBSERVATION_KIND)
            and MERGE_KEY not in observation
        ), f"{event.api_name} must not gain an FX-010 observation"
