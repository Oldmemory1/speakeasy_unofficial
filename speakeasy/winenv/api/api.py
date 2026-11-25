# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from __future__ import annotations

import json
import logging
import math
import re
import struct
import sys
from collections.abc import Callable, Generator
from typing import TYPE_CHECKING, Any, TypeVar

import speakeasy.winenv.arch as _arch
import speakeasy.winenv.defs.nt.ntoskrnl as ntos
from speakeasy import common
from speakeasy.errors import ApiEmuError
from speakeasy.profiler import Run
from speakeasy.profiler_events import ApiArg, ApiArgType, EventType
from speakeasy.report import RunType
from speakeasy.struct import EmuStruct
from speakeasy.windows import api_diagnostics, api_name_resolution_diagnostics, guest_callbacks
from speakeasy.windows.guest_callbacks import GuestCall
from speakeasy.winenv.api import sigdb, sigfmt
from speakeasy.winenv.codepage import decode_ansi, encode_ansi
from speakeasy.winenv.defs.enums import PAGE_PROTECTION_FLAGS, REG_CREATE_KEY_DISPOSITION, REG_SAM_FLAGS
from speakeasy.winenv.defs.lookup import decode_flags

if TYPE_CHECKING:
    from speakeasy.windows.fileman import File
    from speakeasy.windows.regman import RegKey
    from speakeasy.windows.winemu import WindowsEmulator

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])

FORMAT_SPEC = re.compile(
    r"%(?P<flags>[-+ #0]*)(?P<width>\*|\d+)?(?:\.(?P<precision>\*|\d*))?"
    r"(?P<length>hh|h|ll|l|L|I64|I32|I|q|z|j|t|w)?(?P<conv>[diouxXeEfFgGaAcCsSpPnZ%])"
)
MAX_FORMAT_FIELD = 0x10000
INT_BITS = {"hh": 8, "h": 16, "ll": 64, "I64": 64, "q": 64, "j": 64}


def get_format_slot_sizes(spec: re.Match, ptr_size: int) -> list[int]:
    """
    Get the size in bytes of each argument that one printf conversion reads.

    The order is the width, the precision, then the value.
    """
    sizes = [ptr_size] * [spec["width"], spec["precision"]].count("*")
    conv, length = spec["conv"], spec["length"]
    if conv in "diouxX":
        bits = INT_BITS.get(length, ptr_size * 8 if length in ("I", "z", "t") else 32)
        sizes.append(max(ptr_size, bits // 8))
    elif conv in "eEfFgGaA":
        sizes.append(8)
    elif conv != "%":
        sizes.append(ptr_size)
    return sizes


class HandlerArg:
    """
    One argument of an API call, as the report shows it.

    A handler sets ``display`` to show a value that it decoded, such as the path of a handle.
    """

    def __init__(self, arg: ApiArg, param: sigdb.ParamSig | None = None) -> None:
        self._arg: ApiArg = arg
        self._param: sigdb.ParamSig | None = param

    @property
    def name(self) -> str | None:
        return self._arg.name

    @property
    def value(self) -> int | None:
        return self._arg.value

    @property
    def type(self) -> ApiArgType:
        return self._arg.type

    @property
    def display(self) -> str:
        return self._arg.display

    @display.setter
    def display(self, text: object) -> None:
        """
        Show ``text`` for this argument.

        The type changes to ``str`` for a parameter that the signature declares as a
        string, else to ``text``. A parameter that the signature shows as an enum or
        flags keeps that display, so that all these values have one format. If ``text``
        is not a string, for example ``None`` from a failed lookup or a NULL pointer
        that the handler did not decode, the display does not change.
        """
        if not isinstance(text, str) or (
            self._param is not None and self._arg.type in (ApiArgType.ENUM, ApiArgType.FLAGS)
        ):
            return
        self._arg.display = text
        self._arg.type = (
            ApiArgType.STR if self._param is not None and self._param.kind in sigdb.STRING_KINDS else ApiArgType.TEXT
        )


def _detached_arg() -> HandlerArg:
    return HandlerArg(ApiArg(type=ApiArgType.INT, display=""))


class HandlerArgs:
    """
    The arguments of an API call.

    If the emulator can use the signature of the API, there is one entry for each
    parameter, and a handler gets an entry by parameter name or index. Else there is
    one entry for each argument slot, and a handler gets an entry by slot index. A
    name or index without an entry gives a detached argument. The report does not
    record changes to a detached argument, so a missing signature does not stop emulation.
    """

    def __init__(self, args: list[ApiArg], params: list[sigdb.ParamSig] | None = None, discard: bool = False) -> None:
        self._args: list[ApiArg] = args
        self._params: list[sigdb.ParamSig] | None = params
        self._discard: bool = discard

    @classmethod
    def from_signature(
        cls, sig: sigdb.FuncSig, ptr_size: int, rendered: list[sigfmt.RenderedArg], slots: list[int]
    ) -> HandlerArgs:
        """
        Make the arguments from the rendered values of the signature parameters.

        Raises:
            ValueError: if the slots do not match the slots that the signature uses.
        """
        return cls(sigfmt.get_call_args(sig, ptr_size, rendered, slots), list(sig.params))

    @classmethod
    def from_slots(cls, slots: list[int]) -> HandlerArgs:
        return cls(sigfmt.get_slot_args(slots))

    def __len__(self) -> int:
        return len(self._args)

    def __getitem__(self, key: int | str) -> HandlerArg:
        if isinstance(key, str):
            for index, param in enumerate(self._params or []):
                if param.name == key:
                    return HandlerArg(self._args[index], param)
            logger.debug("no argument named %s", key)
            return _detached_arg()
        if not 0 <= key < len(self._args):
            logger.debug("no argument at index %d", key)
            return _detached_arg()
        params = self._params or []
        return HandlerArg(self._args[key], params[key] if key < len(params) else None)

    def append(self, display: str, type: ApiArgType = ApiArgType.TEXT) -> HandlerArg:
        """Add an argument without a raw value, such as the output of a printf call."""
        arg = ApiArg(type=type, display=display)
        if not self._discard:
            self._args.append(arg)
        return HandlerArg(arg)

    def clear(self) -> None:
        self._args.clear()
        self._params = None

    def get_report_args(self) -> list[ApiArg]:
        return list(self._args)


class ApiContext(dict):
    """Call context that the emulator passes to an API handler.

    The v2.1.0 interface exposes the API name and the report arguments as the
    ``func_name`` and ``args`` attributes. The context is also a mapping with
    those values under the same names, because the local FX-003/004/005
    diagnostic modules store read-only evidence in ``ctx["_api_observation"]``,
    and the handler contract tests pass a plain ``{"func_name": ...}`` dict. One
    channel serves both, so a diagnostic attached to a dispatch context reaches
    ``ApiEvent.observation`` and ``ErrorInfo.diagnostics["api_observation"]``.
    """

    def __init__(self, func_name: str = "", args: HandlerArgs | None = None) -> None:
        super().__init__()
        self["func_name"] = func_name
        self["args"] = HandlerArgs([]) if args is None else args

    @property
    def func_name(self) -> str:
        return self["func_name"]

    @func_name.setter
    def func_name(self, value: str) -> None:
        self["func_name"] = value

    @property
    def args(self) -> HandlerArgs:
        return self["args"]

    @args.setter
    def args(self, value: HandlerArgs) -> None:
        self["args"] = value

    @property
    def _api_observation(self) -> dict[str, Any] | None:
        """The diagnostic observation of the call, which the local FX modules attach."""
        observation = self.get("_api_observation")
        return observation if isinstance(observation, dict) else None

    @_api_observation.setter
    def _api_observation(self, observation: dict[str, Any] | None) -> None:
        if observation is None:
            self.pop("_api_observation", None)
        else:
            self["_api_observation"] = observation

    def __repr__(self) -> str:
        return f"ApiContext(func_name={self.func_name!r}, args={self.args!r})"


NO_CONTEXT = ApiContext(args=HandlerArgs([], discard=True))


def _context_func_name(ctx: Any) -> str:
    """Get the API name of a handler context, an ApiContext or the dict of a direct call."""
    name = ctx.get("func_name", "") if isinstance(ctx, dict) else getattr(ctx, "func_name", "")
    return name if isinstance(name, str) else ""


class ApiHandler:
    """Base class of the API handlers of one emulated DLL."""

    name = ""

    @staticmethod
    def apihook(
        impname: str | None = None, argc: int = 0, conv: int = _arch.CALL_CONV_STDCALL, ordinal: int | None = None
    ) -> Callable[[F], F]:
        def apitemp(f: F) -> F:
            if not callable(f):
                raise ApiEmuError(f"Invalid function type supplied: {str(f)}")
            if hasattr(f, "__apihook__"):
                raise ApiEmuError(f"{f.__name__} has more than one apihook decorator")
            f.__apihook__ = (impname or f.__name__, f, argc, conv, ordinal)  # type: ignore[attr-defined]
            return f

        return apitemp

    @staticmethod
    def impdata(impname: str) -> Callable[[F], F]:
        def datatmp(f: F) -> F:
            if not callable(f):
                raise ApiEmuError(f"Invalid function type supplied: {str(f)}")
            f.__datahook__ = (impname, f)  # type: ignore[attr-defined]
            return f

        return datatmp

    def __init__(self, emu):
        super().__init__()
        self.funcs: dict[str | int, tuple[str, Callable[..., Any], int, int, int | None]] = {}
        self.data: dict[str, Callable[..., Any]] = {}
        self.emu: WindowsEmulator = emu
        arch = self.emu.get_arch()

        if arch == _arch.ARCH_X86:
            self.ptr_size: int = 4
        elif arch == _arch.ARCH_AMD64:
            self.ptr_size = 8
        else:
            raise ApiEmuError("Invalid architecture")

        for name in dir(self):
            val = getattr(self, name, None)
            if val is None:
                continue

            func_attrs = getattr(val, "__apihook__", None)
            data_attrs = getattr(val, "__datahook__", None)
            if func_attrs:
                name, func, argc, conv, ordinal = func_attrs
                self.funcs[name] = (name, func, argc, conv, ordinal)
                if ordinal:
                    self.funcs[ordinal] = (name, func, argc, conv, ordinal)

            elif data_attrs:
                name, func = data_attrs
                self.data[name] = func

    def __get_hook_attrs__(self, obj):
        for name in dir(obj):
            val = getattr(obj, name, None)
            if val is None:
                continue

            func_attrs = getattr(val, "__apihook__", None)
            data_attrs = getattr(val, "__datahook__", None)
            if func_attrs:
                name, func, argc, conv, ordinal = func_attrs
                obj.funcs[name] = (name, func, argc, conv, ordinal)
                if ordinal:
                    obj.funcs[ordinal] = (name, func, argc, conv, ordinal)

            elif data_attrs:
                name, func = data_attrs
                obj.data[name] = func

    def get_data_handler(self, exp_name):
        return self.data.get(exp_name)

    def get_func_handler(self, exp_name):
        if exp_name.startswith("ordinal_"):
            ord_num = exp_name.split("_")
            if len(ord_num) == 2 and ord_num[1].isdigit():
                ord_num = int(ord_num[1])
                handler = self.funcs.get(ord_num)
                if handler:
                    return handler
        return self.funcs.get(exp_name)

    def get_ptr_size(self) -> int:
        return self.ptr_size

    def sizeof(self, obj):
        if isinstance(obj, EmuStruct):
            return obj.sizeof()
        raise ApiEmuError("Invalid object")

    def get_bytes(self, obj):
        if isinstance(obj, EmuStruct):
            return obj.get_bytes()
        raise ApiEmuError("Invalid object")

    def cast(self, obj, bytez):
        if isinstance(obj, EmuStruct):
            return obj.cast(bytez)
        raise ApiEmuError("Invalid object")

    def write_back(self, addr, obj):
        bytez = self.get_bytes(obj)
        self.emu.mem_write(addr, bytez)

    def pool_alloc(self, pool_type, size, tag):
        return self.emu.pool_alloc(pool_type, size, tag)

    def create_heap(self, emu):
        """Map the header of a new heap and return its address, which is the heap handle."""
        return self.mem_alloc(20, tag="emu.process_heap")

    def heap_alloc(self, size, heap):
        return self.emu.heap_alloc(size, heap)

    def heap_size(self, addr):
        """Get the requested size of a block that ``heap_alloc`` returned, or None for any other address."""
        mm = self.emu.get_address_map(addr)
        if not mm or mm.free or mm.base != addr or not (mm.tag or "").startswith("api.heap"):
            return None
        return next((n for a, n, _ in reversed(self.emu.get_heap_allocs()) if a == addr), mm.size)

    def heap_free(self, addr):
        """Free a block that ``heap_alloc`` returned. Return False, and free nothing, for any other address."""
        if self.heap_size(addr) is None:
            return False
        self.emu.mem_free(addr)
        return True

    def mem_alloc(self, size, base=None, tag=None, flags=0, perms=common.PERM_MEM_RWX, shared=False, process=None):
        return self.emu.mem_map(size, base=base, tag=tag, flags=flags, perms=perms, shared=shared, process=process)

    def mem_free(self, addr):
        return self.emu.mem_free(addr)

    def win_perms_to_emu_perms(self, win_perms):
        """Get the emulator permissions for a Windows page protection."""
        new = 0
        if win_perms & (PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE | PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_WRITECOPY):
            new = common.PERM_MEM_RWX
        elif win_perms & PAGE_PROTECTION_FLAGS.PAGE_NOACCESS:
            new = common.PERM_MEM_NONE
        else:
            if win_perms & PAGE_PROTECTION_FLAGS.PAGE_EXECUTE or win_perms & PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ:
                new |= common.PERM_MEM_EXEC
            if (
                win_perms & PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ
                or win_perms & PAGE_PROTECTION_FLAGS.PAGE_READONLY
                or win_perms & PAGE_PROTECTION_FLAGS.PAGE_READWRITE
                or win_perms & PAGE_PROTECTION_FLAGS.PAGE_WRITECOPY
            ):
                new |= common.PERM_MEM_READ
            if win_perms & (PAGE_PROTECTION_FLAGS.PAGE_READWRITE | PAGE_PROTECTION_FLAGS.PAGE_WRITECOPY):
                new |= common.PERM_MEM_WRITE
        return new

    def emu_perms_to_win_perms(self, emu_perms):
        """Get the Windows page protection for emulator permissions."""
        if emu_perms & common.PERM_MEM_WRITE:
            if emu_perms & common.PERM_MEM_EXEC:
                new = PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE
            else:
                new = PAGE_PROTECTION_FLAGS.PAGE_READWRITE
        elif emu_perms & common.PERM_MEM_EXEC:
            if emu_perms & common.PERM_MEM_READ:
                new = PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ
            else:
                new = PAGE_PROTECTION_FLAGS.PAGE_EXECUTE
        elif emu_perms & common.PERM_MEM_READ:
            new = PAGE_PROTECTION_FLAGS.PAGE_READONLY
        else:
            new = PAGE_PROTECTION_FLAGS.PAGE_NOACCESS
        return new

    def get_page_protection(self, address):
        """Get the Windows page protection of the page at ``address``, with ``PAGE_GUARD`` for a guard page."""
        emu = self.emu
        page = address & ~(emu.page_size - 1)
        # A guard page has no access in Unicorn until the first access restores its perms.
        if page in emu.guard_pages:
            return self.emu_perms_to_win_perms(emu.guard_pages[page]) | PAGE_PROTECTION_FLAGS.PAGE_GUARD
        uc_to_perms = {native: perms for perms, native in emu.emu_eng.perms.items()}
        regions = emu.get_mem_regions()
        perms = next((uc_to_perms[p] for start, end, p in regions if start <= address <= end), common.PERM_MEM_NONE)
        return self.emu_perms_to_win_perms(perms)

    def mem_reserve(self, size, base=None, tag=None):
        return self.emu.mem_reserve(size, base=base, tag=tag)

    def mem_cast(self, obj, addr):
        struct_bytes = self.emu.mem_read(addr, self.sizeof(obj))
        return self.cast(obj, struct_bytes)

    def mem_copy(self, dst, src, n):
        return self.emu.mem_copy(dst, src, n)

    def read_mem_string(self, addr, width, max_chars=0) -> str:
        string = self.emu.read_mem_string(addr, width=width, max_chars=max_chars)
        return string

    def normalize_res_identifier(self, emu, cw, val):
        if val >> 16:  # not an INTRESOURCE
            name = emu.read_mem_string(val, cw)
            if name.startswith("#"):
                try:
                    name = int(name[1:])
                except ValueError:
                    pass
        else:
            name = val

        return name

    def read_res_identifier(self, emu, ctx, arg, cw, val):
        """Read a resource name or integer ID (MAKEINTRESOURCE) and show it as the display of ``arg``."""
        name = self.normalize_res_identifier(emu, cw, val)
        ctx.args[arg].display = name if isinstance(name, str) else hex(name)
        return name

    def mem_string_len(self, addr, width):
        return self.emu.mem_string_len(addr, width)

    def read_ansi_string(self, addr):
        ans = ntos.STRING(self.emu.get_ptr_size())
        ans = self.mem_cast(ans, addr)

        string = self.emu.read_mem_string(ans.Buffer, width=1, max_chars=ans.Length)
        return string

    def read_unicode_string(self, addr):
        us = ntos.UNICODE_STRING(self.emu.get_ptr_size())
        us = self.mem_cast(us, addr)

        string = self.emu.read_mem_string(us.Buffer, width=2, max_chars=us.Length // 2)
        return string

    def read_wide_string(self, addr, max_chars=0):
        string = self.emu.read_mem_string(addr, width=2, max_chars=max_chars)
        return string

    def read_string(self, addr, max_chars=0):
        string = self.emu.read_mem_string(addr, width=1, max_chars=max_chars)
        return string

    def write_mem_string(self, string, addr, width):
        return self.emu.write_mem_string(string, addr, width)

    def write_wide_string(self, string, addr):
        return self.write_mem_string(string, addr, width=2)

    def write_string(self, string, addr):
        return self.write_mem_string(string, addr, width=1)

    def queue_run(self, run_type, ep, run_args=None, name=None):
        if run_args is None:
            run_args = []
        run = Run()
        if not isinstance(run_type, RunType):
            raise ApiEmuError("Invalid run type")
        if not isinstance(ep, int):
            raise ApiEmuError("Invalid run entry point")
        if not any((isinstance(run_args, list), isinstance(run_args, tuple))):
            raise ApiEmuError("Invalid run args")

        run.type = run_type
        run.name = name
        run.start_addr = ep
        run.args = run_args
        self.emu.add_run(run)

    def record_process_event(self, proc, event_type: EventType, **kwargs):
        logger.debug("%s: pid=%d", event_type.value, proc.id)
        profiler = self.emu.get_profiler()
        if profiler:
            run = self.emu.get_current_run()
            pos = self.emu.get_trace_position()
            profiler.record_process_event(run, pos, proc, event_type, kwargs)

    def get_max_int(self):
        return int.from_bytes(b"\xff" * self.get_ptr_size(), "little")

    def mem_read(self, addr, size):
        return self.emu.mem_read(addr, size)

    def file_open(self, path, create=False, truncate=False, disposition=None, access=None):
        return self.emu.file_open(path, create=create, truncate=truncate, disposition=disposition, access=access)

    def file_create_mapping(self, hfile, name, size, prot):
        return self.emu.file_create_mapping(hfile, name, size, prot)

    def file_get(self, handle):
        return self.emu.file_get(handle)

    def get_file(self, handle) -> File | None:
        """Get the file of an open handle, or None if the handle is not open or does not refer to a file."""
        return self.emu.fileman.get_file(handle)

    def does_file_exist(self, path):
        return self.emu.does_file_exist(path)

    def reg_open_key(self, path, create=False, disposition=None, access=None):
        """
        Open or optionally create a registry key, and return a new handle or None.

        ``disposition`` is a REG_CREATE_KEY_DISPOSITION value and ``access`` a REGSAM or ACCESS_MASK value
        of the call. The event gets their names.
        """
        disposition_names = decode_flags(REG_CREATE_KEY_DISPOSITION, disposition) if disposition else None
        access_names = decode_flags(REG_SAM_FLAGS, access) if access else None
        return self.emu.reg_open_key(path, create=create, disposition=disposition_names, access=access_names)

    def get_reg_key(self, handle) -> RegKey | None:
        """Get the key of a predefined key or an open key handle, or None if the handle refers to no key."""
        return self.emu.regman.get_key(handle)

    def reg_get_subkeys(self, hkey):
        return self.emu.reg_get_subkeys(hkey)

    def encode_string(self, string: str, width: int) -> bytes:
        """
        Encode ``string`` as guest characters of ``width`` bytes: ANSI for 1, UTF-16LE for 2.

        Raises:
            ApiEmuError: if ``width`` is not 1 or 2.
        """
        if width == 1:
            return encode_ansi(string)
        if width == 2:
            return string.encode("utf-16le")
        raise ApiEmuError(f"No encoding found for char width: {width}")

    def decode_string(self, data: bytes, width: int) -> str:
        """
        Decode guest characters of ``width`` bytes: ANSI for 1, UTF-16LE for 2.

        Raises:
            ApiEmuError: if ``width`` is not 1 or 2.
        """
        if width == 1:
            return decode_ansi(data)
        if width == 2:
            return data.decode("utf-16le", "replace")
        raise ApiEmuError(f"No encoding found for char width: {width}")

    def mem_write(self, addr, data):
        # A write to a view of a shared file mapping also goes to each other shared view that shows the same
        # bytes of the section. Only the part of the write that a view covers goes to it.
        mm = self.emu.get_address_map(addr)
        if mm and mm.shared:
            fm = self.emu.get_file_manager()
            fmap = fm.get_mapping_from_addr(mm.base)
            if fmap:
                src = fmap.views[mm.base]
                start = src.offset + (addr - src.base)
                end = start + len(data)
                for view in fmap.views.values():
                    if view is src:
                        continue
                    tgt = self.emu.get_address_map(view.base)
                    if not tgt or not tgt.shared:
                        continue
                    lo = max(start, view.offset)
                    hi = min(end, view.offset + view.size)
                    if lo < hi:
                        self.emu.mem_write(view.base + (lo - view.offset), data[lo - start : hi - start])

        return self.emu.mem_write(addr, data)

    def read_dword(self, addr: int) -> int:
        return int.from_bytes(self.mem_read(addr, 4), "little")

    def read_ptr(self, addr: int) -> int:
        return int.from_bytes(self.mem_read(addr, self.ptr_size), "little")

    def write_dword(self, addr: int, value: int) -> None:
        """Write the low 32 bits of ``value``. A negative value becomes its two's complement."""
        self.mem_write(addr, (value & 0xFFFFFFFF).to_bytes(4, "little"))

    def write_qword(self, addr: int, value: int) -> None:
        self.mem_write(addr, value.to_bytes(8, "little"))

    def write_ptr(self, addr: int, value: int) -> None:
        self.mem_write(addr, value.to_bytes(self.ptr_size, "little"))

    def create_thread(self, addr, ctx, hproc, name=None, is_suspended=False):
        return self.emu.create_thread(addr, ctx, hproc, name=name, is_suspended=is_suspended)

    def get_object_from_id(self, id):
        return self.emu.get_object_from_id(id)

    def get_object_from_addr(self, addr):
        return self.emu.get_object_from_addr(addr)

    def get_object_handle(self, obj):
        return self.emu.get_object_handle(obj)

    def get_object_from_name(self, name):
        return self.emu.get_object_from_name(name)

    def exit_process(self):
        self.emu.exit_process()

    def get_char_width(self, ctx):
        """
        Based on the API name, determine the character width
        being used by the function.

        The width comes from the requested spelling: ``A`` is ANSI and ``W`` is
        wide. An undecorated name is not a valid character-width request, so it
        keeps the local behavior and raises ``ApiEmuError``. FX-005 records
        read-only evidence of the lookup before the width is returned or the
        error is raised; the observation never changes either.
        """
        name = _context_func_name(ctx)
        if name.endswith("A"):
            # FX-005 diagnostics: evidence only; the width itself is unchanged.
            if ctx is not NO_CONTEXT:
                api_name_resolution_diagnostics.observe_char_width(self, ctx, name, char_width=1)
            return 1
        if name.endswith("W"):
            if ctx is not NO_CONTEXT:
                api_name_resolution_diagnostics.observe_char_width(self, ctx, name, char_width=2)
            return 2
        # Undecorated name: record which lookup matched it to a handler before
        # preserving the existing ApiEmuError and its message.
        if ctx is not NO_CONTEXT:
            api_name_resolution_diagnostics.observe_char_width(
                self, ctx, name, failure="undecorated_api_name"
            )
        raise ApiEmuError(f"Failed to get character width from function: {name}")

    def get_va_arg_count(self, fmt):
        """Get the number of pointer-sized argument slots that a printf format reads."""
        ptr_size = self.get_ptr_size()
        sizes = (size for spec in FORMAT_SPEC.finditer(fmt) for size in get_format_slot_sizes(spec, ptr_size))
        return sum(size // ptr_size for size in sizes)

    def va_args(self, va_list, num_args):
        """Read ``num_args`` pointer-sized values from ``va_list``."""
        args = []
        ptr = va_list
        ptrsize = self.get_ptr_size()

        for _ in range(num_args):
            arg = self.read_ptr(ptr)
            args.append(arg)
            ptr += ptrsize
        return args

    def setup_callback(
        self,
        func,
        args,
        caller_argv=None,
        *,
        return_value: int | None = None,
        complete: Callable[[int | None], int | None] | None = None,
    ):
        """
        Call the guest function ``func`` with ``args`` from the current API handler.

        The call uses the v2.1.0 guest-call dispatch: a one-call generator handler
        (``GuestCall``) runs on the API frame, the guest function returns to the
        ``GUEST_CALLBACK_RETURN_ADDR`` sentinel, and the emulator completes the
        intercepted API call with the generator result.

        Args:
            func: Entry point of the guest function.
            args: Arguments of the guest call.
            caller_argv: Accepted for the local handler contract, which passes
                the arguments of the intercepted API call. The emulator takes the
                argument count and the calling convention of the API call from
                the API frame.
            return_value: Return value of the intercepted API call when
                ``complete`` is None.
            complete: Map the return value of the guest function to the return
                value of the intercepted API call.

        Raises:
            ApiEmuError: if no API call is active.
        """
        frame = self.emu.active_api_frame
        if frame is None:
            raise ApiEmuError("No API call is active")
        if frame.handler is not None:
            # The API already runs guest code. Queue this call after the active
            # one, as the v2.1.0 dispatch does.
            frame.pending.append((func, tuple(args)))
            return

        def call_guest() -> Generator[GuestCall, int | None, int | None]:
            result = yield GuestCall(func, tuple(args))
            while frame.pending:
                function, pending_args = frame.pending.pop(0)
                result = yield GuestCall(function, pending_args)
            if complete is not None:
                return complete(result)
            if return_value is not None:
                return return_value
            # The emulator sets the handler result on the API frame after the
            # handler returns, so the API call gets that result back.
            return frame.result

        guest_callbacks.start_api_handler(self.emu, frame, call_guest())

    def do_str_format(self, string, argv, wide=False):
        """
        Format a string as msvcrt printf does.

        With ``wide``, %s and %S follow the wide-character functions: %s is a wide
        string and %S is an ANSI string, unless an h or l prefix gives the width.
        Missing arguments read as 0.
        """
        ptr_size = self.get_ptr_size()
        slots = list(argv)

        def next_value(size):
            value = 0
            for i in range(size // ptr_size):
                value |= (slots.pop(0) if slots else 0) << (i * ptr_size * 8)
            return value

        def to_signed(value, bits):
            value &= (1 << bits) - 1
            return value - (1 << bits) if value >> (bits - 1) else value

        out = []
        pos = 0
        for spec in FORMAT_SPEC.finditer(string):
            out.append(string[pos : spec.start()])
            pos = spec.end()
            conv, length = spec["conv"], spec["length"]
            if conv == "%":
                out.append("%")
                continue

            flags, width, precision = spec["flags"], spec["width"] or "", spec["precision"]
            sizes = get_format_slot_sizes(spec, ptr_size)
            if width == "*":
                value = to_signed(next_value(sizes.pop(0)), 32)
                flags += "-" if value < 0 else ""
                width = str(abs(value))
            if precision == "*":
                value = to_signed(next_value(sizes.pop(0)), 32)
                precision = str(value) if value >= 0 else None
            if width:
                width = str(min(int(width), MAX_FORMAT_FIELD))
            if precision:
                precision = str(min(int(precision), MAX_FORMAT_FIELD))
            fmt = f"%{flags}{width}" + (f".{precision}" if precision is not None else "")
            size = sizes.pop(0)
            value = next_value(size)
            bits = INT_BITS.get(length, size * 8 if length in ("I", "z", "t") else 32)

            if conv in "di":
                out.append((fmt + "d") % to_signed(value, bits))
            elif conv in "ouxX":
                out.append((fmt + conv.replace("u", "d")) % (value & ((1 << bits) - 1)))
            elif conv in "eEfFgG":
                out.append((fmt + conv) % struct.unpack("<d", struct.pack("<Q", value))[0])
            elif conv in "aA":
                text = struct.unpack("<d", struct.pack("<Q", value))[0].hex()
                out.append(text.upper() if conv == "A" else text)
            elif conv in "pP":
                # The CRT prints every hex digit of a pointer in uppercase and ignores the 0 flag
                fmt = f"%{flags.replace('0', '')}{width}.{2 * ptr_size}X"
                out.append(fmt % (value & ((1 << (8 * ptr_size)) - 1)))
            elif conv in "cCsSZ":
                is_wide = length in ("l", "w") or (length != "h" and (conv in "CS") != wide)
                if conv in "cC":
                    char = chr(value & 0xFFFF) if is_wide else decode_ansi(bytes([value & 0xFF]))
                    out.append((fmt + "c") % char)
                elif not value:
                    out.append((fmt + "s") % "(null)")
                elif conv == "Z":
                    count = int.from_bytes(self.mem_read(value, 2), "little")
                    buf = self.read_ptr(value + ptr_size)
                    text = self.decode_string(self.mem_read(buf, count), 2 if is_wide else 1)
                    out.append((fmt + "s") % text)
                else:
                    text = self.read_wide_string(value) if is_wide else self.read_string(value)
                    out.append((fmt + "s") % text)
        out.append(string[pos:])
        return "".join(out)


# ---------------------------------------------------------------------------
# FX-007 CRT ABI diagnostics
# ---------------------------------------------------------------------------
#
# Read-only evidence for four CRT/ABI gaps that the local diagnostic FX covers:
# PEB.ProcessHeap initialization (msvcrt initializer tables), the _ftol x87
# calling contract, the pncrt!malloc handler/signature resolution, and the
# ntohs/htons/memset parameter widths. The helpers only read emulator state and
# return JSON-safe dicts. They never change a handler result, memory permission,
# exception dispatch, control flow or a default budget, and every failure is
# swallowed after a debug log so instrumentation cannot alter emulation.

CRT_ABI_DIAGNOSTIC_KIND = "crt_abi_diagnostic"
CRT_ABI_DIAGNOSTIC_SCHEMA_VERSION = 1
MAX_DIAGNOSTIC_READ = 16

_ARCH_NAMES = {_arch.ARCH_X86: "x86", _arch.ARCH_AMD64: "x64"}


def _diagnostic_int(value: Any) -> int | None:
    """Return an integer (including bool) unchanged, else ``None``."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _diagnostic_hex(value: Any) -> str | None:
    """Render an integer as a hex string, else ``None``."""
    number = _diagnostic_int(value)
    return None if number is None else f"0x{number:x}"


def _safe_emu_call(emu: Any, name: str, *args: Any) -> Any:
    """Call an emulator method for evidence; failures become ``None``."""
    method = getattr(emu, name, None)
    if not callable(method):
        return None
    try:
        return method(*args)
    except Exception:
        logger.debug("crt abi diagnostic: %s unavailable", name, exc_info=True)
        return None


def _read_guest_value(emu: Any, address: Any, size: int) -> dict[str, Any]:
    """Read one bounded guest integer, or describe why it is unavailable."""
    address_int = _diagnostic_int(address)
    if address_int is None or address_int < 0 or not 0 < size <= MAX_DIAGNOSTIC_READ:
        return {"available": False, "error": "invalid_address"}
    reader = getattr(emu, "mem_read", None)
    if not callable(reader):
        return {"available": False, "error": "no_memory_reader"}
    try:
        value = int.from_bytes(bytes(reader(address_int, size)), "little")
    except Exception as exc:
        logger.debug("crt abi diagnostic: read failed at 0x%x", address_int, exc_info=True)
        return {"available": False, "error": type(exc).__name__}
    return {"available": True, "value": f"0x{value:x}", "size": size}


def mapping_snapshot(emu: Any, address: Any) -> dict[str, Any]:
    """Describe the emulator mapping that contains ``address`` (read-only)."""
    address_int = _diagnostic_int(address)
    try:
        return api_diagnostics.address_map_info(emu, address_int)
    except Exception:
        logger.debug("crt abi diagnostic: mapping lookup failed", exc_info=True)
        return {"mapped": False, "address": _diagnostic_hex(address_int), "error": "lookup_failed"}


def process_heap_snapshot(emu: Any) -> dict[str, Any]:
    """
    Read the PEB.ProcessHeap chain that the SIM-07 sample walks.

    On x86 the guest reads ``fs:[0x30]`` (TEB.Self -> PEB), then
    ``[PEB + 0x18]`` (PEB.ProcessHeap) and ``[ProcessHeap + 0xC]``. The snapshot
    reports the PEB address, the field offset from the emulator's own PEB
    layout, the typed and raw field values, the mapping and the bounded
    ``[ProcessHeap + 0xC]`` dword. A NULL or unreadable field is explicit; no
    value is guessed. Read-only and exception-safe.
    """
    snapshot: dict[str, Any] = {
        "available": False,
        "reason": None,
        "peb_source": None,
        "peb_address": None,
        "peb_mapping": None,
        "process_heap": None,
        "process_heap_field_offset": None,
        "process_heap_object_value": None,
        "process_heap_memory_value": {"available": False, "error": "not_read"},
        "process_heap_mapping": None,
        "process_heap_plus_0xc": {"available": False, "reason": "not_read"},
        "teb": {"available": False, "reason": "not_read"},
    }
    try:
        process = _safe_emu_call(emu, "get_current_process")
        if process is None:
            process = getattr(emu, "curr_process", None)
        peb = getattr(process, "peb", None) if process is not None else None
        if peb is None:
            snapshot["reason"] = "no_current_process_peb"
            return snapshot
        snapshot["available"] = True
        snapshot["peb_source"] = "current_process.peb"

        peb_address = _diagnostic_int(getattr(peb, "address", None))
        snapshot["peb_address"] = _diagnostic_hex(peb_address)
        if peb_address is not None:
            snapshot["peb_mapping"] = mapping_snapshot(emu, peb_address)

        peb_object = getattr(peb, "object", None)
        process_heap_object = None
        field_offset = None
        if peb_object is not None:
            process_heap_object = _diagnostic_int(getattr(peb_object, "ProcessHeap", None))
            get_cstruct = getattr(peb_object, "get_cstruct", None)
            if callable(get_cstruct):
                try:
                    field = getattr(get_cstruct(), "ProcessHeap", None)
                except Exception:
                    logger.debug("crt abi diagnostic: PEB field offset unavailable", exc_info=True)
                    field = None
                field_offset = _diagnostic_int(getattr(field, "offset", None))
        snapshot["process_heap_field_offset"] = _diagnostic_hex(field_offset)
        snapshot["process_heap_object_value"] = _diagnostic_hex(process_heap_object)

        process_heap = process_heap_object
        if peb_address is not None and field_offset is not None:
            raw_read = _read_guest_value(emu, peb_address + field_offset, _pointer_size(emu))
            snapshot["process_heap_memory_value"] = raw_read
            if process_heap is None and raw_read["available"]:
                process_heap = int(raw_read["value"], 16)
        snapshot["process_heap"] = _diagnostic_hex(process_heap)

        if process_heap is not None:
            snapshot["process_heap_mapping"] = mapping_snapshot(emu, process_heap)
            if process_heap:
                plus_c_address = process_heap + 0xC
                plus_c_read = _read_guest_value(emu, plus_c_address, 4)
                snapshot["process_heap_plus_0xc"] = {
                    "available": plus_c_read["available"],
                    "address": f"0x{plus_c_address:x}",
                    "read": plus_c_read,
                    "mapping": mapping_snapshot(emu, plus_c_address),
                }
            else:
                snapshot["process_heap_plus_0xc"] = {
                    "available": False,
                    "reason": "null_process_heap",
                }

        thread = getattr(emu, "curr_thread", None)
        teb = getattr(thread, "teb", None) if thread is not None else None
        if teb is not None:
            teb_object = getattr(teb, "object", None)
            snapshot["teb"] = {
                "available": True,
                "address": _diagnostic_hex(getattr(teb, "address", None)),
                "self": _diagnostic_hex(getattr(teb_object, "Self", None)),
                "process_environment_block": _diagnostic_hex(
                    getattr(teb_object, "ProcessEnvironmentBlock", None)
                ),
            }
        else:
            snapshot["teb"] = {"available": False, "reason": "no_current_thread_teb"}
    except Exception:
        logger.debug("crt abi diagnostic: process heap snapshot failed", exc_info=True)
        snapshot["reason"] = "diagnostic_error"
    return snapshot


def _pointer_size(emu: Any) -> int:
    """Get the emulator pointer size for evidence reads, or 0 when unavailable."""
    size = _diagnostic_int(_safe_emu_call(emu, "get_ptr_size"))
    return size if size in (4, 8) else 0


def _fp80_to_double(mantissa: int, sign_exponent: int) -> float:
    """Convert an x87 80-bit register value to a Python float (read-only copy)."""
    sign = -1.0 if sign_exponent & 0x8000 else 1.0
    exponent = sign_exponent & 0x7FFF
    if exponent == 0x7FFF:
        return math.nan if mantissa & ((1 << 63) - 1) else sign * math.inf
    try:
        return sign * math.ldexp(mantissa, exponent - 16383 - 63)
    except OverflowError:
        return sign * math.inf


def x87_st0_snapshot(emu: Any) -> dict[str, Any]:
    """
    Peek at x87 ST0 without popping it.

    The handler contract for x86 ``_ftol`` takes its double from ST0, so the
    diagnostic reports the current top-of-stack register value and its IEEE 754
    bits. The x87 status word and tag word are not modified; this is a read.
    """
    snapshot: dict[str, Any] = {"available": False, "reason": None}
    try:
        fpsw = _diagnostic_int(_safe_emu_call(emu, "reg_read", _arch.X86_REG_FPSW))
        if fpsw is None:
            snapshot["reason"] = "fpsw_unavailable"
            return snapshot
        top = (fpsw >> 11) & 7
        raw = _safe_emu_call(emu, "reg_read", _arch.X86_REG_FP0 + top)
        if not isinstance(raw, (tuple, list)) or len(raw) != 2:
            snapshot["reason"] = "st0_unavailable"
            return snapshot
        mantissa = _diagnostic_int(raw[0])
        sign_exponent = _diagnostic_int(raw[1])
        if mantissa is None or sign_exponent is None:
            snapshot["reason"] = "st0_unavailable"
            return snapshot
        value = _fp80_to_double(mantissa, sign_exponent)
        bits = struct.unpack("<Q", struct.pack("<d", value))[0]
        snapshot.update(
            {
                "available": True,
                "fpsw": f"0x{fpsw:x}",
                "top": top,
                "mantissa": f"0x{mantissa:x}",
                "sign_exponent": f"0x{sign_exponent & 0xFFFF:x}",
                "double_bits": f"0x{bits:x}",
                "value": repr(value),
                "is_nan": math.isnan(value),
                "is_infinite": math.isinf(value),
            }
        )
    except Exception:
        logger.debug("crt abi diagnostic: x87 ST0 snapshot failed", exc_info=True)
        snapshot["reason"] = "diagnostic_error"
    return snapshot


def _register_value(emu: Any, name: str) -> int | None:
    """Read a named general register for evidence, or ``None``."""
    constant = _arch.REG_LOOKUP.get(name)
    if constant is None:
        return None
    return _diagnostic_int(_safe_emu_call(emu, "reg_read", constant))


def handler_signature_snapshot(emu: Any, ctx: Any, argc: int) -> dict[str, Any]:
    """
    Describe the signature declaration of the called handler, if any.

    The API name in ``ctx.func_name`` ("dll.api") selects the lookup. The
    declaration's argument widths explain what the handler is allowed to read;
    a missing declaration (the CRT handlers in this FX are not in the bundled
    database) is reported as unavailable rather than assumed.
    """
    func_name = _context_func_name(ctx)
    module, _, function = func_name.rpartition(".")
    snapshot: dict[str, Any] = {
        "available": False,
        "requested_api": func_name or None,
        "module": module or None,
        "function": function or func_name or None,
        "declared_argc": argc,
        "reason": None,
        "signature": None,
    }
    if not module:
        snapshot["reason"] = "no_module_qualifier"
        return snapshot
    sig = _safe_emu_call(emu, "get_handler_signature", module, function, argc)
    if sig is None:
        snapshot["reason"] = "no_signature_for_argc"
        return snapshot
    pointer_size = _pointer_size(emu) or 4
    snapshot["available"] = True
    snapshot["signature"] = sigdb.describe_signature(sig, pointer_size)
    snapshot.update(snapshot["signature"])
    return snapshot


def _crt_abi_base(emu: Any, ctx: Any, diagnostic: str) -> dict[str, Any]:
    """Build the common fields of one FX-007 observation."""
    architecture = _safe_emu_call(emu, "get_arch")
    return {
        "kind": CRT_ABI_DIAGNOSTIC_KIND,
        "schema_version": CRT_ABI_DIAGNOSTIC_SCHEMA_VERSION,
        "api": _context_func_name(ctx) or None,
        "diagnostic": diagnostic,
        "architecture": _ARCH_NAMES.get(architecture),
        "pointer_size": _pointer_size(emu) or None,
        "process_heap": process_heap_snapshot(emu),
    }


def observe_initializer_table(emu: Any, ctx: Any, argv: Any) -> dict[str, Any]:
    """Describe an ``_initterm``/``_initterm_e`` call and the PEB heap chain."""
    observation = _crt_abi_base(emu, ctx, "initializer_table")
    raw = list(argv or ())
    pfbegin = _diagnostic_int(raw[0]) if len(raw) > 0 else None
    pfend = _diagnostic_int(raw[1]) if len(raw) > 1 else None
    pointer_size = _pointer_size(emu)
    entry_count = None
    if pointer_size and pfbegin is not None and pfend is not None and pfend >= pfbegin:
        entry_count = (pfend - pfbegin) // pointer_size
    first_entry = {"available": False, "error": "empty_or_invalid_table"}
    if entry_count and pfbegin is not None:
        first_entry = _read_guest_value(emu, pfbegin, pointer_size)
    observation["initializer_table"] = {
        "pfbegin": _diagnostic_hex(pfbegin),
        "pfend": _diagnostic_hex(pfend),
        "entry_size": pointer_size or None,
        "entry_count": entry_count,
        "table_mapping": mapping_snapshot(emu, pfbegin) if pfbegin is not None else None,
        "first_entry": first_entry,
    }
    return observation


def observe_ftol(emu: Any, ctx: Any, argv: Any) -> dict[str, Any]:
    """Describe the ``_ftol`` stack argument and x87 ST0 input (read-only)."""
    observation = _crt_abi_base(emu, ctx, "ftol_abi")
    raw = list(argv or ())
    stack_argument = _diagnostic_int(raw[0]) if raw else None
    pointer_size = _pointer_size(emu)
    register_name = {4: "eax", 8: "rax"}.get(pointer_size)
    observation["ftol_abi"] = {
        "declared_argc": 1,
        "calling_convention": "cdecl",
        "stack_arguments": [_diagnostic_hex(value) for value in raw],
        "stack_argument": _diagnostic_hex(stack_argument),
        "stack_argument_conversion": stack_argument,
        "x87_st0": x87_st0_snapshot(emu),
        "stack_pointer": _diagnostic_hex(_safe_emu_call(emu, "get_stack_ptr")),
        "return_address": _diagnostic_hex(_safe_emu_call(emu, "get_ret_address")),
        "machine_register": (
            {"name": register_name, "value": _diagnostic_hex(_register_value(emu, register_name))}
            if register_name
            else None
        ),
        "contract": "x86 _ftol reads the double from x87 ST0 and has no stack parameter",
    }
    observation["signature"] = handler_signature_snapshot(emu, ctx, 1)
    return observation


def observe_memset(emu: Any, ctx: Any, argv: Any) -> dict[str, Any]:
    """Describe the ``memset`` destination, fill byte and count width."""
    observation = _crt_abi_base(emu, ctx, "memset_arguments")
    raw = list(argv or ())
    dest = _diagnostic_int(raw[0]) if len(raw) > 0 else None
    value = _diagnostic_int(raw[1]) if len(raw) > 1 else None
    count = _diagnostic_int(raw[2]) if len(raw) > 2 else None
    pointer_size = _pointer_size(emu)
    observation["memset_arguments"] = {
        "dest": _diagnostic_hex(dest),
        "value": _diagnostic_hex(value),
        "count": _diagnostic_hex(count),
        "fill_byte": _diagnostic_hex(value & 0xFF) if value is not None else None,
        "count_slot_bits": (pointer_size * 8) or None,
        "count_fits_index": None if count is None else count <= sys.maxsize,
        "count_overflows_index": None if count is None else count > sys.maxsize,
        "dest_mapping": mapping_snapshot(emu, dest) if dest is not None else None,
    }
    observation["signature"] = handler_signature_snapshot(emu, ctx, 3)
    return observation


def observe_malloc(emu: Any, ctx: Any, argv: Any, return_value: Any) -> dict[str, Any]:
    """Describe a ``malloc`` request and whether the returned block is mapped."""
    observation = _crt_abi_base(emu, ctx, "malloc_result")
    raw = list(argv or ())
    size = _diagnostic_int(raw[0]) if raw else None
    returned = _diagnostic_int(return_value)
    mapping = mapping_snapshot(emu, returned) if returned is not None else None
    if returned in (None, 0):
        status = "null"
    elif isinstance(mapping, dict) and mapping.get("mapped"):
        status = "mapped"
    else:
        status = "unmapped_nonzero"
    observation["malloc_result"] = {
        "requested_size": _diagnostic_hex(size),
        "size_slot_bits": (_pointer_size(emu) * 8) or None,
        "heap": "HeapAlloc",
        "return_value": _diagnostic_hex(returned),
        "returned_status": status,
        "returned_mapping": mapping,
    }
    observation["signature"] = handler_signature_snapshot(emu, ctx, 1)
    return observation


def observe_byte_order(emu: Any, ctx: Any, argv: Any, return_value: Any) -> dict[str, Any]:
    """Describe the 16-bit parameter width of ``ntohs``/``htons``."""
    observation = _crt_abi_base(emu, ctx, "byte_order")
    raw = list(argv or ())
    value = _diagnostic_int(raw[0]) if raw else None
    pointer_size = _pointer_size(emu)
    observation["byte_order"] = {
        "raw_value": _diagnostic_hex(value),
        "raw_slot_bits": (pointer_size * 8) or None,
        "parameter_width_bits": 16,
        "low16": _diagnostic_hex(value & 0xFFFF) if value is not None else None,
        "truncated": None if value is None else (value & ~0xFFFF) != 0,
        "return_value": _diagnostic_hex(return_value),
        "windows_contract": "u_short parameter; the network value is the low 16 bits",
    }
    observation["signature"] = handler_signature_snapshot(emu, ctx, 1)
    return observation


def attach_crt_abi_diagnostic(ctx: Any, builder: Callable[[], dict[str, Any] | None]) -> None:
    """
    Attach one FX-007 observation without affecting handler behaviour.

    The builder runs lazily. Any failure (including a non-JSON-serializable
    payload) is logged at debug level and discarded, so the instrumentation can
    never change a handler's return value, memory accesses or control flow. On
    success the observation is stored in ``ctx["_api_observation"]``, the
    existing channel that reaches ``ApiEvent.observation`` and
    ``ErrorInfo.diagnostics["api_observation"]``. The shared ``NO_CONTEXT``
    instance is never written.
    """
    if ctx is NO_CONTEXT or not isinstance(ctx, dict) or not callable(builder):
        return
    try:
        observation = builder()
    except Exception:
        logger.debug("crt abi diagnostic: observation builder failed", exc_info=True)
        return
    if not isinstance(observation, dict):
        return
    try:
        ctx["_api_observation"] = observation
        if logger.isEnabledFor(logging.INFO):
            try:
                logger.info(
                    "crt-abi-diagnostic %s",
                    json.dumps(observation, ensure_ascii=False, sort_keys=True),
                )
            except Exception:
                logger.debug("crt abi diagnostic: observation not JSON-serializable", exc_info=True)
    except Exception:
        logger.debug("crt abi diagnostic: observation attachment failed", exc_info=True)
