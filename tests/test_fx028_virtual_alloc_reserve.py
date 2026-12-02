"""
FX-028: ``VirtualAlloc`` MEM_RESERVE must stay a reservation.

``AddressSpace / virtual_alloc_reserve``: a ``VirtualAlloc`` call with
``flAllocationType=MEM_RESERVE`` reserves address space. Windows does not
commit physical memory or a host mapping for the reserved pages; a later
``MEM_COMMIT`` commits a subrange, and ``VirtualFree`` ``MEM_RELEASE`` /
``MEM_DECOMMIT`` gives the range back. Before FX-028 the current-process
handler mapped the whole reservation through ``mem_alloc`` -> Unicorn
``mem_map``, which is the 33 GiB RSS growth of sample 88ac9954.

These tests pin the interface:

* a reserve-only request creates a ``MemoryManager`` reservation but no
  engine mapping, and the pages stay unreadable;
* ``MEM_COMMIT`` maps and zero-fills only the committed subrange;
* ``VirtualAllocEx`` on the current process has the same reserve/commit
  semantics (the non-current-process shadow path is not touched);
* a 33 GiB reserve request stays a reservation; the test lowers
  ``RLIMIT_AS`` around the call so the old full ``mem_map`` fails safely
  instead of growing the host process;
* an explicit ``limits.max_rss_mb`` still ends the run with ``memory_limit``
  before the reservation would be admitted (FX-025 contract);
* ``VirtualFree`` ``MEM_RELEASE`` / ``MEM_DECOMMIT`` reclaim the reservation
  and its committed pages instead of leaking the reserved range;
* small full ``MEM_COMMIT|MEM_RESERVE`` and plain ``MEM_COMMIT`` allocations
  keep the existing mapped behaviour.
"""

from __future__ import annotations

import contextlib

import pytest
import unicorn as uc

from speakeasy import Speakeasy
from speakeasy.memory_monitor import MemoryLimitExceeded, read_process_rss_kib
from speakeasy.winenv.defs.windows import windows as windefs
from tests.handler_harness import call, load_emu, start_process

MEM_COMMIT = windefs.MEM_COMMIT
MEM_RESERVE = windefs.MEM_RESERVE
MEM_DECOMMIT = 0x4000
MEM_RELEASE = 0x8000
PAGE_READWRITE = windefs.PAGE_READWRITE
PAGE_SIZE = 0x1000

# The representative sample's reservation: lpAddress=0xC00000000,
# dwSize=0x842002000 (35,467,042,816 bytes, 33.03 GiB).
SAMPLE_RESERVE_BASE = 0xC00000000
SAMPLE_RESERVE_SIZE = 0x842002000

try:  # pragma: no cover - Windows test hosts do not provide resource.setrlimit
    import resource
except ImportError:  # pragma: no cover
    resource = None


@pytest.fixture
def limited_emu(config: dict, load_test_bin):
    """An x64 emulator with an explicit FX-025 memory cap."""
    config["limits"]["max_rss_mb"] = 2048
    config["limits"].update({"per_run_time": 30, "api_calls": 1000, "api_loop_calls": 1000})
    yield from load_emu(config, load_test_bin("dll_test_x64.dll.xz"))


def _engine_overlaps(emu, base: int, size: int) -> list[tuple[int, int]]:
    """Return host engine regions that overlap ``[base, base + size)``."""
    end = base + size
    return [(start, stop) for start, stop, _perms in emu.get_mem_regions() if start < end and base < stop]


def _assert_no_host_mapping(emu, base: int, size: int) -> None:
    assert emu.get_address_map(base) is None
    assert _engine_overlaps(emu, base, size) == []


def _vm_size_kib() -> int | None:
    try:
        with open("/proc/self/status", encoding="utf-8") as status:
            for line in status:
                if line.startswith("VmSize:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


@contextlib.contextmanager
def _bounded_address_space(extra_kib: int = 512 * 1024):
    """
    Limit the host address space so an old 33 GiB ``mem_map`` fails safely.

    The guard exists only to make the red baseline safe: on the old code the
    full ``uc.mem_map`` of the reservation raises ``UcError`` instead of
    growing the test process. The fixed code creates no host mapping, so the
    limit is not hit.
    """
    if resource is None:  # pragma: no cover - Windows test hosts
        pytest.skip("resource.setrlimit is unavailable on this host")
    old_soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    current = _vm_size_kib()
    if current is None:  # pragma: no cover - Linux always exports /proc/self/status
        yield
        return
    soft = current + extra_kib
    if hard != resource.RLIM_INFINITY:
        soft = min(soft, hard)
    resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (old_soft, hard))


def test_mem_reserve_does_not_map_host_memory(dll64_emu: Speakeasy) -> None:
    """A 64 MiB MEM_RESERVE creates a reservation, not a host mapping."""
    start_process(dll64_emu)
    emu = dll64_emu.emu
    assert emu.config.limits.max_rss_mb == 0

    size = 64 * 1024 * 1024
    before = read_process_rss_kib()
    base, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [0, size, MEM_RESERVE, PAGE_READWRITE])
    assert base
    assert base % PAGE_SIZE == 0

    reserve = emu.get_reserve_map(base)
    assert reserve is not None
    assert (reserve.base, reserve.size) == (base, size)
    _assert_no_host_mapping(emu, base, size)

    after = read_process_rss_kib()
    if before is not None and after is not None:
        assert after - before < 32 * 1024, "a reservation must not commit 64 MiB of host memory"

    with pytest.raises(uc.UcError):
        emu.mem_read(base, 4)


def test_reserve_only_pages_stay_uncommitted_until_mem_commit(dll64_emu: Speakeasy) -> None:
    """MEM_COMMIT maps only the committed subrange; the rest stays reserved."""
    start_process(dll64_emu)
    emu = dll64_emu.emu

    size = 0x400000
    base, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [0, size, MEM_RESERVE, PAGE_READWRITE])
    assert base
    assert emu.get_reserve_map(base) is not None
    with pytest.raises(uc.UcError):
        emu.mem_read(base, 4)

    commit = base + 0x2000
    commit_size = 0x3000
    rv, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [commit, commit_size, MEM_COMMIT, PAGE_READWRITE])
    assert rv == commit
    assert emu.mem_read(commit, 4) == b"\x00" * 4
    emu.mem_write(commit, b"AB")
    assert emu.mem_read(commit, 2) == b"AB"
    assert emu.get_address_map(commit) is not None
    assert emu.get_address_map(base) is None
    assert _engine_overlaps(emu, commit, commit_size) != []
    with pytest.raises(uc.UcError):
        emu.mem_read(base, 4)

    reserve = emu.get_reserve_map(base + 0x100000)
    assert reserve is not None
    assert reserve.base == base


def test_virtual_alloc_ex_current_process_reserves_and_commits(dll64_emu: Speakeasy) -> None:
    """VirtualAllocEx on the current process follows the same reserve/commit rules."""
    start_process(dll64_emu)
    emu = dll64_emu.emu
    handle, _ = call(dll64_emu, "kernel32", "GetCurrentProcess", [])
    assert handle

    size = 0x200000
    base, _ = call(
        dll64_emu, "kernel32", "VirtualAllocEx", [handle, 0, size, MEM_RESERVE, PAGE_READWRITE]
    )
    assert base
    assert emu.get_reserve_map(base) is not None
    _assert_no_host_mapping(emu, base, size)
    with pytest.raises(uc.UcError):
        emu.mem_read(base, 4)

    commit = base + 0x1000
    rv, _ = call(
        dll64_emu, "kernel32", "VirtualAllocEx", [handle, commit, 0x1000, MEM_COMMIT, PAGE_READWRITE]
    )
    assert rv == commit
    assert emu.mem_read(commit, 4) == b"\x00" * 4
    emu.mem_write(commit, b"XY")
    assert emu.mem_read(commit, 2) == b"XY"


def test_33_gib_reserve_does_not_map_or_grow_host_memory(dll64_emu: Speakeasy) -> None:
    """The sample's 33 GiB MEM_RESERVE stays reservation-only."""
    start_process(dll64_emu)
    emu = dll64_emu.emu
    assert emu.config.limits.max_rss_mb == 0

    before = read_process_rss_kib()
    with _bounded_address_space():
        base, _ = call(
            dll64_emu,
            "kernel32",
            "VirtualAlloc",
            [SAMPLE_RESERVE_BASE, SAMPLE_RESERVE_SIZE, MEM_RESERVE, PAGE_READWRITE],
        )
    assert base == SAMPLE_RESERVE_BASE

    reserve = emu.get_reserve_map(base)
    assert reserve is not None
    assert (reserve.base, reserve.size) == (SAMPLE_RESERVE_BASE, SAMPLE_RESERVE_SIZE)
    _assert_no_host_mapping(emu, SAMPLE_RESERVE_BASE, SAMPLE_RESERVE_SIZE)

    after = read_process_rss_kib()
    if before is not None and after is not None:
        assert after - before < 64 * 1024, "a 33 GiB reservation must not commit host memory"

    with pytest.raises(uc.UcError):
        emu.mem_read(SAMPLE_RESERVE_BASE, 4)


def test_explicit_max_rss_mb_rejects_33_gib_reservation(limited_emu: Speakeasy) -> None:
    """An explicit FX-025 cap refuses the reservation before it is recorded."""
    start_process(limited_emu)
    emu = limited_emu.emu
    assert emu.config.limits.max_rss_mb == 2048

    before = read_process_rss_kib()
    with pytest.raises(MemoryLimitExceeded):
        call(
            limited_emu,
            "kernel32",
            "VirtualAlloc",
            [SAMPLE_RESERVE_BASE, SAMPLE_RESERVE_SIZE, MEM_RESERVE, PAGE_READWRITE],
        )
    after = read_process_rss_kib()

    assert emu.get_reserve_map(SAMPLE_RESERVE_BASE) is None
    _assert_no_host_mapping(emu, SAMPLE_RESERVE_BASE, SAMPLE_RESERVE_SIZE)
    assert emu._memory_limit_requested is True
    run = emu.curr_run
    assert run is not None
    assert run.error is not None
    assert run.error.type == "memory_limit"
    if before is not None and after is not None:
        assert after - before < 64 * 1024


def test_virtual_free_release_reclaims_reservation_and_allows_reuse(dll64_emu: Speakeasy) -> None:
    """MEM_RELEASE removes the reservation and its committed pages."""
    start_process(dll64_emu)
    emu = dll64_emu.emu

    size = 0x20000
    base, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [0, size, MEM_RESERVE, PAGE_READWRITE])
    assert base
    assert emu.get_reserve_map(base) is not None
    commit = base + PAGE_SIZE
    assert call(dll64_emu, "kernel32", "VirtualAlloc", [commit, 0x2000, MEM_COMMIT, PAGE_READWRITE])[0] == commit
    assert emu.mem_read(commit, 4) == b"\x00" * 4

    rv, _ = call(dll64_emu, "kernel32", "VirtualFree", [base, 0, MEM_RELEASE])
    assert rv == 1
    assert emu.get_reserve_map(base) is None
    assert emu.get_address_map(commit) is None
    assert _engine_overlaps(emu, base, size) == []
    with pytest.raises(uc.UcError):
        emu.mem_read(commit, 4)

    again, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [base, size, MEM_RESERVE, PAGE_READWRITE])
    assert again == base
    assert emu.get_reserve_map(base) is not None


def test_virtual_free_decommit_reclaims_committed_pages_and_keeps_reservation(dll64_emu: Speakeasy) -> None:
    """MEM_DECOMMIT unmaps committed pages but keeps the reservation."""
    start_process(dll64_emu)
    emu = dll64_emu.emu

    size = 0x20000
    base, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [0, size, MEM_RESERVE, PAGE_READWRITE])
    assert base
    commit = base + PAGE_SIZE
    commit_size = 0x2000
    assert (
        call(dll64_emu, "kernel32", "VirtualAlloc", [commit, commit_size, MEM_COMMIT, PAGE_READWRITE])[0] == commit
    )
    emu.mem_write(commit, b"AB")
    assert emu.mem_read(commit, 2) == b"AB"

    rv, _ = call(dll64_emu, "kernel32", "VirtualFree", [commit, commit_size, MEM_DECOMMIT])
    assert rv == 1
    assert emu.get_address_map(commit) is None
    assert _engine_overlaps(emu, commit, commit_size) == []
    assert emu.get_reserve_map(commit) is not None
    with pytest.raises(uc.UcError):
        emu.mem_read(commit, 4)

    again, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [commit, commit_size, MEM_COMMIT, PAGE_READWRITE])
    assert again == commit
    assert emu.mem_read(commit, 4) == b"\x00" * 4
    emu.mem_write(commit, b"CD")
    assert emu.mem_read(commit, 2) == b"CD"


def test_full_commit_and_plain_commit_allocations_are_unchanged(dll64_emu: Speakeasy) -> None:
    """Adjacent allocation paths keep the existing mapped behaviour."""
    start_process(dll64_emu)
    emu = dll64_emu.emu

    base, _ = call(
        dll64_emu, "kernel32", "VirtualAlloc", [0, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE]
    )
    assert base
    assert emu.get_address_map(base) is not None
    assert emu.mem_read(base, 4) == b"\x00" * 4
    emu.mem_write(base, b"EF")
    assert emu.mem_read(base, 2) == b"EF"

    assert call(dll64_emu, "kernel32", "VirtualFree", [base, 0, MEM_RELEASE])[0] == 1
    mm = emu.get_address_map(base)
    assert mm is not None
    assert mm.free is True

    plain, _ = call(dll64_emu, "kernel32", "VirtualAlloc", [0, 0x1000, MEM_COMMIT, PAGE_READWRITE])
    assert plain
    assert emu.get_address_map(plain) is not None
    assert emu.mem_read(plain, 4) == b"\x00" * 4
