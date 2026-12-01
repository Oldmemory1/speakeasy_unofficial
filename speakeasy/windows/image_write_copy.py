"""
Copy-on-write for read-only executable image-section pages.

A PE image view (``MemMap.is_image``) is backed by the module file.  Windows
maps writable image sections as write-copy (``PAGE_WRITECOPY`` /
``PAGE_EXECUTE_WRITECOPY``): the first guest write creates a private page and
the file-backed image bytes stay unchanged.  The emulator has one flat address
space and no on-disk write-back, so the private page is modeled with two
pieces of state:

* the faulting page gains engine write permission (the guest continues to read
  and write the page at the same address), and
* the pre-write bytes of the page are preserved in an
  :class:`ImageWriteCopyLedger`, which is what the file-backed original (and
  any other view of the image) still observes.

This module only handles the image-page write fault that the emulator would
otherwise report as ``invalid_protect_write``.  Copy-on-write is deliberately
narrow:

* the faulting address must be inside a PE section's declared virtual extent
  (``RuntimeModule.get_section_for_addr``); the zero-filled tail of a section's
  last page is not file-backed section content and keeps the protection fault;
* the section must be read-only and executable (a ``.text``-style code
  section); read-only data (``.rdata``), resources and writable data sections
  keep their existing paths;
* the page must still carry the load-time section protection exactly (engine
  permissions and recorded Win32 ``PAGE_*`` value); a page that the guest
  changed with ``VirtualProtect``/``VirtualProtectEx``/
  ``ZwProtectVirtualMemory`` is guest-owned and is never copied implicitly;
* the page must not be recorded as explicitly protected by a guest API in the
  ledger, including a request that re-applied the load-time value;
* the write must be a single page and at most
  :data:`MAX_REPLAY_SIZE` bytes, because Unicorn drops the store of a
  protection fault and the caller replays it from the fault callback value.

Anything else returns "not copied", and the write keeps the normal protected
fault dispatch (guest VEH/SEH/UEF, then ``invalid_protect_write``).

The interfaces are explicit and stateless apart from the per-emulator ledger;
there are no environment switches, address checks or global registries.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from speakeasy import common
from speakeasy.windows.page_protection import image_protection_for_emu_perms

#: Largest store the fault callback can replay from its ``value`` argument.
MAX_REPLAY_SIZE = 8


class ImageWriteCopyHost(Protocol):
    """
    Emulator surface that the image write-copy helpers use.

    ``speakeasy.windows.winemu.WindowsEmulator`` implements this protocol.  A
    bare ``MemoryManager`` lacks ``get_mod_from_addr`` and the ledger hook, so
    the helpers stay opt-in and explicit instead of importing the emulator.
    """

    page_size: int

    def get_address_map(self, address: int) -> Any:
        """Return the ``MemMap`` containing ``address``, or ``None``."""

    def get_address_perms(self, address: int) -> int | None:
        """Return the effective emulator permissions of ``address``."""

    def get_address_win_protection(self, address: int) -> int | None:
        """Return the recorded Win32 ``PAGE_*`` value of ``address``."""

    def get_mod_from_addr(self, address: int) -> Any:
        """Return the module that contains ``address``, or ``None``."""

    def mem_read(self, addr: int, size: int) -> bytes:
        """Read emulator memory."""

    def mem_write(self, addr: int, data: bytes) -> None:
        """Write emulator memory, bypassing guest page protection."""

    def mem_protect(self, addr: int, size: int, perms: int, *, win_protect: int | None = None) -> None:
        """Apply engine permissions and record the guest-visible protection."""


@dataclass(frozen=True)
class ImageWriteCopyRecord:
    """
    One image page that was privately copied on write.

    Attributes:
        page: Page-aligned address of the copied page.
        section_name: PE section name that backs the page.
        module_name: Module name of the PE image view.
        original_bytes: Page bytes as they were before the guest write.
    """

    page: int
    section_name: str
    module_name: str
    original_bytes: bytes


@dataclass(frozen=True)
class ImageWriteCopySource:
    """
    A write target eligible for image copy-on-write.

    Attributes:
        page: Page-aligned address of the faulting write.
        page_size: Emulator page size.
        section_name: PE section name that contains the address.
        module_name: Module name of the PE image view.
        perms: Load-time emulator permissions of the section.
        win_protect: Load-time Win32 ``PAGE_*`` value of the page.
    """

    page: int
    page_size: int
    section_name: str
    module_name: str
    perms: int
    win_protect: int


@dataclass(frozen=True)
class ImageWriteCopyResult:
    """
    Outcome of :func:`try_image_write_copy`.

    Attributes:
        copied: True when the page was made private and the store replayed.
        page: Page-aligned address of the copied page, when ``copied``.
        reason: Short explanation when the write was not copied.
    """

    copied: bool
    page: int | None = None
    reason: str | None = None


class ImageWriteCopyLedger:
    """
    Per-emulator record of image write-copy pages and explicit protections.

    The ledger is owned by the Windows emulator.  It stores the pre-write bytes
    of every image page that was privately copied, and the pages whose
    protection a guest API explicitly changed.  It is state that the guest can
    observe through the emulator interface only; it is not a global registry.
    """

    def __init__(self) -> None:
        self._records: dict[int, ImageWriteCopyRecord] = {}
        self._guest_protected: set[int] = set()

    def record(self, source: ImageWriteCopySource, original_bytes: bytes) -> ImageWriteCopyRecord:
        """
        Store the pre-write bytes of ``source.page`` and return the record.

        A page is recorded once: a second copy would overwrite the original
        snapshot with already-copied bytes.
        """
        record = self._records.get(source.page)
        if record is None:
            record = ImageWriteCopyRecord(
                page=source.page,
                section_name=source.section_name,
                module_name=source.module_name,
                original_bytes=bytes(original_bytes),
            )
            self._records[source.page] = record
        return record

    def record_for(self, page: int) -> ImageWriteCopyRecord | None:
        """Return the copy record of a page-aligned ``page``, or ``None``."""
        return self._records.get(page)

    def original_bytes(self, page: int) -> bytes | None:
        """Return the pre-write bytes of ``page``, or ``None`` if never copied."""
        record = self._records.get(page)
        return None if record is None else record.original_bytes

    def is_copied(self, page: int) -> bool:
        """Return True when ``page`` has a private copy."""
        return page in self._records

    def copied_pages(self) -> tuple[int, ...]:
        """Return the copied pages in ascending order."""
        return tuple(sorted(self._records))

    def mark_guest_protection(self, start: int, end: int, page_size: int) -> None:
        """
        Record ``[start, end)`` as explicitly protected by a guest API.

        ``page_protection.apply_page_protection`` calls the emulator's
        ``note_guest_page_protection`` hook after a successful
        ``VirtualProtect``/``VirtualProtectEx``/``ZwProtectVirtualMemory``
        request.  Marked pages are guest-owned: a later write is a real
        protection fault, not a load-time image page copy.
        """
        if page_size <= 0 or end <= start:
            return
        page = start & ~(page_size - 1)
        while page < end:
            self._guest_protected.add(page)
            page += page_size

    def is_guest_protected(self, page: int) -> bool:
        """Return True when a guest API explicitly changed ``page``'s protection."""
        return page in self._guest_protected


def _page_aligned(address: int, page_size: int) -> int:
    return address & ~(page_size - 1)


def find_copy_source(
    emu: ImageWriteCopyHost,
    ledger: ImageWriteCopyLedger,
    address: int,
    size: int,
) -> ImageWriteCopySource | None:
    """
    Return the image write-copy source for a faulting write, or ``None``.

    The checks are ordered cheapest first and are all read-only.  ``None``
    means "not an image write-copy" and the caller must keep the normal
    protected-fault path; the function never changes memory or protection.

    Args:
        emu: Emulator that implements :class:`ImageWriteCopyHost`.
        ledger: Per-emulator copy/explicit-protection ledger.
        address: Faulting store address reported by Unicorn.
        size: Faulting store size in bytes.

    Returns:
        An :class:`ImageWriteCopySource` when the write is a load-time
        read-only executable image-section page, else ``None``.  Unknown
        inputs (unmapped page, no module/section, changed protection, guard
        limits) also return ``None``.
    """
    if not isinstance(size, int) or size <= 0 or size > MAX_REPLAY_SIZE:
        return None
    page_size = int(getattr(emu, "page_size", 0) or 0)
    if page_size <= 0:
        return None
    page = _page_aligned(address, page_size)
    if page + page_size < address + size:
        # The store crosses into the next page; replaying it would bypass the
        # second page's protection without a copy record.
        return None

    mm = emu.get_address_map(address)
    if mm is None or not bool(getattr(mm, "is_image", False)):
        return None

    module = emu.get_mod_from_addr(address)
    if module is None:
        return None
    section = module.get_section_for_addr(address)
    if section is None:
        # The address is outside every section's declared extent, e.g. the
        # zero-filled tail of a section's last page.  Not file-backed content.
        return None
    section_perms = int(section.perms)
    if section_perms & common.PERM_MEM_WRITE:
        return None
    if not section_perms & common.PERM_MEM_EXEC:
        # Only .text-style code sections; read-only data keeps its fault.
        return None

    perms = emu.get_address_perms(page)
    if perms is None or int(perms) != section_perms:
        # The page no longer has its load-time engine permissions: a guest
        # protection API or another component changed it.
        return None
    win_protect = emu.get_address_win_protection(page)
    if win_protect is None:
        return None
    expected_win_protect = image_protection_for_emu_perms(section_perms)
    if int(win_protect) != expected_win_protect:
        return None
    if ledger.is_guest_protected(page):
        return None

    return ImageWriteCopySource(
        page=page,
        page_size=page_size,
        section_name=str(getattr(section, "name", "") or ""),
        module_name=str(getattr(module, "name", "") or ""),
        perms=section_perms,
        win_protect=expected_win_protect,
    )


def try_image_write_copy(
    emu: ImageWriteCopyHost,
    ledger: ImageWriteCopyLedger,
    address: int,
    size: int,
    value: int,
) -> ImageWriteCopyResult:
    """
    Make the faulting image page private and replay the dropped store.

    Unicorn drops the store of a ``UC_MEM_WRITE_PROT`` fault that a hook
    handles, so this function writes the value itself after granting the page
    write permission.  The guest-visible Win32 protection is preserved (the
    page keeps the ``PAGE_EXECUTE_READ`` value of its section, like the DEP
    execute grant keeps the recorded protection), and the pre-write bytes are
    stored in ``ledger`` as the file-backed original.

    Engine failures (``mem_read``/``mem_protect``/``mem_write``) are not
    swallowed: they propagate to the memory-hook error path.  Only an
    ineligible address returns ``copied=False``.

    Args:
        emu: Emulator that implements :class:`ImageWriteCopyHost`.
        ledger: Per-emulator copy/explicit-protection ledger.
        address: Faulting store address.
        size: Faulting store size in bytes.
        value: Store value from the fault callback.

    Returns:
        :class:`ImageWriteCopyResult`; ``copied=True`` means the page is now
        private and the store landed.
    """
    source = find_copy_source(emu, ledger, address, size)
    if source is None:
        return ImageWriteCopyResult(copied=False, reason="not an eligible image write-copy page")
    if not isinstance(value, int):
        return ImageWriteCopyResult(copied=False, reason="store value is not an integer")

    original = bytes(emu.mem_read(source.page, source.page_size))
    emu.mem_protect(
        source.page,
        source.page_size,
        source.perms | common.PERM_MEM_WRITE,
        win_protect=source.win_protect,
    )
    record = ledger.record(source, original)
    emu.mem_write(address, (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))
    return ImageWriteCopyResult(copied=True, page=record.page, reason=None)
