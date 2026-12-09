"""Strict, streaming reader and validator for CFB version 3 files.

This module implements just enough of [MS-CFB] for the review-station delivery
use case, but parses *every* directory stream (including streams that the
operator did not approve) so that a malformed unapproved stream can never be
silently ignored.

Design constraints
-----------------
* Only standard library, and no whole-file / whole-stream buffering: the 256
  MiB waveform must be copyable with a bounded resident set.
* All allocation chains (FAT for normal sectors, MiniFAT for 64-byte mini
  sectors) are walked with explicit range and cycle checks.
* A per-sector owner map detects two different streams (or a stream and a
  system chain) actually sharing an allocation unit.
* Every failure is a :class:`~cfb_delivery.errors.CfbFormatError` carrying the
  structural location and/or CFB path.

The parser is deliberately stricter than lenient readers such as olefile:
it rejects truncated tables, out-of-range or cyclic chains, marker crossings
and allocation-unit aliasing.
"""

from __future__ import annotations

import array
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from .errors import CfbFormatError, PathSelectionError

# --- CFB constants (MS-CFB) -------------------------------------------------

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

HEADER_SIZE = 512
SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_CUTOFF = 4096
DIFAT_HEADER_ENTRIES = 109
DIFAT_SECTOR_FAT_ENTRIES = 127  # 512/4 - 1, the last u32 is the next pointer
FAT_ENTRIES_PER_SECTOR = SECTOR_SIZE // 4  # 128
MINI_ENTRIES_PER_SECTOR = SECTOR_SIZE // 4

FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF

# Any u32 in [RESERVED_MARKER_BASE, 0xFFFFFFFF] is a special/allocation
# marker.  Only the four values above are defined for CFB v3.
RESERVED_MARKER_BASE = 0xFFFFFFF0

STGTY_EMPTY = 0
STGTY_STORAGE = 1
STGTY_STREAM = 2
STGTY_LOCKBYTES = 3
STGTY_PROPERTY = 4
STGTY_ROOT = 5

TYPE_NAMES = {
    STGTY_EMPTY: "unallocated",
    STGTY_STORAGE: "storage",
    STGTY_STREAM: "stream",
    STGTY_LOCKBYTES: "lockbytes",
    STGTY_PROPERTY: "property",
    STGTY_ROOT: "root",
}

# Directory entry layout (little-endian, packed):
#   64s name | H name_len | B type | B color | III left/right/child
#   | 16s clsid | I flags | Q ctime | Q mtime | I start | I size_lo | I size_hi
DIRENTRY_STRUCT = struct.Struct("<64sHBBIII16sIQQIII")
assert DIRENTRY_STRUCT.size == 128

HEADER_STRUCT = struct.Struct("<8s16sHHHHHHLLLLLLLLLL")
assert HEADER_STRUCT.size == 76  # DIFAT's 109 u32 follow at offset 76


def _u32_array_from_bytes(data: bytes) -> "array.array":
    """Decode a little-endian u32 array from a raw sector/table bytes."""
    arr = array.array("I")
    arr.frombytes(data)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr


def _le_u32_array_bytes(arr: "array.array") -> bytes:
    """Serialize a u32 array as little-endian bytes."""
    if sys.byteorder == "little":
        return arr.tobytes()
    swapped = array.array("I", arr)
    swapped.byteswap()
    return swapped.tobytes()


@dataclass
class DirEntry:
    """One parsed 128-byte directory record."""

    sid: int
    name: str
    name_raw_len: int
    etype: int
    color: int
    left: int
    right: int
    child: int
    clsid: bytes
    flags: int
    ctime: int
    mtime: int
    start: int
    size: int
    size_high: int

    # Filled by the validator/tree builder:
    path: Optional[Tuple[str, ...]] = None
    parent_sid: Optional[int] = None
    is_mini: bool = False
    chain: Optional["array.array"] = None      # normal sector ids (FAT)
    mini_chain: Optional["array.array"] = None  # mini sector ids (MiniFAT)
    owner_id: int = 0

    @property
    def path_str(self) -> str:
        return "/".join(self.path) if self.path else f"<sid {self.sid}>"

    @property
    def kind(self) -> str:
        return TYPE_NAMES.get(self.etype, f"type-{self.etype}")


class ChainReader:
    """Sequential logical reader for one validated stream chain.

    The reader never materializes the whole stream.  It keeps at most one
    allocation unit (512 or 64 bytes) plus the caller's chunk in flight.
    """

    def __init__(self, cfb: "StrictCfb", entry: DirEntry) -> None:
        self.cfb = cfb
        self.entry = entry
        self.size = entry.size
        self.remaining = entry.size
        if entry.is_mini:
            assert entry.mini_chain is not None
            self._units = iter(entry.mini_chain)
            self._mini = True
        else:
            assert entry.chain is not None
            self._units = iter(entry.chain)
            self._mini = False
        self._cur = b""

    def read(self, n: Optional[int] = None) -> bytes:
        if n is None or n < 0:
            n = self.remaining
        if n == 0 or self.remaining == 0:
            return b""
        out = bytearray()
        while len(out) < n and self.remaining > 0:
            if not self._cur:
                try:
                    unit = next(self._units)
                except StopIteration:
                    raise CfbFormatError(
                        "stream chain ended before declared size was read",
                        location="stream chain",
                        path=self.entry.path_str,
                        sid=self.entry.sid,
                    )
                if self._mini:
                    raw = self.cfb._read_mini_unit(unit)
                else:
                    raw = self.cfb.read_sector(unit)
                take = min(len(raw), self.remaining)
                self._cur = raw[:take]
            need = n - len(out)
            part = self._cur[:need]
            out.extend(part)
            self._cur = self._cur[len(part):]
            self.remaining -= len(part)
        return bytes(out)

    def iter_chunks(self, chunk_size: int = 1 << 18) -> Iterator[bytes]:
        """Yield the exact stream bytes in chunks of at most *chunk_size*."""
        while True:
            chunk = self.read(chunk_size)
            if not chunk:
                break
            yield chunk


class StrictCfb:
    """Parsed and fully validated CFB v3 document.

    Use :meth:`open` as a context manager::

        with StrictCfb.open(path) as cfb:
            entry = cfb.resolve(("Calibration", "offset.bin"))
            for chunk in cfb.open_reader(entry).iter_chunks():
                ...
    """

    def __init__(self, fp, path: str, file_size: int) -> None:
        self.fp = fp
        self.path = path
        self.file_size = file_size

        # Header fields
        self.signature = b""
        self.minor_version = 0
        self.major_version = 0
        self.byte_order = 0
        self.sector_shift = 0
        self.mini_sector_shift = 0
        self.num_dir_sectors_hdr = 0
        self.num_fat_sectors_hdr = 0
        self.first_dir_sector = FREESECT
        self.transaction_signature = 0
        self.mini_cutoff = MINI_CUTOFF
        self.first_minifat_sector = FREESECT
        self.num_minifat_sectors = 0
        self.first_difat_sector = FREESECT
        self.num_difat_sectors = 0
        self.header_difat: List[int] = []

        # Derived geometry
        self.sector_size = SECTOR_SIZE
        self.mini_sector_size = MINI_SECTOR_SIZE
        self.n_sectors = 0  # fully present 512-byte data sectors
        self.fat: Optional[array.array] = None
        self.fat_locations: List[int] = []
        self.difat_sectors: List[int] = []
        self.minifat: Optional[array.array] = None
        self.nb_mini_sectors = 0

        self.entries: List[DirEntry] = []
        self.root: Optional[DirEntry] = None
        self.kids_by_sid: Dict[int, List[DirEntry]] = {}
        self.reachable_sids: set = set()

        # Unit ownership maps (allocation-unit aliasing detection)
        self.owner_at: Optional[array.array] = None
        self.mini_owner_at: Optional[array.array] = None
        self.owner_names: Dict[int, str] = {}
        self._next_owner_id = 1

        self._closed = False

    # -- lifecycle -----------------------------------------------------------

    @classmethod
    def open(cls, path: str) -> "StrictCfb":
        try:
            fp = open(path, "rb")
        except OSError as exc:
            raise CfbFormatError(
                f"cannot open CFB file {path!r}: {exc}",
                location="filesystem",
            ) from exc
        try:
            file_size = os.fstat(fp.fileno()).st_size
            obj = cls(fp, os.path.abspath(path), file_size)
            obj.parse()
        except BaseException:
            fp.close()
            raise
        return obj

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self.fp.close()
            except OSError:
                pass

    def __enter__(self) -> "StrictCfb":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # -- low level IO --------------------------------------------------------

    def _seek_read(self, offset: int, size: int, what: str) -> bytes:
        try:
            self.fp.seek(offset)
        except OSError as exc:
            raise CfbFormatError(
                f"seek failed while reading {what}: {exc}", location=what
            ) from exc
        data = self.fp.read(size)
        if len(data) != size:
            raise CfbFormatError(
                f"truncated {what}: needed {size} bytes at file offset "
                f"{offset}, only {len(data)} available (file size "
                f"{self.file_size})",
                location=what,
            )
        return data

    def sector_offset(self, sector: int) -> int:
        return (sector + 1) * self.sector_size

    def read_sector(self, sector: int) -> bytes:
        if sector < 0 or sector >= self.n_sectors:
            raise CfbFormatError(
                f"sector number {sector} out of range "
                f"(file has {self.n_sectors} data sectors)",
                location=f"sector {sector}",
            )
        return self._seek_read(
            self.sector_offset(sector), self.sector_size,
            f"sector #{sector} (file offset {self.sector_offset(sector)})",
        )

    def _read_mini_unit(self, mini_sector: int) -> bytes:
        """Read one 64-byte mini sector from the root mini-stream container."""
        if mini_sector < 0 or mini_sector >= self.nb_mini_sectors:
            raise CfbFormatError(
                f"mini sector {mini_sector} out of range "
                f"(mini stream has {self.nb_mini_sectors} mini sectors)",
                location=f"mini sector {mini_sector}",
            )
        assert self.root is not None and self.root.chain is not None
        root_logical_sector = mini_sector // (
            self.sector_size // self.mini_sector_size
        )
        within = (mini_sector % (self.sector_size // self.mini_sector_size)) \
            * self.mini_sector_size
        if root_logical_sector >= len(self.root.chain):
            raise CfbFormatError(
                f"mini sector {mini_sector} maps beyond the root mini-stream "
                f"FAT chain ({len(self.root.chain)} sectors)",
                location="root mini-stream chain",
                path="Root Entry",
                sid=0,
            )
        host_sector = self.root.chain[root_logical_sector]
        host = self.read_sector(host_sector)
        return host[within:within + self.mini_sector_size]

    # -- ownership / overlap --------------------------------------------------

    def _init_owner_maps(self) -> None:
        self.owner_at = array.array("I", [0]) * self.n_sectors
        self.mini_owner_at = None

    def claim_units(
        self, units: Sequence[int], owner: str, *, mini: bool = False
    ) -> None:
        """Mark *units* as occupied by *owner*; reject aliasing."""
        if mini:
            owner_map = self.mini_owner_at
            space = self.nb_mini_sectors
            unit_label = "mini sector"
        else:
            owner_map = self.owner_at
            space = self.n_sectors
            unit_label = "sector"
        assert owner_map is not None
        oid = self._next_owner_id
        self._next_owner_id += 1
        self.owner_names[oid] = owner
        for unit in units:
            if unit < 0 or unit >= space:
                raise CfbFormatError(
                    f"{unit_label} {unit} claimed by {owner!r} is out of "
                    f"range (space size {space})",
                    location=owner,
                )
            prev = owner_map[unit]
            if prev != 0 and prev != oid:
                prev_owner = self.owner_names.get(prev, f"owner#{prev}")
                raise CfbFormatError(
                    f"allocation unit overlap: {owner} and {prev_owner} both "
                    f"occupy {unit_label} #{unit}"
                    + (
                        f" (file offset {(unit + 1) * SECTOR_SIZE})"
                        if not mini else ""
                    ),
                    location=f"{unit_label} #{unit}",
                )
            owner_map[unit] = oid

    # -- chain walking -------------------------------------------------------

    def walk_chain(
        self,
        start: int,
        table: "array.array",
        *,
        kind: str,
        owner: str,
    ) -> "array.array":
        """Walk a sector/MiniFAT chain with strict validation.

        Returns the ordered array of allocated unit ids (excluding the
        ENDOFCHAIN marker).  Raises :class:`CfbFormatError` on out-of-range
        pointers, cycles, marker crossings or premature FREE markers.
        """
        chain = array.array("I")
        table_len = len(table)
        # Compact visited map: a Python set of 524k ints would cost ~25 MiB,
        # while one byte per table slot is under 1 MiB even for a 256 MiB
        # waveform.  Cycle detection semantics are identical.
        visited = bytearray(table_len)
        cur = start
        while True:
            if cur == ENDOFCHAIN:
                return chain
            if cur == FREESECT:
                raise CfbFormatError(
                    f"{kind} chain of {owner} ends with FREESECT "
                    "(0xFFFFFFFF) instead of ENDOFCHAIN",
                    location=f"{kind} chain",
                )
            if cur in (FATSECT, DIFSECT):
                raise CfbFormatError(
                    f"{kind} chain of {owner} crosses an allocation-table "
                    f"marker at unit {cur} (0x{cur:08X})",
                    location=f"{kind} chain",
                )
            if cur >= RESERVED_MARKER_BASE:
                raise CfbFormatError(
                    f"{kind} chain of {owner} contains invalid reserved "
                    f"pointer 0x{cur:08X} at unit position {len(chain)}",
                    location=f"{kind} chain",
                )
            if cur >= table_len:
                raise CfbFormatError(
                    f"{kind} chain of {owner} references unit {cur} which is "
                    f"outside the allocation table (length {table_len})",
                    location=f"{kind} chain",
                )
            if visited[cur]:
                cycle_path = list(chain) + [cur]
                raise CfbFormatError(
                    f"cycle detected in {kind} chain of {owner}: "
                    " -> ".join(str(u) for u in cycle_path[-6:])
                    + (" ..." if len(cycle_path) > 6 else ""),
                    location=f"{kind} chain",
                )
            visited[cur] = 1
            chain.append(cur)
            nxt = table[cur]
            if nxt == ENDOFCHAIN:
                return chain
            if nxt == FREESECT:
                raise CfbFormatError(
                    f"{kind} chain of {owner} reaches FREESECT at unit "
                    f"{cur} before ENDOFCHAIN",
                    location=f"{kind} chain",
                )
            if nxt in (FATSECT, DIFSECT):
                raise CfbFormatError(
                    f"{kind} chain of {owner} at unit {cur} points to "
                    f"allocation-table marker 0x{nxt:08X}",
                    location=f"{kind} chain",
                )
            if nxt >= RESERVED_MARKER_BASE:
                raise CfbFormatError(
                    f"{kind} chain of {owner} at unit {cur} has invalid "
                    f"reserved next pointer 0x{nxt:08X}",
                    location=f"{kind} chain",
                )
            if nxt >= table_len:
                raise CfbFormatError(
                    f"{kind} chain of {owner} at unit {cur} points to unit "
                    f"{nxt} outside allocation table (length {table_len})",
                    location=f"{kind} chain",
                )
            cur = nxt

    # -- parsing stages ------------------------------------------------------

    def parse(self) -> None:
        self._parse_header()
        self._parse_difat_and_fat()
        self._init_owner_maps()
        self._check_table_markers_and_claim()
        self._parse_directory()
        self._build_tree()
        self._parse_minifat_and_mini_chains()
        self._validate_all_stream_chains()

    def _parse_header(self) -> None:
        if self.file_size < HEADER_SIZE:
            raise CfbFormatError(
                f"file is only {self.file_size} bytes; CFB v3 requires a "
                f"512-byte header plus sectors",
                location="header",
            )
        if self.file_size % SECTOR_SIZE != 0:
            raise CfbFormatError(
                f"file size {self.file_size} is not a multiple of the "
                f"512-byte sector size; allocation data is truncated",
                location="file size",
            )
        header = self._seek_read(0, HEADER_SIZE, "CFB header")
        sig = header[:8]
        self.signature = sig
        if sig != MAGIC:
            got = sig.hex(" ")
            raise CfbFormatError(
                "bad CFB magic signature: expected "
                "D0 CF 11 E0 A1 B1 1A E1, got " + got,
                location="header.magic (offset 0)",
            )
        (
            _sig,
            _clsid,
            self.minor_version,
            self.major_version,
            self.byte_order,
            self.sector_shift,
            self.mini_sector_shift,
            _reserved_u16,
            _reserved_u32,
            self.num_dir_sectors_hdr,
            self.num_fat_sectors_hdr,
            self.first_dir_sector,
            self.transaction_signature,
            self.mini_cutoff,
            self.first_minifat_sector,
            self.num_minifat_sectors,
            self.first_difat_sector,
            self.num_difat_sectors,
        ) = HEADER_STRUCT.unpack(header[:HEADER_STRUCT.size])

        if self.major_version != 3 or self.sector_shift != 9:
            raise CfbFormatError(
                f"unsupported CFB version: major/dll version "
                f"{self.major_version}, sector shift {self.sector_shift} "
                f"(review station supports CFB version 3 with 512-byte sectors "
                f"only)",
                location="header.uDllVersion/header.uSectorShift",
            )
        if self.byte_order != 0xFFFE:
            raise CfbFormatError(
                f"unsupported byte order marker 0x{self.byte_order:04X} "
                "(expected 0xFFFE, little-endian)",
                location="header.uByteOrder",
            )
        if self.mini_sector_shift != 6 or self.mini_sector_size != 64:
            raise CfbFormatError(
                f"unsupported mini sector shift {self.mini_sector_shift} "
                f"(expected 6 -> 64-byte mini sectors)",
                location="header.uMiniSectorShift",
            )
        if self.num_dir_sectors_hdr != 0:
            raise CfbFormatError(
                f"for CFB v3 the header number of directory sectors must be 0 "
                f"(found {self.num_dir_sectors_hdr})",
                location="header.csectDir",
            )
        if self.mini_cutoff != MINI_CUTOFF:
            raise CfbFormatError(
                f"non-standard mini stream cutoff {self.mini_cutoff} bytes "
                f"(MS-CFB mandates 4096); cannot safely classify small streams",
                location="header.ulMiniSectorCutoff",
            )

        self.n_sectors = (self.file_size - HEADER_SIZE) // SECTOR_SIZE
        if self.first_dir_sector not in (FREESECT, ENDOFCHAIN) \
                and self.first_dir_sector >= self.n_sectors:
            raise CfbFormatError(
                f"first directory sector {self.first_dir_sector} is outside "
                f"the file ({self.n_sectors} sectors)",
                location="header.sectDirStart",
            )

        self.header_difat = list(
            struct.unpack_from("<109I", header, 76)
        )

    def _parse_difat_and_fat(self) -> None:
        # --- Header-resident DIFAT entries (first 109 FAT sectors) ----------
        seen_fat_locs = set()

        def add_fat_location(loc: int, where: str) -> None:
            if loc in (FREESECT, ENDOFCHAIN):
                return
            if loc in (FATSECT, DIFSECT) or loc >= RESERVED_MARKER_BASE:
                raise CfbFormatError(
                    f"DIFAT entry at {where} contains allocation marker "
                    f"0x{loc:08X} instead of a FAT sector location",
                    location=where,
                )
            if loc >= self.n_sectors:
                raise CfbFormatError(
                    f"DIFAT entry at {where} points to FAT sector {loc} "
                    f"outside the file ({self.n_sectors} sectors)",
                    location=where,
                )
            if loc in seen_fat_locs:
                raise CfbFormatError(
                    f"DIFAT lists FAT sector {loc} more than once "
                    f"(at {where}); allocation information is inconsistent",
                    location=where,
                )
            seen_fat_locs.add(loc)
            self.fat_locations.append(loc)

        for i, entry in enumerate(self.header_difat):
            add_fat_location(entry, f"header.DIFAT[{i}]")

        # --- Additional DIFAT sectors chained via their own last pointer ----
        cur = self.first_difat_sector
        difat_seen = set()
        if cur not in (FREESECT, ENDOFCHAIN):
            if self.num_difat_sectors == 0:
                # The count field is optional in lenient readers; the chain
                # itself is authoritative, but we still validate it strictly.
                pass
            guard = 0
            while cur not in (FREESECT, ENDOFCHAIN):
                guard += 1
                if guard > self.n_sectors + 1:
                    raise CfbFormatError(
                        "DIFAT chain has more sectors than the file; "
                        "possible cycle",
                        location="header.sectDifStart",
                    )
                if cur >= self.n_sectors:
                    raise CfbFormatError(
                        f"DIFAT sector {cur} is outside the file "
                        f"({self.n_sectors} sectors)",
                        location="header.sectDifStart/DIFAT chain",
                    )
                if cur in difat_seen:
                    raise CfbFormatError(
                        f"cycle detected in DIFAT chain at sector {cur}",
                        location="DIFAT chain",
                    )
                difat_seen.add(cur)
                self.difat_sectors.append(cur)
                sector = self.read_sector(cur)
                entries = struct.unpack("<%dI" % FAT_ENTRIES_PER_SECTOR, sector)
                for k in range(DIFAT_SECTOR_FAT_ENTRIES):
                    add_fat_location(
                        entries[k], f"DIFAT sector #{cur}[{k}]"
                    )
                nxt = entries[DIFAT_SECTOR_FAT_ENTRIES]
                cur = nxt

            if self.num_difat_sectors not in (0, len(self.difat_sectors)):
                raise CfbFormatError(
                    f"header claims {self.num_difat_sectors} DIFAT sectors "
                    f"but the chain contains {len(self.difat_sectors)}",
                    location="header.csectDif",
                )

        if self.num_fat_sectors_hdr != len(self.fat_locations):
            raise CfbFormatError(
                f"header Number of FAT Sectors is "
                f"{self.num_fat_sectors_hdr} but DIFAT enumerates "
                f"{len(self.fat_locations)} FAT sectors",
                location="header.csectFat/DIFAT",
            )
        if self.num_difat_sectors != len(self.difat_sectors):
            # Already handled for the chained case; covers header count with
            # an empty chain.
            raise CfbFormatError(
                f"header Number of DIFAT Sectors is {self.num_difat_sectors} "
                f"but {len(self.difat_sectors)} DIFAT sectors were found",
                location="header.csectDif",
            )

        # --- Concatenate FAT sectors in DIFAT order -------------------------
        fat = array.array("I")
        for idx, loc in enumerate(self.fat_locations):
            raw = self.read_sector(loc)
            fat.extend(_u32_array_from_bytes(raw))
        self.fat = fat

        if len(fat) < self.n_sectors:
            raise CfbFormatError(
                f"FAT allocation table is truncated: {len(fat)} entries "
                f"cover only {len(fat) // FAT_ENTRIES_PER_SECTOR} FAT "
                f"sectors, but the file has {self.n_sectors} sectors "
                f"(need at least {self.n_sectors} FAT entries)",
                location="FAT table",
            )

        # Every FAT entry must be a regular sector pointer or a known marker.
        for i, value in enumerate(fat[: self.n_sectors]):
            if value in MARKER_SET:
                continue
            if value >= RESERVED_MARKER_BASE:
                raise CfbFormatError(
                    f"FAT entry[{i}] = 0x{value:08X} is not a valid sector "
                    f"pointer or known allocation marker",
                    location=f"FAT[{i}]",
                )
            if value >= self.n_sectors:
                raise CfbFormatError(
                    f"FAT entry[{i}] = {value} points outside the file "
                    f"({self.n_sectors} sectors)",
                    location=f"FAT[{i}]",
                )

    def _check_table_markers_and_claim(self) -> None:
        """Verify FAT/DIFAT sector self-markers and reserve their units."""
        assert self.fat is not None
        for idx, loc in enumerate(self.fat_locations):
            marker = self.fat[loc] if loc < len(self.fat) else FREESECT
            if marker != FATSECT:
                raise CfbFormatError(
                    f"FAT sector at file sector {loc} (DIFAT FAT slot "
                    f"{idx}) has FAT entry 0x{marker:08X}, expected "
                    f"FATSECT 0x{FATSECT:08X}",
                    location=f"FAT sector #{loc}",
                )
            self.claim_units(
                [loc], f"FAT allocation table sector #{loc}"
            )
        for loc in self.difat_sectors:
            marker = self.fat[loc] if loc < len(self.fat) else FREESECT
            if marker != DIFSECT:
                raise CfbFormatError(
                    f"DIFAT sector #{loc} has FAT entry 0x{marker:08X}, "
                    f"expected DIFSECT 0x{DIFSECT:08X}",
                    location=f"DIFAT sector #{loc}",
                )
            self.claim_units([loc], f"DIFAT chain sector #{loc}")

    def _parse_directory(self) -> None:
        if self.first_dir_sector in (FREESECT, ENDOFCHAIN):
            raise CfbFormatError(
                "no directory chain: header first directory sector is "
                f"0x{self.first_dir_sector:08X}",
                location="header.sectDirStart",
            )
        assert self.fat is not None
        dir_chain = self.walk_chain(
            self.first_dir_sector, self.fat,
            kind="directory", owner="directory chain",
        )
        self._dir_chain = dir_chain
        self.claim_units(
            list(dir_chain), "directory chain"
        )

        sid = 0
        for sector in dir_chain:
            raw = self.read_sector(sector)
            for slot in range(SECTOR_SIZE // DIRENTRY_STRUCT.size):
                record = raw[
                    slot * DIRENTRY_STRUCT.size:(slot + 1) * DIRENTRY_STRUCT.size
                ]
                entry = self._parse_dir_entry(sid, record)
                self.entries.append(entry)
                sid += 1

        if not self.entries or self.entries[0].etype != STGTY_ROOT:
            got = self.entries[0].etype if self.entries else None
            raise CfbFormatError(
                f"directory entry sid=0 must be the Root Entry (type 5), "
                f"found type {got}",
                location="directory entry sid=0",
            )
        roots = [e for e in self.entries if e.etype == STGTY_ROOT]
        if len(roots) != 1:
            raise CfbFormatError(
                f"expected exactly one Root Entry, found {len(roots)} "
                f"(sids {[e.sid for e in roots]})",
                location="directory",
            )
        self.root = self.entries[0]

    def _parse_dir_entry(self, sid: int, record: bytes) -> DirEntry:
        try:
            (
                name_raw, name_len, etype, color,
                left, right, child, clsid, flags,
                ctime, mtime, start, size_lo, size_hi,
            ) = DIRENTRY_STRUCT.unpack(record)
        except struct.error as exc:
            raise CfbFormatError(
                f"directory entry sid={sid} is truncated or unparsable: {exc}",
                location=f"directory entry sid={sid}",
                sid=sid,
            ) from exc

        if etype == STGTY_EMPTY:
            # Unallocated slot: its bytes may be abandoned remnants; we never
            # export them, but keep the record so sid numbering is stable.
            return DirEntry(
                sid=sid, name="", name_raw_len=name_len, etype=etype,
                color=color, left=left, right=right, child=child,
                clsid=clsid, flags=flags, ctime=ctime, mtime=mtime,
                start=start, size=0, size_high=size_hi,
            )

        if etype not in (STGTY_STORAGE, STGTY_STREAM, STGTY_ROOT):
            raise CfbFormatError(
                f"directory entry sid={sid} has unsupported object type "
                f"{etype} ({TYPE_NAMES.get(etype, 'unknown')}); this "
                f"delivery scope supports storages and streams only",
                location=f"directory entry sid={sid}",
                sid=sid,
            )

        if etype == STGTY_ROOT and sid != 0:
            raise CfbFormatError(
                f"Root Entry appears at sid={sid}; root must be sid=0",
                location=f"directory entry sid={sid}",
                sid=sid,
            )
        if sid == 0 and etype != STGTY_ROOT:
            raise CfbFormatError(
                f"directory slot sid=0 has type {etype} but must be the "
                f"Root Entry (type 5)",
                location="directory entry sid=0",
            )

        if name_len > 64 or name_len < 2 or (name_len % 2) != 0:
            raise CfbFormatError(
                f"directory entry sid={sid} has invalid Name Length "
                f"{name_len} (must be even, 2..64 bytes including the "
                f"UTF-16 NUL terminator)",
                location=f"directory entry sid={sid}.NameLength",
                sid=sid,
            )
        if name_len > len(name_raw):
            raise CfbFormatError(
                f"directory entry sid={sid} Name Length {name_len} exceeds "
                f"64-byte name buffer",
                location=f"directory entry sid={sid}.NameLength",
                sid=sid,
            )
        name_bytes = name_raw[:name_len]
        if name_bytes[-2:] != b"\x00\x00":
            raise CfbFormatError(
                f"directory entry sid={sid} name is not NUL-terminated in "
                f"UTF-16LE (last bytes {name_bytes[-2:].hex()})",
                location=f"directory entry sid={sid}.Name",
                sid=sid,
            )
        try:
            name = name_bytes[:-2].decode("utf-16-le", errors="strict")
        except UnicodeDecodeError as exc:
            raise CfbFormatError(
                f"directory entry sid={sid} has invalid UTF-16LE name: {exc}",
                location=f"directory entry sid={sid}.Name",
                sid=sid,
            ) from exc
        if "\x00" in name:
            raise CfbFormatError(
                f"directory entry sid={sid} name contains an embedded NUL",
                location=f"directory entry sid={sid}.Name",
                sid=sid,
            )
        if len(name) > 31:
            raise CfbFormatError(
                f"directory entry sid={sid} name has {len(name)} characters "
                f"(CFB limit is 31 plus NUL)",
                location=f"directory entry sid={sid}.Name",
                sid=sid,
            )

        if size_hi not in (0, 0xFFFFFFFF):
            raise CfbFormatError(
                f"directory entry sid={sid} ('{name}') has non-zero "
                f"Stream Size high dword 0x{size_hi:08X}; CFB v3 requires "
                f"it to be zero",
                location=f"directory entry sid={sid}.StreamSize",
                path=name,
                sid=sid,
            )
        size = size_lo

        return DirEntry(
            sid=sid, name=name, name_raw_len=name_len, etype=etype,
            color=color, left=left, right=right, child=child,
            clsid=clsid, flags=flags, ctime=ctime, mtime=mtime,
            start=start, size=size, size_high=size_hi,
        )

    # -- directory tree ------------------------------------------------------

    def _ptr_in_range(self, ptr: int, sid: int, field: str) -> None:
        if ptr == NOSTREAM:
            return
        if ptr >= len(self.entries):
            raise CfbFormatError(
                f"directory entry sid={sid} has {field}={ptr} which is "
                f"outside the directory ({len(self.entries)} entries)",
                location=f"directory entry sid={sid}.{field}",
                sid=sid,
            )

    def _build_tree(self) -> None:
        assert self.root is not None
        for e in self.entries:
            if e.etype in (STGTY_STORAGE, STGTY_STREAM, STGTY_ROOT):
                self._ptr_in_range(e.left, e.sid, "LeftSiblingID")
                self._ptr_in_range(e.right, e.sid, "RightSiblingID")
                self._ptr_in_range(e.child, e.sid, "ChildID")

        self.kids_by_sid = {}
        visited: set = set()

        # Iterative walk of every storage's child red-black tree.  The stack
        # carries (storage_sid, rb_root_sid, parent_path).
        stack: List[Tuple[int, int, Tuple[str, ...]]] = [
            (self.root.sid, self.root.child, ())
        ]
        while stack:
            parent_sid, rb_root, parent_path = stack.pop()
            children: List[DirEntry] = []
            rb_stack: List[int] = []
            cur = rb_root
            while cur != NOSTREAM or rb_stack:
                while cur != NOSTREAM:
                    if cur >= len(self.entries):
                        raise CfbFormatError(
                            f"directory tree of sid={parent_sid} references "
                            f"entry sid={cur} outside directory",
                            location="directory tree",
                        )
                    if cur in visited:
                        raise CfbFormatError(
                            f"directory tree cycle or duplicate reference at "
                            f"sid={cur} (entry "
                            f"{self.entries[cur].name!r}); directory records "
                            f"must form a tree",
                            location=f"directory entry sid={cur}",
                            sid=cur,
                        )
                    visited.add(cur)
                    e = self.entries[cur]
                    if e.etype == STGTY_EMPTY:
                        raise CfbFormatError(
                            f"directory tree references unallocated entry "
                            f"sid={cur} (type 0)",
                            location=f"directory entry sid={cur}",
                            sid=cur,
                        )
                    if e.etype == STGTY_ROOT and cur != 0:
                        raise CfbFormatError(
                            f"directory tree references a second Root Entry "
                            f"at sid={cur}",
                            location=f"directory entry sid={cur}",
                            sid=cur,
                        )
                    e.parent_sid = parent_sid
                    e.path = parent_path + (e.name,)
                    children.append(e)
                    rb_stack.append(cur)
                    cur = e.left
                cur = rb_stack.pop()
                e = self.entries[cur]
                if e.etype == STGTY_STORAGE:
                    stack.append((e.sid, e.child, e.path))
                cur = e.right

            # CFB names are case-insensitive within one storage.
            seen_lower: Dict[str, int] = {}
            for e in children:
                key = e.name.lower()
                if key in seen_lower:
                    raise CfbFormatError(
                        f"duplicate CFB name {e.name!r} and "
                        f"{self.entries[seen_lower[key]].name!r} inside "
                        f"storage path "
                        f"{'/'.join(parent_path) if parent_path else '<root>'}",
                        location="directory tree",
                        path="/".join(parent_path + (e.name,)),
                    )
                seen_lower[key] = e.sid
            self.kids_by_sid[parent_sid] = children

        self.reachable_sids = visited
        # Root itself is reachable as the tree root.
        self.reachable_sids.add(0)

    def resolve(self, segments: Sequence[str]) -> DirEntry:
        """Resolve an operator path (exact CFB segments, case-insensitive)."""
        if not isinstance(segments, (list, tuple)):
            raise TypeError("segments must be a sequence of name strings")
        if len(segments) == 0:
            raise PathSelectionError(
                "empty path: at least one stream name segment is required",
                requested="",
            )
        node = self.root
        assert node is not None
        walked: List[str] = []
        for seg in segments:
            if not isinstance(seg, str) or seg == "":
                raise PathSelectionError(
                    f"invalid empty path segment in {list(segments)!r}; "
                    "CFB path segments are non-empty directory entry names",
                    requested="/".join(segments),
                )
            walked.append(seg)
            kids = self.kids_by_sid.get(node.sid, [])
            matches = [k for k in kids if k.name.lower() == seg.lower()]
            if not matches:
                raise PathSelectionError(
                    f"CFB path not found: {'/'.join(segments)!r} "
                    f"(no child named {seg!r} under "
                    f"{('/'.join(walked[:-1])) or 'Root Entry'})",
                    requested="/".join(segments),
                    nearest=("/".join(walked[:-1]) or "<root>"),
                )
            node = matches[0]
        return node

    def enumerate_paths(self) -> List[Tuple[Tuple[str, ...], int, int]]:
        """Return ``(path_tuple, etype, size)`` for every tree-reachable entry."""
        out = []
        for sid in sorted(self.reachable_sids):
            e = self.entries[sid]
            if e.sid == 0 or e.path is None:
                continue
            out.append((e.path, e.etype, e.size))
        return out

    # -- MiniFAT / mini streams ---------------------------------------------

    def _parse_minifat_and_mini_chains(self) -> None:
        has_mini_streams = any(
            e.etype == STGTY_STREAM and e.size > 0
            and e.size < self.mini_cutoff
            for e in self.entries
        )

        minifat_sectors: List[int] = []
        if self.first_minifat_sector not in (FREESECT, ENDOFCHAIN):
            assert self.fat is not None
            mf_chain = self.walk_chain(
                self.first_minifat_sector, self.fat,
                kind="MiniFAT", owner="MiniFAT table",
            )
            minifat_sectors = list(mf_chain)
            self.claim_units(minifat_sectors, "MiniFAT table chain")
            mf = array.array("I")
            for sec in minifat_sectors:
                mf.extend(_u32_array_from_bytes(self.read_sector(sec)))
            self.minifat = mf
        elif self.num_minifat_sectors != 0:
            raise CfbFormatError(
                f"header says {self.num_minifat_sectors} MiniFAT sectors but "
                "first MiniFAT sector location is empty",
                location="header.sectMiniFatStart",
            )

        # Root entry owns the mini-stream container (its FAT chain).
        root = self.root
        assert root is not None
        if root.etype == STGTY_ROOT and root.size > 0:
            root.is_mini = False  # root itself is a normal FAT chain
            root.chain = self.walk_chain(
                root.start, self.fat,
                kind="root mini-stream container",
                owner="Root Entry (mini stream container)",
            )
            self.claim_units(list(root.chain),
                             "Root Entry (mini stream container)")
            need_root_sectors = (root.size + SECTOR_SIZE - 1) // SECTOR_SIZE
            if len(root.chain) < need_root_sectors:
                raise CfbFormatError(
                    f"Root Entry mini stream declares {root.size} bytes but "
                    f"its FAT chain provides only {len(root.chain)} sectors "
                    f"(need {need_root_sectors})",
                    location="Root Entry chain",
                    path="Root Entry",
                    sid=0,
                )
            self.nb_mini_sectors = (
                root.size + MINI_SECTOR_SIZE - 1
            ) // MINI_SECTOR_SIZE
        elif has_mini_streams:
            raise CfbFormatError(
                "file contains mini streams but the Root Entry mini-stream "
                "size is 0 / missing",
                location="Root Entry",
                path="Root Entry",
                sid=0,
            )

        if has_mini_streams:
            if self.minifat is None:
                raise CfbFormatError(
                    "file contains streams smaller than the cutoff but no "
                    "MiniFAT table is present",
                    location="header.sectMiniFatStart",
                )
            if len(self.minifat) < self.nb_mini_sectors:
                # The MiniFAT is stored in whole 512-byte sectors, so its
                # length is a multiple of 128 and normally >= nb_mini.
                raise CfbFormatError(
                    f"MiniFAT has {len(self.minifat)} entries but the mini "
                    f"stream requires {self.nb_mini_sectors} mini sectors",
                    location="MiniFAT table",
                )
            self.mini_owner_at = array.array(
                "I", [0]) * max(self.nb_mini_sectors, 1)

    # -- Full chain validation for every live stream ------------------------

    def _validate_all_stream_chains(self) -> None:
        assert self.fat is not None
        for e in self.entries:
            if e.etype != STGTY_STREAM:
                continue
            label = e.path_str if e.path is not None else (
                f"directory entry sid={e.sid} ({e.name!r}, not reachable "
                "from the directory tree)"
            )
            if e.size == 0:
                # Empty streams carry no allocation.  A canonical record uses
                # ENDOFCHAIN/FREE; a regular start in a zero-size record is
                # ignored for allocation purposes (olefile-compatible leniency).
                e.is_mini = False
                e.chain = array.array("I")
                continue

            if e.size < self.mini_cutoff:
                e.is_mini = True
                assert self.minifat is not None
                chain = self.walk_chain(
                    e.start, self.minifat,
                    kind="MiniFAT", owner=label,
                )
                e.mini_chain = chain
                need = (e.size + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
                if len(chain) < need:
                    raise CfbFormatError(
                        f"mini stream {label} declares {e.size} bytes "
                        f"(needs {need} 64-byte mini sectors) but its "
                        f"MiniFAT chain has {len(chain)} units",
                        location="MiniFAT chain",
                        path=e.path_str if e.path else None,
                        sid=e.sid,
                    )
                for ms in chain:
                    if ms >= self.nb_mini_sectors:
                        raise CfbFormatError(
                            f"mini stream {label} references mini sector "
                            f"{ms} outside the mini stream "
                            f"({self.nb_mini_sectors} mini sectors)",
                            location="MiniFAT chain",
                            path=e.path_str if e.path else None,
                            sid=e.sid,
                        )
                self.claim_units(list(chain), f"mini stream {label}", mini=True)
            else:
                e.is_mini = False
                chain = self.walk_chain(
                    e.start, self.fat,
                    kind="FAT", owner=label,
                )
                e.chain = chain
                need = (e.size + SECTOR_SIZE - 1) // SECTOR_SIZE
                if len(chain) < need:
                    raise CfbFormatError(
                        f"normal stream {label} declares {e.size} bytes "
                        f"(needs {need} 512-byte sectors) but its FAT chain "
                        f"has {len(chain)} sectors",
                        location="FAT chain",
                        path=e.path_str if e.path else None,
                        sid=e.sid,
                    )
                self.claim_units(list(chain), f"stream {label}")

    # -- reader factory ------------------------------------------------------

    def open_reader(self, entry: DirEntry) -> ChainReader:
        if entry.etype != STGTY_STREAM:
            raise CfbFormatError(
                f"entry {entry.path_str} is {entry.kind}, not a stream",
                location="resolve",
                path=entry.path_str,
            )
        return ChainReader(self, entry)


# Marker set built after constants are defined (kept as a module global so
# hot loops avoid constructing a set each call).
MARKER_SET = {FREESECT, ENDOFCHAIN, FATSECT, DIFSECT}
