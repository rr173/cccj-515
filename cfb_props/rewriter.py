"""Rebuild a CFB v3 file preserving every stream, replacing one stream's bytes.

Unlike the delivery builder (which emits a minimal file with approved streams
only), this rewriter keeps the *whole* directory tree: every storage and stream
record of the source survives with its name, CLSID, flags and timestamps.
Only the bytes (and hence the placement) of one stream change -- in this
package, always ``\\x05DocumentSummaryInformation``.

The layout is produced from scratch with canonical FAT/MiniFAT markers, so a
stream that grows across the 4096-byte mini/normal boundary is handled
naturally: the new file simply classifies it by its new size.
"""

from __future__ import annotations

import array
import os
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from cfb_delivery.strict_cfb import (
    DIRENTRY_STRUCT,
    DIFAT_HEADER_ENTRIES,
    DIFAT_SECTOR_FAT_ENTRIES,
    ENDOFCHAIN,
    FATSECT,
    FAT_ENTRIES_PER_SECTOR,
    FREESECT,
    HEADER_SIZE,
    MINI_SECTOR_SIZE,
    MINI_CUTOFF,
    NOSTREAM,
    SECTOR_SIZE,
    DIFSECT,
    STGTY_ROOT,
    STGTY_STORAGE,
    STGTY_STREAM,
    DirEntry,
    StrictCfb,
    _le_u32_array_bytes,
)

from .errors import CfbRewriteError


# ---------------------------------------------------------------------------
# Output directory model (keeps source metadata)
# ---------------------------------------------------------------------------


@dataclass
class OutRecord:
    sid: int
    name: str
    etype: int
    clsid: bytes
    flags: int
    ctime: int
    mtime: int
    # Rebuilt tree links.
    left: int = NOSTREAM
    right: int = NOSTREAM
    child: int = NOSTREAM
    color: int = 1
    # Stream payload (only for stream records).
    data: Optional[bytes] = None
    # Filled during layout: (start unit, size, mode).
    start: int = 0
    size: int = 0
    mode: str = "storage"  # root|storage|normal|mini|empty


class _RBTree:
    """Classic red-black insertion over sids with a fixed key function."""

    def __init__(self) -> None:
        self.root = NOSTREAM
        self.parent: Dict[int, int] = {}
        self.left: Dict[int, int] = {}
        self.right: Dict[int, int] = {}
        self.color: Dict[int, int] = {}

    @staticmethod
    def _key(name: str) -> Tuple[int, str]:
        return (len(name.encode("utf-16-le")), name)

    def _is_red(self, sid: int) -> bool:
        return sid != NOSTREAM and self.color.get(sid, 1) == 0

    def insert(self, sid: int, nodes: Dict[int, OutRecord]) -> None:
        self.left[sid] = NOSTREAM
        self.right[sid] = NOSTREAM
        self.color[sid] = 0
        y = NOSTREAM
        x = self.root
        key = self._key(nodes[sid].name)
        while x != NOSTREAM:
            y = x
            if key < self._key(nodes[x].name):
                x = self.left[x]
            else:
                x = self.right[x]
        self.parent[sid] = y
        if y == NOSTREAM:
            self.root = sid
        elif key < self._key(nodes[y].name):
            self.left[y] = sid
        else:
            self.right[y] = sid

        z = sid
        while (
            self.parent.get(z, NOSTREAM) != NOSTREAM
            and self._is_red(self.parent[z])
        ):
            p = self.parent[z]
            gp = self.parent.get(p, NOSTREAM)
            if gp == NOSTREAM:
                break
            if p == self.left[gp]:
                uncle = self.right[gp]
                if self._is_red(uncle):
                    self.color[p] = 1
                    self.color[uncle] = 1
                    self.color[gp] = 0
                    z = gp
                else:
                    if z == self.right[p]:
                        z = p
                        self._rotate_left(z, nodes)
                        p = self.parent[z]
                        gp = self.parent.get(p, NOSTREAM)
                    self.color[p] = 1
                    self.color[gp] = 0
                    self._rotate_right(gp, nodes)
            else:
                uncle = self.left[gp]
                if self._is_red(uncle):
                    self.color[p] = 1
                    self.color[uncle] = 1
                    self.color[gp] = 0
                    z = gp
                else:
                    if z == self.left[p]:
                        z = p
                        self._rotate_right(z, nodes)
                        p = self.parent[z]
                        gp = self.parent.get(p, NOSTREAM)
                    self.color[p] = 1
                    self.color[gp] = 0
                    self._rotate_left(gp, nodes)
        self.color[self.root] = 1

    def _rotate_left(self, x: int, nodes: Dict[int, OutRecord]) -> None:
        y = self.right[x]
        self.right[x] = self.left[y]
        if self.left[y] != NOSTREAM:
            self.parent[self.left[y]] = x
        self.parent[y] = self.parent[x]
        if self.parent[x] == NOSTREAM:
            self.root = y
        elif self.left[self.parent[x]] == x:
            self.left[self.parent[x]] = y
        else:
            self.right[self.parent[x]] = y
        self.left[y] = x
        self.parent[x] = y

    def _rotate_right(self, x: int, nodes: Dict[int, OutRecord]) -> None:
        y = self.left[x]
        self.left[x] = self.right[y]
        if self.right[y] != NOSTREAM:
            self.parent[self.right[y]] = x
        self.parent[y] = self.parent[x]
        if self.parent[x] == NOSTREAM:
            self.root = y
        elif self.right[self.parent[x]] == x:
            self.right[self.parent[x]] = y
        else:
            self.left[self.parent[x]] = y
        self.right[y] = x
        self.parent[x] = y

    def apply(self, nodes: Dict[int, OutRecord]) -> int:
        for sid in self.color:
            nodes[sid].left = self.left.get(sid, NOSTREAM)
            nodes[sid].right = self.right.get(sid, NOSTREAM)
            nodes[sid].color = self.color[sid]
        return self.root


def _build_output_records(
    cfb: StrictCfb,
    payloads: Dict[Tuple[str, ...], bytes],
) -> List[OutRecord]:
    """Mirror the validated source tree, substituting the edited stream bytes."""
    records: List[OutRecord] = []
    by_sid: Dict[int, OutRecord] = {}
    children: Dict[int, List[DirEntry]] = {}

    for e in cfb.entries:
        if e.etype not in (STGTY_ROOT, STGTY_STORAGE, STGTY_STREAM):
            continue
        if e.path is None and e.etype != STGTY_ROOT:
            # StrictCfb already rejects unreachable non-empty records for the
            # tree it builds; defensive guard nonetheless.
            raise CfbRewriteError(
                f"source directory sid {e.sid} is not reachable from the "
                "directory tree; cannot rewrite safely"
            )
        mode = "storage"
        data: Optional[bytes] = None
        if e.etype == STGTY_ROOT:
            mode = "root"
        elif e.etype == STGTY_STREAM:
            if e.path in payloads:
                data = payloads[e.path]
            else:
                data = b"".join(
                    cfb.open_reader(e).iter_chunks(1 << 20)
                )
                if len(data) != e.size:
                    raise CfbRewriteError(
                        f"internal: read {len(data)} bytes from stream "
                        f"{e.path_str!r}, expected {e.size}"
                    )
            mode = "empty" if len(data) == 0 else (
                "mini" if len(data) < MINI_CUTOFF else "normal"
            )
        rec = OutRecord(
            sid=e.sid,
            name=e.name,
            etype=e.etype,
            clsid=e.clsid,
            flags=e.flags,
            ctime=e.ctime,
            mtime=e.mtime,
            data=data,
            size=len(data) if data is not None else 0,
            mode=mode,
        )
        records.append(rec)
        by_sid[e.sid] = rec

    # Reproduce the parent/child grouping from the validated source tree.
    for e in cfb.entries:
        if e.etype not in (STGTY_ROOT, STGTY_STORAGE):
            continue
        kids = cfb.kids_by_sid.get(e.sid, [])
        children[e.sid] = kids

    # Re-number sids: keep source order but compact, root must stay sid 0.
    records.sort(key=lambda r: r.sid)
    old_to_new: Dict[int, int] = {}
    for new_sid, rec in enumerate(records):
        old_to_new[rec.sid] = new_sid
        rec.sid = new_sid
    by_sid = {rec.sid: rec for rec in records}

    # Build per-parent red-black trees.
    for parent_sid_old, kids in children.items():
        parent_new = old_to_new[parent_sid_old]
        if not kids:
            by_sid[parent_new].child = NOSTREAM
            continue
        tree = _RBTree()
        for kid in kids:
            tree.insert(old_to_new[kid.sid], by_sid)
        by_sid[parent_new].child = tree.apply(by_sid)

    return records


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------


@dataclass
class _Layout:
    fat_sectors: int
    difat_sectors: int
    difat_first: int
    dir_first: int
    dir_sectors: int
    minifat_first: int
    minifat_sectors: int
    mini_container_first: int
    mini_container_sectors: int
    mini_total_units: int
    normal_first: int
    total_sectors: int
    fat: array.array
    placement: Dict[int, Tuple[int, int, str]]
    minifat: array.array


def _plan_layout(records: List[OutRecord]) -> _Layout:
    n_dir = len(records)
    dir_sectors = (n_dir + 3) // 4

    mini = [r for r in records if r.mode == "mini"]
    normal = [r for r in records if r.mode == "normal"]

    mini_units = 0
    for r in mini:
        units = (r.size + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        mini_units += units
    minifat_sectors = (
        (mini_units + FAT_ENTRIES_PER_SECTOR - 1) // FAT_ENTRIES_PER_SECTOR
        if mini_units else 0
    )
    mini_container_sectors = (
        (mini_units * MINI_SECTOR_SIZE + SECTOR_SIZE - 1) // SECTOR_SIZE
        if mini_units else 0
    )
    normal_sector_sum = sum(
        (r.size + SECTOR_SIZE - 1) // SECTOR_SIZE for r in normal
    )
    other = (
        dir_sectors + minifat_sectors
        + mini_container_sectors + normal_sector_sum
    )

    f = max(1, (other + 126) // 127)
    d = (max(0, f - DIFAT_HEADER_ENTRIES) + DIFAT_SECTOR_FAT_ENTRIES - 1) \
        // DIFAT_SECTOR_FAT_ENTRIES
    for _ in range(12):
        f2 = max(1, (other + d + 126) // 127)
        d2 = (
            max(0, f2 - DIFAT_HEADER_ENTRIES)
            + DIFAT_SECTOR_FAT_ENTRIES - 1
        ) // DIFAT_SECTOR_FAT_ENTRIES
        if (f2, d2) == (f, d):
            break
        f, d = f2, d2

    difat_first = f
    dir_first = f + d
    minifat_first = dir_first + dir_sectors
    mini_container_first = minifat_first + minifat_sectors
    normal_first = mini_container_first + mini_container_sectors
    total_sectors = normal_first + normal_sector_sum

    fat = array.array("I", [FREESECT]) * (f * FAT_ENTRIES_PER_SECTOR)

    def mark_chain(start: int, count: int) -> None:
        for i in range(count):
            fat[start + i] = (
                start + i + 1 if i < count - 1 else ENDOFCHAIN
            )

    for i in range(f):
        fat[i] = FATSECT
    for j in range(d):
        fat[f + j] = DIFSECT
    mark_chain(dir_first, dir_sectors)
    if minifat_sectors:
        mark_chain(minifat_first, minifat_sectors)
    if mini_container_sectors:
        mark_chain(mini_container_first, mini_container_sectors)

    placement: Dict[int, Tuple[int, int, str]] = {}
    minifat = array.array(
        "I", [FREESECT] * (minifat_sectors * FAT_ENTRIES_PER_SECTOR)
    )

    cursor_unit = 0
    for r in mini:
        k = (r.size + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        r.start = cursor_unit
        placement[r.sid] = (cursor_unit, r.size, "mini")
        for i in range(k):
            minifat[cursor_unit + i] = (
                cursor_unit + i + 1 if i < k - 1 else ENDOFCHAIN
            )
        cursor_unit += k

    cursor_sec = normal_first
    for r in normal:
        k = (r.size + SECTOR_SIZE - 1) // SECTOR_SIZE
        r.start = cursor_sec
        placement[r.sid] = (cursor_sec, r.size, "normal")
        mark_chain(cursor_sec, k)
        cursor_sec += k

    for r in records:
        if r.mode == "empty":
            placement[r.sid] = (ENDOFCHAIN, 0, "empty")
            r.start = ENDOFCHAIN

    root = records[0]
    if mini_container_sectors:
        placement[0] = (
            mini_container_first,
            mini_units * MINI_SECTOR_SIZE,
            "root-mini",
        )
        root.start = mini_container_first
        root.size = mini_units * MINI_SECTOR_SIZE
        root.mode = "root"
    else:
        placement[0] = (ENDOFCHAIN, 0, "root")
        root.start = ENDOFCHAIN
        root.size = 0

    return _Layout(
        fat_sectors=f,
        difat_sectors=d,
        difat_first=difat_first if d else NOSTREAM,
        dir_first=dir_first,
        dir_sectors=dir_sectors,
        minifat_first=minifat_first if minifat_sectors else NOSTREAM,
        minifat_sectors=minifat_sectors,
        mini_container_first=(
            mini_container_first if mini_container_sectors else NOSTREAM
        ),
        mini_container_sectors=mini_container_sectors,
        mini_total_units=mini_units,
        normal_first=normal_first,
        total_sectors=total_sectors,
        fat=fat,
        placement=placement,
        minifat=minifat,
    )


def _build_header(lay: _Layout) -> bytes:
    header = bytearray(HEADER_SIZE)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into(
        "<HHHHHH", header, 24,
        0x003E, 3, 0xFFFE, 9, 6, 0,
    )
    struct.pack_into(
        "<LLLLLLLLLL", header, 36,
        0,
        0,
        lay.fat_sectors,
        lay.dir_first,
        0,
        MINI_CUTOFF,
        lay.minifat_first,
        lay.minifat_sectors,
        lay.difat_first if lay.difat_sectors else FREESECT,
        lay.difat_sectors,
    )
    difat = struct.pack(
        "<%dI" % DIFAT_HEADER_ENTRIES,
        *(
            i if i < lay.fat_sectors else FREESECT
            for i in range(DIFAT_HEADER_ENTRIES)
        ),
    )
    header[76:76 + len(difat)] = difat
    return bytes(header)


def _build_difat(lay: _Layout) -> bytes:
    if lay.difat_sectors == 0:
        return b""
    out = bytearray()
    for j in range(lay.difat_sectors):
        sector = array.array("I", [FREESECT]) * FAT_ENTRIES_PER_SECTOR
        for k in range(DIFAT_SECTOR_FAT_ENTRIES):
            fat_index = DIFAT_HEADER_ENTRIES + 127 * j + k
            if fat_index < lay.fat_sectors:
                sector[k] = fat_index
        sector[DIFAT_SECTOR_FAT_ENTRIES] = (
            lay.difat_first + j + 1
            if j < lay.difat_sectors - 1 else ENDOFCHAIN
        )
        out += _le_u32_array_bytes(sector)
    return bytes(out)


def _build_directory(records: List[OutRecord], lay: _Layout) -> bytes:
    out = bytearray()
    for r in records:
        name_utf16 = r.name.encode("utf-16-le")
        name_buf = name_utf16 + b"\x00\x00"
        if len(name_buf) > 64:
            raise CfbRewriteError(
                f"directory name {r.name!r} exceeds the CFB 31-character limit"
            )
        name_field = name_buf + b"\x00" * (64 - len(name_buf))
        if r.etype == STGTY_STORAGE:
            start, size = 0, 0
        else:
            start, size, _mode = lay.placement[r.sid]
        record = DIRENTRY_STRUCT.pack(
            name_field,
            len(name_buf),
            r.etype,
            r.color & 0xFF,
            r.left,
            r.right,
            r.child,
            r.clsid,
            r.flags,
            r.ctime,
            r.mtime,
            start & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            (size >> 32) & 0xFFFFFFFF,
        )
        out += record
    total_slots = lay.dir_sectors * 4
    if total_slots > len(records):
        out += b"\x00" * (128 * (total_slots - len(records)))
    return bytes(out)


def rewrite_cfb(
    cfb: StrictCfb,
    payloads: Dict[Tuple[str, ...], bytes],
    tmp_path: str,
) -> int:
    """Write the rebuilt CFB to *tmp_path*; return the resulting file size."""
    if 0 in payloads or any(len(path) == 0 for path in payloads):
        raise CfbRewriteError("internal: only named streams can be replaced")

    records = _build_output_records(cfb, payloads)
    if records[0].etype != STGTY_ROOT or records[0].sid != 0:
        raise CfbRewriteError("internal: rebuilt tree lost its Root Entry")
    lay = _plan_layout(records)

    header = _build_header(lay)
    difat = _build_difat(lay)
    directory = _build_directory(records, lay)
    minifat_bytes = _le_u32_array_bytes(lay.minifat)

    try:
        with open(tmp_path, "wb", buffering=1 << 20) as out:
            # Every region is positioned by its absolute sector offset; using
            # sequential writes would leave the file position behind the
            # target whenever a later region seeks forward.
            out.seek(0)
            out.write(header)
            out.seek((1) * SECTOR_SIZE)
            out.write(_le_u32_array_bytes(lay.fat))
            if lay.difat_sectors:
                out.seek((lay.difat_first + 1) * SECTOR_SIZE)
                out.write(difat)
            out.seek((lay.dir_first + 1) * SECTOR_SIZE)
            out.write(directory)
            if lay.minifat_sectors:
                out.seek((lay.minifat_first + 1) * SECTOR_SIZE)
                out.write(minifat_bytes)

            # Mini-stream container: zero fill, then overlay mini streams.
            if lay.mini_container_sectors:
                container_len = (
                    lay.mini_container_sectors * SECTOR_SIZE
                )
                out.seek(
                    (lay.mini_container_first + 1) * SECTOR_SIZE
                )
                out.write(b"\x00" * container_len)
                for r in records:
                    if r.mode != "mini":
                        continue
                    out.seek(
                        (lay.mini_container_first + 1) * SECTOR_SIZE
                        + r.start * MINI_SECTOR_SIZE
                    )
                    out.write(r.data)
                    pad = (-r.size) % MINI_SECTOR_SIZE
                    if pad:
                        out.write(b"\x00" * pad)

            # Normal streams.
            for r in records:
                if r.mode != "normal":
                    continue
                out.seek((r.start + 1) * SECTOR_SIZE)
                out.write(r.data)
                pad = (-r.size) % SECTOR_SIZE
                if pad:
                    out.write(b"\x00" * pad)

            # Canonical end-of-file exactly one sector past the last one.
            out.seek(HEADER_SIZE + lay.total_sectors * SECTOR_SIZE)
            out.flush()
            os.fsync(out.fileno())
            size = out.tell()
    except OSError as exc:
        raise CfbRewriteError(
            f"failed writing rewritten CFB {tmp_path!r}: {exc}"
        ) from exc

    expected = HEADER_SIZE + lay.total_sectors * SECTOR_SIZE
    if size != expected:
        raise CfbRewriteError(
            f"internal layout error: wrote {size} bytes, expected {expected}"
        )
    return size
