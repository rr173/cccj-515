"""Build a minimal, clean CFB v3 file containing only approved streams.

The output is constructed from scratch:

* exactly one Root Entry, the ancestor storages of the approved paths and the
  approved stream records (red-black trees built according to the CFB pointer
  model);
* a fresh FAT/DIFAT/MiniFAT with canonical markers and FREE padding;
* approved payload bytes copied through the validated source chains in bounded
  chunks -- never whole-stream reads;
* all unused sector / entry / padding bytes are zero or the canonical
  0xFFFFFFFF FREE marker, so no source free space, stream slack or abandoned
  directory record can reach the recipient.

The destination is a caller-provided temporary path in the recipient's
directory; the caller verifies and atomically renames it.
"""

from __future__ import annotations

import array
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .errors import OutputError
from .strict_cfb import (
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
    StrictCfb,
    DirEntry,
    _le_u32_array_bytes,
)

COPY_CHUNK = 1 << 20  # 1 MiB copy buffer; RSS stays flat for the 256 MiB stream
ZERO_BLOCK = b"\x00" * (1 << 20)


@dataclass
class OutNode:
    """A directory record in the output tree."""

    name: str
    etype: int
    src: Optional[DirEntry] = None
    children: Dict[str, "OutNode"] = field(default_factory=dict)
    sid: int = -1
    # red-black links (as stored in the directory entry)
    left: int = NOSTREAM
    right: int = NOSTREAM
    child: int = NOSTREAM
    color: int = 1  # CFB color flag: 0 = red, 1 = black
    # data placement
    start: int = 0
    size: int = 0
    mode: str = "storage"  # storage | normal | mini | empty | root


@dataclass
class BuiltEntry:
    segments: Tuple[str, ...]
    name: str
    size: int
    mode: str
    sid: int
    start_unit: int


@dataclass
class BuildResult:
    tmp_path: str
    entries: List[BuiltEntry]
    total_payload_bytes: int
    file_size: int


# ---------------------------------------------------------------------------
# Red-black tree construction (all sibling sets become valid RB trees)
# ---------------------------------------------------------------------------

class _RBTree:
    """Minimal iterative-safe classic red-black insertion over integer sids."""

    def __init__(self, key_of) -> None:
        self.key_of = key_of
        self.root = NOSTREAM
        self.parent: Dict[int, int] = {}
        self.left: Dict[int, int] = {}
        self.right: Dict[int, int] = {}
        self.color: Dict[int, int] = {}  # 0 red, 1 black
        self.members: set = set()        # sids belonging to this child tree

    def _is_red(self, sid: int) -> bool:
        return sid != NOSTREAM and self.color.get(sid, 1) == 0

    def _rotate_left(self, x: int, nodes: Dict[int, OutNode]) -> None:
        y = self.right[x]
        self.right[x] = self.left[y]
        if self.left[y] != NOSTREAM:
            self.parent[self.left[y]] = x
        self.parent[y] = self.parent[x]
        px = self.parent[x]
        if px == NOSTREAM:
            self.root = y
        elif self.left[px] == x:
            self.left[px] = y
        else:
            self.right[px] = y
        self.left[y] = x
        self.parent[x] = y
        nodes[x].right = self.right[x]
        nodes[y].left = self.left[y]

    def _rotate_right(self, x: int, nodes: Dict[int, OutNode]) -> None:
        y = self.left[x]
        self.left[x] = self.right[y]
        if self.right[y] != NOSTREAM:
            self.parent[self.right[y]] = x
        self.parent[y] = self.parent[x]
        px = self.parent[x]
        if px == NOSTREAM:
            self.root = y
        elif self.right[px] == x:
            self.right[px] = y
        else:
            self.left[px] = y
        self.right[y] = x
        self.parent[x] = y
        nodes[x].left = self.left[x]
        nodes[y].right = self.right[y]

    def insert(self, sid: int, nodes: Dict[int, OutNode]) -> None:
        self.members.add(sid)
        self.left[sid] = NOSTREAM
        self.right[sid] = NOSTREAM
        self.color[sid] = 0  # new nodes are red
        y = NOSTREAM
        x = self.root
        key = self.key_of(sid)
        while x != NOSTREAM:
            y = x
            if key < self.key_of(x):
                x = self.left[x]
            else:
                x = self.right[x]
        self.parent[sid] = y
        if y == NOSTREAM:
            self.root = sid
        elif key < self.key_of(y):
            self.left[y] = sid
        else:
            self.right[y] = sid
        nodes[sid].left = NOSTREAM
        nodes[sid].right = NOSTREAM

        z = sid
        while self.parent.get(z, NOSTREAM) != NOSTREAM and self._is_red(
            self.parent[z]
        ):
            p = self.parent[z]
            gp = self.parent.get(p, NOSTREAM)
            if gp == NOSTREAM:
                break
            if p == self.left[gp]:
                y_uncle = self.right[gp]
                if self._is_red(y_uncle):
                    self.color[p] = 1
                    self.color[y_uncle] = 1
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
                y_uncle = self.left[gp]
                if self._is_red(y_uncle):
                    self.color[p] = 1
                    self.color[y_uncle] = 1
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
        nodes[self.root].color = 1

    def apply(self, nodes: Dict[int, OutNode]) -> int:
        """Write links/colors back only for this tree's member records.

        Each storage builds its own child RB tree; writing the whole global
        SID map here would let one tree clobber links owned by another.
        Returns the root sid.
        """
        for sid in self.members:
            n = nodes[sid]
            n.left = self.left.get(sid, NOSTREAM)
            n.right = self.right.get(sid, NOSTREAM)
            n.color = self.color.get(sid, 1)
        return self.root


# ---------------------------------------------------------------------------
# Output tree planning
# ---------------------------------------------------------------------------

def _name_key(name: str) -> Tuple[int, str]:
    # Deterministic total order; Python code-point order matches olefile's
    # own post-load sort of directory kids.
    return (len(name.encode("utf-16-le")), name)


def build_output_tree(
    selected: Sequence[DirEntry],
) -> Tuple[OutNode, Dict[int, OutNode], List[OutNode]]:
    """Create the in-memory output tree from resolved source entries."""
    root = OutNode(name="Root Entry", etype=STGTY_ROOT, mode="root")
    root.sid = 0
    nodes_by_sid: Dict[int, OutNode] = {0: root}
    all_nodes: List[OutNode] = [root]
    next_sid = 1

    def get_or_create_storage(parent: OutNode, name: str) -> OutNode:
        nonlocal next_sid
        key = name.lower()
        existing = parent.children.get(key)
        if existing is not None:
            return existing
        node = OutNode(name=name, etype=STGTY_STORAGE, mode="storage")
        node.sid = next_sid
        next_sid += 1
        nodes_by_sid[node.sid] = node
        all_nodes.append(node)
        parent.children[key] = node
        return node

    for entry in selected:
        if entry.etype != STGTY_STREAM or entry.path is None:
            raise OutputError(
                f"internal: selected entry {entry!r} is not a resolved stream"
            )
        segments = entry.path
        parent = root
        for seg in segments[:-1]:
            parent = get_or_create_storage(parent, seg)
        leaf_name = segments[-1]
        leaf = OutNode(
            name=leaf_name, etype=STGTY_STREAM, src=entry,
            size=entry.size,
            mode=("empty" if entry.size == 0
                  else ("mini" if entry.is_mini else "normal")),
        )
        leaf.sid = next_sid
        next_sid += 1
        nodes_by_sid[leaf.sid] = leaf
        all_nodes.append(leaf)
        # Same-case siblings cannot occur because the source validator rejects
        # case-insensitive duplicate names; the dict key is lower-cased.
        parent.children[leaf_name.lower()] = leaf

    # Assign RB links for every storage-like node (root + storages).
    for node in all_nodes:
        if node.etype not in (STGTY_ROOT, STGTY_STORAGE):
            continue
        kids = sorted(node.children.values(), key=lambda n: _name_key(n.name))
        if not kids:
            node.child = NOSTREAM
            continue
        tree = _RBTree(key_of=lambda sid, _nodes=nodes_by_sid: _name_key(
            _nodes[sid].name
        ))
        for kid in kids:
            tree.insert(kid.sid, nodes_by_sid)
        node.child = tree.apply(nodes_by_sid)

    return root, nodes_by_sid, all_nodes


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

@dataclass
class Layout:
    n_dir_entries: int
    dir_sectors: int
    fat_sectors: int
    difat_sectors: int
    difat_first: int
    dir_first: int
    minifat_sectors: int = 0
    minifat_first: int = NOSTREAM
    mini_container_sectors: int = 0
    mini_container_first: int = NOSTREAM
    mini_total_units: int = 0
    normal_first: int = 0
    total_sectors: int = 0
    fat: Optional[array.array] = None
    planned: List[BuiltEntry] = field(default_factory=list)
    # sid -> (start, size, mode)
    placement: Dict[int, Tuple[int, int, str]] = field(default_factory=dict)
    # mini sector index -> MiniFAT next-pointer value
    mini_fat_patches: Dict[int, int] = field(default_factory=dict)


def _plan_layout(all_nodes: List[OutNode]) -> Layout:
    n_dir_entries = len(all_nodes)
    dir_sectors = (n_dir_entries + 3) // 4

    mini_nodes = [n for n in all_nodes if n.mode == "mini"]
    normal_nodes = [n for n in all_nodes if n.mode == "normal"]

    mini_units = 0
    for n in mini_nodes:
        n.start = mini_units
        n_units = (n.size + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        mini_units += n_units
        n_nunits = n_units  # stored temporarily on node via placement below
    mini_fat_sectors = (
        (mini_units + FAT_ENTRIES_PER_SECTOR - 1) // FAT_ENTRIES_PER_SECTOR
        if mini_units else 0
    )
    mini_container_sectors = (
        (mini_units * MINI_SECTOR_SIZE + SECTOR_SIZE - 1) // SECTOR_SIZE
        if mini_units else 0
    )
    # mini_units*64 is a multiple of 64; ceil(/512) == ceil(mini_units/8).

    normal_sector_sum = sum(
        (n.size + SECTOR_SIZE - 1) // SECTOR_SIZE for n in normal_nodes
    )

    other_base = (
        dir_sectors
        + mini_fat_sectors
        + mini_container_sectors
        + normal_sector_sum
    )

    # Fixed point for FAT sector count F and DIFAT sector count D:
    #   T = F + D + Other <= 128*F  ->  F >= ceil((Other+D)/127)
    #   D = ceil(max(0, F-109) / 127)
    f = max(1, (other_base + 126) // 127)
    d = (max(0, f - DIFAT_HEADER_ENTRIES) + DIFAT_SECTOR_FAT_ENTRIES - 1) \
        // DIFAT_SECTOR_FAT_ENTRIES
    for _ in range(10):
        f2 = max(1, (other_base + d + 126) // 127)
        d2 = (max(0, f2 - DIFAT_HEADER_ENTRIES)
              + DIFAT_SECTOR_FAT_ENTRIES - 1) // DIFAT_SECTOR_FAT_ENTRIES
        if (f2, d2) == (f, d):
            break
        f, d = f2, d2

    difat_first = f
    dir_first = f + d
    minifat_first = dir_first + dir_sectors
    mini_container_first = minifat_first + mini_fat_sectors
    normal_first = mini_container_first + mini_container_sectors
    total_sectors = normal_first + normal_sector_sum

    lay = Layout(
        n_dir_entries=n_dir_entries,
        dir_sectors=dir_sectors,
        fat_sectors=f,
        difat_sectors=d,
        difat_first=difat_first if d else NOSTREAM,
        dir_first=dir_first,
        minifat_sectors=mini_fat_sectors,
        minifat_first=minifat_first if mini_fat_sectors else NOSTREAM,
        mini_container_sectors=mini_container_sectors,
        mini_container_first=(
            mini_container_first if mini_container_sectors else NOSTREAM
        ),
        mini_total_units=mini_units,
        normal_first=normal_first,
        total_sectors=total_sectors,
    )

    # Build the FAT array (one u32 per FAT slot; 128 per FAT sector).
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
    if mini_fat_sectors:
        mark_chain(minifat_first, mini_fat_sectors)
    if mini_container_sectors:
        mark_chain(mini_container_first, mini_container_sectors)

    # Place mini streams (contiguous 64-byte unit ranges).
    cursor = 0
    planned: List[BuiltEntry] = []
    for n in mini_nodes:
        k = (n.size + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        n.start = cursor
        lay.placement[n.sid] = (cursor, n.size, "mini")
        planned.append(BuiltEntry(
            segments=n.src.path, name=n.name, size=n.size, mode="mini",
            sid=n.sid, start_unit=cursor,
        ))
        # MiniFAT chain entries for this contiguous run.
        for i in range(k):
            mf_index = cursor + i
            lay.mini_fat_patches[mf_index] = (
                cursor + i + 1 if i < k - 1 else ENDOFCHAIN
            )
        cursor += k

    # Place normal streams (contiguous 512-byte sector ranges).
    cursor = normal_first
    for n in normal_nodes:
        k = (n.size + SECTOR_SIZE - 1) // SECTOR_SIZE
        n.start = cursor
        lay.placement[n.sid] = (cursor, n.size, "normal")
        mark_chain(cursor, k)
        planned.append(BuiltEntry(
            segments=n.src.path, name=n.name, size=n.size, mode="normal",
            sid=n.sid, start_unit=cursor,
        ))
        cursor += k

    # Empty streams.
    for n in all_nodes:
        if n.mode == "empty":
            lay.placement[n.sid] = (ENDOFCHAIN, 0, "empty")
            planned.append(BuiltEntry(
                segments=n.src.path, name=n.name, size=0, mode="empty",
                sid=n.sid, start_unit=ENDOFCHAIN,
            ))

    # Root placement.
    root_node = all_nodes[0]
    if mini_container_sectors:
        lay.placement[0] = (mini_container_first, mini_units * MINI_SECTOR_SIZE,
                            "root-mini")
        root_node.start = mini_container_first
        root_node.size = mini_units * MINI_SECTOR_SIZE
    else:
        lay.placement[0] = (ENDOFCHAIN, 0, "root")
        root_node.start = ENDOFCHAIN
        root_node.size = 0

    lay.fat = fat
    lay.planned = planned
    return lay


def _build_minifat_bytes(lay: Layout) -> bytes:
    if lay.mini_total_units == 0:
        return b""
    total_entries = lay.minifat_sectors * FAT_ENTRIES_PER_SECTOR
    mf = array.array("I", [FREESECT]) * total_entries
    for idx, value in lay.mini_fat_patches.items():
        mf[idx] = value
    return _le_u32_array_bytes(mf)


def _build_difat_bytes(lay: Layout) -> bytes:
    if lay.difat_sectors == 0:
        return b""
    out = bytearray()
    for j in range(lay.difat_sectors):
        sector = array.array("I", [FREESECT]) * FAT_ENTRIES_PER_SECTOR
        for k in range(DIFAT_SECTOR_FAT_ENTRIES):
            fat_index = DIFAT_HEADER_ENTRIES + 127 * j + k
            if fat_index < lay.fat_sectors:
                sector[k] = fat_index  # FAT sector i is physically sector i
        sector[DIFAT_SECTOR_FAT_ENTRIES] = (
            lay.difat_first + j + 1
            if j < lay.difat_sectors - 1 else ENDOFCHAIN
        )
        out += _le_u32_array_bytes(sector)
    return bytes(out)


def _build_header(lay: Layout) -> bytes:
    header = bytearray(HEADER_SIZE)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    # clsid at 8..24 stays zero
    struct.pack_into("<HHHHHH", header, 24,
                     0x003E,   # minor version
                     3,        # major/dll version (v3 -> 512B sectors)
                     0xFFFE,   # byte order
                     9,        # sector shift
                     6,        # mini sector shift
                     0)        # reserved u16
    struct.pack_into("<LLLLLLLLLL", header, 36,
                     0,                                  # reserved
                     0,                                  # csectDir (v3)
                     lay.fat_sectors,                    # csectFat
                     lay.dir_first,                      # sectDirStart
                     0,                                  # transaction sig
                     MINI_CUTOFF,                        # mini cutoff
                     lay.minifat_first,                  # sectMiniFatStart
                     lay.minifat_sectors,                 # csectMiniFat
                     lay.difat_first if lay.difat_sectors else FREESECT,
                     lay.difat_sectors)                   # csectDif
    difat = struct.pack(
        "<%dI" % DIFAT_HEADER_ENTRIES,
        *(i if i < lay.fat_sectors else FREESECT
          for i in range(DIFAT_HEADER_ENTRIES)),
    )
    header[76:76 + len(difat)] = difat
    return bytes(header)


def _build_directory_bytes(all_nodes: List[OutNode],
                          lay: Layout) -> bytes:
    out = bytearray()
    for n in all_nodes:
        name_utf16 = n.name.encode("utf-16-le")
        name_buf = name_utf16 + b"\x00\x00"
        if len(name_buf) > 64:
            raise OutputError(
                f"output name {n.name!r} exceeds CFB 31-character limit"
            )
        name_field = name_buf + b"\x00" * (64 - len(name_buf))
        name_len = len(name_buf)
        if n.etype == STGTY_STORAGE:
            # Storage records carry no stream location; spec expects 0.
            start, size = 0, 0
        elif n.etype == STGTY_ROOT:
            start, size, _mode = lay.placement[0]
        else:
            start, size, _mode = lay.placement[n.sid]
        record = DIRENTRY_STRUCT.pack(
            name_field,
            name_len,
            n.etype,
            n.color & 0xFF,
            n.left,
            n.right,
            n.child,
            b"\x00" * 16,   # CLSID
            0,              # user flags
            0,              # creation time
            0,              # modification time
            start & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            (size >> 32) & 0xFFFFFFFF,
        )
        assert len(record) == 128
        out += record
    # Pad the final directory sector(s) with all-zero unused entries.
    used_entries = len(all_nodes)
    total_slots = lay.dir_sectors * 4
    if total_slots > used_entries:
        out += b"\x00" * (128 * (total_slots - used_entries))
    return bytes(out)


# ---------------------------------------------------------------------------
# Streaming write
# ---------------------------------------------------------------------------

def _copy_stream(src: StrictCfb, entry: DirEntry, out_fp) -> int:
    reader = src.open_reader(entry)
    total = 0
    while True:
        chunk = reader.read(COPY_CHUNK)
        if not chunk:
            break
        out_fp.write(chunk)
        total += len(chunk)
    if total != entry.size:
        raise OutputError(
            f"internal copy length mismatch for {entry.path_str}: "
            f"copied {total}, expected {entry.size}"
        )
    return total


def build_clean_cfb(
    src: StrictCfb,
    selected: Sequence[DirEntry],
    tmp_path: str,
) -> BuildResult:
    """Write the clean delivery CFB to *tmp_path*.  Raises on any error."""
    root_node, _nodes, all_nodes = build_output_tree(selected)
    lay = _plan_layout(all_nodes)

    header = _build_header(lay)
    fat_bytes = _le_u32_array_bytes(lay.fat)
    difat_bytes = _build_difat_bytes(lay)
    dir_bytes = _build_directory_bytes(all_nodes, lay)
    minifat_bytes = _build_minifat_bytes(lay)

    total_payload = 0
    try:
        with open(tmp_path, "wb", buffering=1 << 20) as out:
            # Header + table regions (each is an exact multiple of sectors).
            out.seek(0)
            out.write(header)
            out.write(fat_bytes)
            out.write(difat_bytes)
            out.write(dir_bytes)
            out.write(minifat_bytes)

            # Mini-stream container: canonical zero fill first, then overlay
            # each approved mini stream at its assigned 64-byte unit range.
            if lay.mini_container_sectors:
                container_bytes = lay.mini_container_sectors * SECTOR_SIZE
                out.seek((lay.mini_container_first + 1) * SECTOR_SIZE)
                remaining_zero = container_bytes
                while remaining_zero > 0:
                    block = ZERO_BLOCK[:min(len(ZERO_BLOCK), remaining_zero)]
                    out.write(block)
                    remaining_zero -= len(block)
                for n in all_nodes:
                    if n.mode != "mini" or n.src is None:
                        continue
                    _start, size, _mode = lay.placement[n.sid]
                    base_unit = n.start
                    out.seek(
                        (lay.mini_container_first + 1) * SECTOR_SIZE
                        + base_unit * MINI_SECTOR_SIZE
                    )
                    total_payload += _copy_stream(src, n.src, out)

            # Normal data region: streams are laid out contiguously; copy the
            # exact logical bytes then zero-pad the final partial sector.
            if lay.normal_first >= 0:
                out.seek((lay.normal_first + 1) * SECTOR_SIZE)
                for n in all_nodes:
                    if n.mode != "normal" or n.src is None:
                        continue
                    total_payload += _copy_stream(src, n.src, out)
                    pad = (-n.size) % SECTOR_SIZE
                    if pad:
                        out.write(b"\x00" * pad)

            out.flush()
            os.fsync(out.fileno())
            final_size = out.tell()
    except OSError as exc:
        raise OutputError(
            f"failed writing delivery file {tmp_path!r}: {exc}"
        ) from exc

    expected_size = HEADER_SIZE + lay.total_sectors * SECTOR_SIZE
    if final_size != expected_size:
        raise OutputError(
            f"internal layout error: output size {final_size} != expected "
            f"{expected_size}"
        )

    return BuildResult(
        tmp_path=tmp_path,
        entries=lay.planned,
        total_payload_bytes=total_payload,
        file_size=final_size,
    )
