"""CFB v3 / MS-OLEPS fixture builders for the cfb_props self-test.

The fixture CFB writer in this module is an independent, minimal sector
layout implementation kept inside the test tree (the production code never
imports it).  Every fixture it produces is additionally opened with olefile
0.47 so the tests have a second, independent reader in the loop.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from cfb_props.oleps import (
    FMTID_DOCUMENT_SUMMARY_INFORMATION,
    FMTID_USER_DEFINED_PROPERTIES,
    VT_I2,
    VT_I4,
)

SECTOR = 512
MINI = 64
CUTOFF = 4096
FREE = 0xFFFFFFFF
END = 0xFFFFFFFE
FAT_MARK = 0xFFFFFFFD
DIF_MARK = 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF


def align4(n: int) -> int:
    return (n + 3) & ~3


# ---------------------------------------------------------------------------
# Minimal independent CFB v3 writer (test-only)
# ---------------------------------------------------------------------------


def write_minimal_cfb(path: str, streams: Dict[str, bytes]) -> None:
    """Write *streams* (``"Storage/Name"`` -> bytes) into a CFB v3 file."""
    # Build directory records: root first, then storages and streams.
    paths: List[Tuple[List[str], bytes]] = []
    storage_names: set = set()
    for full, data in streams.items():
        parts = full.split("/")
        paths.append((parts, data))
        for i in range(1, len(parts)):
            storage_names.add("/".join(parts[:i]))

    # sid 0 is always root.
    records: List[dict] = [{
        "name": "Root Entry", "etype": 5, "data": None, "full": "",
    }]
    full_to_sid: Dict[str, int] = {"": 0}
    for sname in sorted(storage_names):
        full_to_sid[sname] = len(records)
        records.append({
            "name": sname.split("/")[-1], "etype": 1, "data": None,
            "full": sname,
        })
    for parts, data in paths:
        full = "/".join(parts)
        full_to_sid[full] = len(records)
        records.append({
            "name": parts[-1], "etype": 2, "data": data, "full": full,
        })

    # Group children under each parent full path, then build a red-black tree
    # per storage (left/right links must form an acyclic tree).
    kids: Dict[str, List[int]] = {}
    for sid, rec in enumerate(records):
        if rec["etype"] == 5:
            continue
        parent = rec["full"].rsplit("/", 1)[0] if "/" in rec["full"] else ""
        kids.setdefault(parent, []).append(sid)

    for rec in records:
        rec["left"] = NOSTREAM
        rec["right"] = NOSTREAM
        rec["child"] = NOSTREAM
        rec["color"] = 1

    def name_key(sid: int) -> Tuple[int, str]:
        n = records[sid]["name"]
        return (len(n.encode("utf-16-le")), n)

    for parent_full, child_sids in kids.items():
        parent_sid = full_to_sid[parent_full]
        root_sid = _rb_build(child_sids, records, name_key)
        records[parent_sid]["child"] = root_sid

    mini = [r for r in records if r["etype"] == 2 and r["data"] is not None
            and 0 < len(r["data"]) < CUTOFF]
    normal = [r for r in records if r["etype"] == 2
              and r["data"] is not None and len(r["data"]) >= CUTOFF]

    mini_units = sum(
        (len(r["data"]) + MINI - 1) // MINI for r in mini
    )
    minifat_sectors = (
        (mini_units + 127) // 128 if mini_units else 0
    )
    mini_container_sectors = (
        (mini_units * MINI + SECTOR - 1) // SECTOR if mini_units else 0
    )
    normal_sum = sum(
        (len(r["data"]) + SECTOR - 1) // SECTOR for r in normal
    )
    dir_sectors = (len(records) + 3) // 4
    other = (
        dir_sectors + minifat_sectors + mini_container_sectors + normal_sum
    )

    f = max(1, (other + 126) // 127)
    d = (max(0, f - 109) + 126) // 127
    for _ in range(12):
        f2 = max(1, (other + d + 126) // 127)
        d2 = (max(0, f2 - 109) + 126) // 127
        if (f2, d2) == (f, d):
            break
        f, d = f2, d2

    difat_first = f
    dir_first = f + d
    minifat_first = dir_first + dir_sectors
    container_first = minifat_first + minifat_sectors
    normal_first = container_first + mini_container_sectors
    total = normal_first + normal_sum

    fat = [FREE] * (f * 128)
    for i in range(f):
        fat[i] = FAT_MARK
    for j in range(d):
        fat[f + j] = DIF_MARK

    def chain(start: int, count: int) -> None:
        for i in range(count):
            fat[start + i] = start + i + 1 if i < count - 1 else END

    chain(dir_first, dir_sectors)
    if minifat_sectors:
        chain(minifat_first, minifat_sectors)
    if mini_container_sectors:
        chain(container_first, mini_container_sectors)

    minifat = [FREE] * (minifat_sectors * 128)
    placement: Dict[int, Tuple[int, int, str]] = {}
    cursor = 0
    for r in mini:
        k = (len(r["data"]) + MINI - 1) // MINI
        r["start"] = cursor
        placement[id(r)] = (cursor, len(r["data"]), "mini")
        for i in range(k):
            minifat[cursor + i] = cursor + i + 1 if i < k - 1 else END
        cursor += k
    cur_sec = normal_first
    for r in normal:
        k = (len(r["data"]) + SECTOR - 1) // SECTOR
        r["start"] = cur_sec
        placement[id(r)] = (cur_sec, len(r["data"]), "normal")
        chain(cur_sec, k)
        cur_sec += k
    for r in records:
        if r["etype"] == 2 and (r["data"] is None or len(r["data"]) == 0):
            r["start"] = END
            placement[id(r)] = (END, 0, "empty")
    root = records[0]
    if mini_container_sectors:
        root["start"] = container_first
        root["size"] = mini_units * MINI
    else:
        root["start"] = END
        root["size"] = 0

    # --- serialize ---
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6, 0)
    struct.pack_into(
        "<LLLLLLLLLL", header, 36,
        0, 0, f, dir_first, 0, CUTOFF,
        minifat_first if minifat_sectors else FREE,
        minifat_sectors,
        difat_first if d else FREE, d,
    )
    for i in range(109):
        struct.pack_into(
            "<I", header, 76 + 4 * i, i if i < f else FREE
        )

    fat_bytes = b"".join(struct.pack("<I", v) for v in fat)
    difat_bytes = b""
    for j in range(d):
        sect = [FREE] * 128
        for k in range(127):
            idx = 109 + 127 * j + k
            if idx < f:
                sect[k] = idx
        sect[127] = difat_first + j + 1 if j < d - 1 else END
        difat_bytes += b"".join(struct.pack("<I", v) for v in sect)

    dir_bytes = bytearray()
    for r in records:
        name_buf = r["name"].encode("utf-16-le") + b"\x00\x00"
        name_field = name_buf.ljust(64, b"\x00")
        if r["etype"] == 1:
            start, size = 0, 0
        elif r["etype"] == 5:
            start, size = r["start"], r["size"]
        else:
            start, size, _m = placement[id(r)]
        dir_bytes += struct.pack(
            "<64sHBBIII16sIQQIII",
            name_field, len(name_buf), r["etype"], r["color"],
            r["left"], r["right"], r["child"],
            b"\x00" * 16, 0, 0, 0,
            start & 0xFFFFFFFF, size & 0xFFFFFFFF,
            (size >> 32) & 0xFFFFFFFF,
        )
    dir_bytes += b"\x00" * (dir_sectors * 512 - len(dir_bytes))

    minifat_blob = b"".join(struct.pack("<I", v) for v in minifat)

    container = bytearray(mini_container_sectors * SECTOR)
    for r in mini:
        base, _size, _m = placement[id(r)]
        container[base * MINI:base * MINI + len(r["data"])] = r["data"]

    with open(path, "wb") as fp:
        fp.write(header)
        fp.write(fat_bytes)
        fp.write(difat_bytes)
        fp.write(bytes(dir_bytes))
        fp.write(minifat_blob)
        fp.write(bytes(container))
        for r in normal:
            start, size, _m = placement[id(r)]
            fp.seek((start + 1) * SECTOR)
            fp.write(r["data"])
            fp.write(b"\x00" * ((-size) % SECTOR))
        # ensure exact final size
        fp.seek((total + 1) * SECTOR)
        fp.truncate()


def _rb_build(
    sids: List[int],
    records: List[dict],
    key_fn,
) -> int:
    """Insert *sids* into a red-black tree, mutating link/color fields."""
    root = NOSTREAM
    parent: Dict[int, int] = {}
    left: Dict[int, int] = {}
    right: Dict[int, int] = {}
    color: Dict[int, int] = {}

    def is_red(x: int) -> bool:
        return x != NOSTREAM and color.get(x, 1) == 0

    def rot_left(x: int) -> None:
        nonlocal root
        y = right[x]
        right[x] = left[y]
        if left[y] != NOSTREAM:
            parent[left[y]] = x
        parent[y] = parent.get(x, NOSTREAM)
        if parent.get(x, NOSTREAM) == NOSTREAM:
            root = y
        elif left[parent[x]] == x:
            left[parent[x]] = y
        else:
            right[parent[x]] = y
        left[y] = x
        parent[x] = y

    def rot_right(x: int) -> None:
        nonlocal root
        y = left[x]
        left[x] = right[y]
        if right[y] != NOSTREAM:
            parent[right[y]] = x
        parent[y] = parent.get(x, NOSTREAM)
        if parent.get(x, NOSTREAM) == NOSTREAM:
            root = y
        elif right[parent[x]] == x:
            right[parent[x]] = y
        else:
            left[parent[x]] = y
        right[y] = x
        parent[x] = y

    for sid in sids:
        left[sid] = NOSTREAM
        right[sid] = NOSTREAM
        color[sid] = 0
        y = NOSTREAM
        x = root
        key = key_fn(sid)
        while x != NOSTREAM:
            y = x
            if key < key_fn(x):
                x = left[x]
            else:
                x = right[x]
        parent[sid] = y
        if y == NOSTREAM:
            root = sid
        elif key < key_fn(y):
            left[y] = sid
        else:
            right[y] = sid
        z = sid
        while parent.get(z, NOSTREAM) != NOSTREAM and is_red(parent[z]):
            p = parent[z]
            gp = parent.get(p, NOSTREAM)
            if gp == NOSTREAM:
                break
            if p == left[gp]:
                uncle = right[gp]
                if is_red(uncle):
                    color[p] = 1
                    color[uncle] = 1
                    color[gp] = 0
                    z = gp
                else:
                    if z == right[p]:
                        z = p
                        rot_left(z)
                        p = parent[z]
                        gp = parent.get(p, NOSTREAM)
                    color[p] = 1
                    color[gp] = 0
                    rot_right(gp)
            else:
                uncle = left[gp]
                if is_red(uncle):
                    color[p] = 1
                    color[uncle] = 1
                    color[gp] = 0
                    z = gp
                else:
                    if z == left[p]:
                        z = p
                        rot_right(z)
                        p = parent[z]
                        gp = parent.get(p, NOSTREAM)
                    color[p] = 1
                    color[gp] = 0
                    rot_left(gp)
        color[root] = 1

    for sid in sids:
        records[sid]["left"] = left.get(sid, NOSTREAM)
        records[sid]["right"] = right.get(sid, NOSTREAM)
        records[sid]["color"] = color[sid]
    return root


# ---------------------------------------------------------------------------
# MS-OLEPS stream builders
# ---------------------------------------------------------------------------


def build_summary_stream(
    *,
    codepage: int = 1252,
    properties: Optional[List[Tuple[int, int, bytes]]] = None,
    names: Optional[Dict[int, str]] = None,
    version: int = 1,
    builtin_section: Optional[bytes] = None,
) -> bytes:
    props = [(1, VT_I2, struct.pack("<h", codepage))]
    for pid, vt, body in (properties or []):
        if pid != 1:
            props.append((pid, vt, body))
    all_pids = ([0] if names else []) + [pid for pid, _, _ in props]

    table_size = 8 + 8 * len(all_pids)
    cursor = table_size
    blobs: List[Tuple[int, bytes]] = []
    offsets: Dict[int, int] = {}

    if names:
        payload = bytearray()
        if version >= 1:
            # v1: entry count prefix, then pid/keylen/key entries.
            payload += struct.pack("<I", len(names))
        # v0: no count, entries run to the blob end.
        for pid in sorted(names):
            key = names[pid].encode("ascii") + b"\x00"
            payload += struct.pack("<II", pid, len(key)) + key
        tpv = struct.pack("<HH", 0x0041, 0) + struct.pack(
            "<I", len(payload)
        ) + payload
        cursor = align4(cursor)
        offsets[0] = cursor
        blobs.append((0, tpv))
        cursor += len(tpv)

    for pid, vt, body in props:
        tpv = struct.pack("<H", vt) + b"\x00\x00" + body
        cursor = align4(cursor)
        offsets[pid] = cursor
        blobs.append((pid, tpv))
        cursor += len(tpv)

    section = bytearray(b"\x00\x00\x00\x00" + struct.pack("<I", len(all_pids)))
    for pid in all_pids:
        section += struct.pack("<II", pid, offsets[pid])
    out_cursor = table_size
    for pid, tpv in blobs:
        target = offsets[pid]
        if target > out_cursor:
            section += b"\x00" * (target - out_cursor)
            out_cursor = target
        section += tpv
        out_cursor += len(tpv)
    total = align4(len(section))
    section += b"\x00" * (total - len(section))
    struct.pack_into("<I", section, 0, total)

    sections = [
        (FMTID_DOCUMENT_SUMMARY_INFORMATION,
         builtin_section or _builtin_section()),
        (FMTID_USER_DEFINED_PROPERTIES, bytes(section)),
    ]
    n = len(sections)
    header = struct.pack(
        "<HHI16sI",
        0xFFFE, version, 0x00020006, b"\x00" * 16, n,
    )
    first_off = len(header) + 20 * n
    cursor = first_off
    guid_array = b""
    bodies = b""
    for fmtid, body in sections:
        guid_array += fmtid + struct.pack("<I", cursor)
        bodies += body
        cursor += len(body)
    return header + guid_array + bodies


def _builtin_section() -> bytes:
    entries = [
        (1, VT_I2, struct.pack("<h", 1252)),
        (5, VT_I4, struct.pack("<i", 7)),
    ]
    table = 8 + 8 * len(entries)
    cursor = table
    offsets: Dict[int, int] = {}
    tpvs = []
    for pid, vt, body in entries:
        cursor = align4(cursor)
        offsets[pid] = cursor
        tpvs.append((pid, struct.pack("<H", vt) + b"\x00\x00" + body))
        cursor += len(tpvs[-1][1])
    sec = bytearray(struct.pack("<II", 0, len(entries)))
    for pid, _vt, _body in entries:
        sec += struct.pack("<II", pid, offsets[pid])
    for pid, tpv in tpvs:
        if offsets[pid] > len(sec):
            sec += b"\x00" * (offsets[pid] - len(sec))
        sec += tpv
    total = align4(len(sec))
    sec += b"\x00" * (total - len(sec))
    struct.pack_into("<I", sec, 0, total)
    return bytes(sec)


def lpstr(text: str, cp: str = "cp1252") -> bytes:
    raw = text.encode(cp) + b"\x00"
    return struct.pack("<I", len(raw)) + raw


def lpwstr(text: str) -> bytes:
    enc = text.encode("utf-16-le")
    return struct.pack("<I", len(enc) // 2) + enc


def i4(value: int) -> bytes:
    return struct.pack("<i", value)


def boolean(value: bool) -> bytes:
    return struct.pack("<H", 0xFFFF if value else 0x0000)
