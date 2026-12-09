"""Independent, spec-only MS-OLEPS reader used to cross-check cfb_props.

This reader deliberately shares no code with ``cfb_props.oleps``: it
re-implements just enough of [MS-OLEPS] (header walk, v0/v1 dictionaries and
the editable scalar types) to provide a second opinion on files produced by
the package.  Unknown types are surfaced as raw ``(type, body_bytes)``.
"""

from __future__ import annotations

import struct
from typing import Dict, Tuple


def _align4(n: int) -> int:
    return (n + 3) & ~3


def independent_read_user_defined(
    stream: bytes,
) -> Dict[str, Tuple[int, object]]:
    """Return ``{name: (va_type, python_value_or_raw_tuple)}``.

    Raises ``AssertionError``/``struct.error`` on any structural surprise; the
    self-test treats those as failures.
    """
    byte_order, version = struct.unpack_from("<HH", stream, 0)
    assert byte_order == 0xFFFE
    assert version in (0, 1)
    (csect,) = struct.unpack_from("<I", stream, 24)
    assert 1 <= csect <= 2

    user_off = None
    for i in range(csect):
        fmtid = stream[28 + i * 20:28 + i * 20 + 16]
        off = struct.unpack_from("<I", stream, 28 + i * 20 + 16)[0]
        if fmtid == b"\x05\xd5\xcd\xd5\x9c\x2e\x1b\x10\x93\x97\x08\x00\x2b\x2c\xf9\xae":
            user_off = off
    assert user_off is not None

    size, nprops = struct.unpack_from("<II", stream, user_off)
    assert user_off + size <= len(stream)
    rows = [
        struct.unpack_from("<II", stream, user_off + 8 + 8 * k)
        for k in range(nprops)
    ]
    limit = size

    def span_at(vtype: int, body_rel: int) -> int:
        fixed = {0x0002: 2, 0x0003: 4, 0x0004: 4, 0x0005: 8, 0x0006: 8,
                 0x0007: 8, 0x000A: 4, 0x000B: 2, 0x0010: 1, 0x0011: 1,
                 0x0012: 2, 0x0013: 4, 0x0014: 8, 0x0015: 8,
                 0x0040: 8, 0x0048: 16}
        if vtype in fixed:
            return fixed[vtype]
        if vtype == 0x000E:
            return 14
        if vtype in (0x0008, 0x001E) or vtype in {
            0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
        }:
            (n,) = struct.unpack_from(
                "<I", stream, user_off + body_rel
            )
            return 4 + n
        if vtype == 0x001F:
            (cch,) = struct.unpack_from(
                "<I", stream, user_off + body_rel
            )
            return 4 + cch * 2
        raise AssertionError(f"unexpected editable type 0x{vtype:04X}")

    # Dictionary (pid 0).  v1 prefixes an entry count; v0 does not.
    names: Dict[int, str] = {}
    for pid, rel in rows:
        if pid != 0:
            continue
        vt = struct.unpack_from("<H", stream, user_off + rel)[0]
        assert vt == 0x0041
        (cb,) = struct.unpack_from("<I", stream, user_off + rel + 4)
        p = user_off + rel + 8
        end = p + cb
        if version >= 1:
            (count,) = struct.unpack_from("<I", stream, p)
            p += 4
            for _ in range(count):
                dpid, klen = struct.unpack_from("<II", stream, p)
                p += 8
                key = stream[p:p + klen]
                p += klen
                if key.endswith(b"\x00\x00"):
                    names[dpid] = key[:-2].decode("utf-16-le")
                else:
                    assert key.endswith(b"\x00")
                    names[dpid] = key[:-1].decode("latin-1")
        else:
            while p < end:
                dpid, klen = struct.unpack_from("<II", stream, p)
                p += 8
                key = stream[p:p + klen]
                p += klen
                assert key.endswith(b"\x00")
                names[dpid] = key[:-1].decode("latin-1")
        assert p == end

    out: Dict[str, Tuple[int, object]] = {}
    for pid, rel in rows:
        if pid in (0, 1):
            continue
        vtype = struct.unpack_from("<H", stream, user_off + rel)[0]
        body_rel = rel + 4
        if vtype == 0x001F:
            (cch,) = struct.unpack_from(
                "<I", stream, user_off + body_rel
            )
            val = stream[
                user_off + body_rel + 4:
                user_off + body_rel + 4 + cch * 2
            ].decode("utf-16-le")
        elif vtype == 0x0003:
            (val,) = struct.unpack_from(
                "<i", stream, user_off + body_rel
            )
        elif vtype == 0x000B:
            (raw_bool,) = struct.unpack_from(
                "<H", stream, user_off + body_rel
            )
            assert raw_bool in (0, 0xFFFF)
            val = raw_bool == 0xFFFF
        elif vtype == 0x001E:
            (n,) = struct.unpack_from(
                "<I", stream, user_off + body_rel
            )
            raw = stream[
                user_off + body_rel + 4:
                user_off + body_rel + 4 + n
            ]
            val = raw[:-1].decode("cp1252")
        else:
            # Unknown type: expose raw body up to the next property.
            later = [r for (q, r) in rows if r > rel]
            end_rel = min(later) if later else size
            val = ("RAW", vtype, bytes(
                stream[user_off + rel:user_off + end_rel]
            ))
        out[names[pid]] = (vtype, val)
    return out
