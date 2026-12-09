"""Strict decode/encode of MS-OLEPS property set streams (CFB v3).

Scope and guarantees
--------------------
* PropertySetStream header (version 0 or 1 behaviour), one or two property
  sets/sections as used by the ``\\x05DocumentSummaryInformation`` stream.
* Every TypedPropertyValue is bounds-checked: known scalar and vector types
  with a declared length are rejected when their bytes run past the section or
  past their property's own span.
* Property offset overlaps, out-of-range sections, duplicate property ids,
  dictionary/value mismatches and truncated strings/vectors are all raised as
  :class:`~cfb_props.errors.OlepsFormatError` with a locatable offset.
* Typed values of types this editor does not model are still parsed far enough
  to prove they are structurally inside the section, and their *exact original
  bytes* are retained for verbatim re-emission.

Only the user-defined property section (FMTID
D5CDD502-2E9C-101B-9397-08002B2CF9AE) is rebuilt when edited; every other
section is copied as its original bytes.
"""

from __future__ import annotations

import codecs
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .errors import OlepsFormatError

# --- Well known format ids ---------------------------------------------------

FMTID_DOCUMENT_SUMMARY_INFORMATION = (
    b"\x02\xd5\xcd\xd5\x9c\x2e\x1b\x10\x93\x97\x08\x00\x2b\x2c\xf9\xae"
)
FMTID_USER_DEFINED_PROPERTIES = (
    b"\x05\xd5\xcd\xd5\x9c\x2e\x1b\x10\x93\x97\x08\x00\x2b\x2c\xf9\xae"
)
FMTID_SUMMARY_INFORMATION = (
    b"\xe2\x8a\xb0\xf8\x4f\xb8\x10\x1b\xa5\x8e\x08\x00\x2b\x2c\xf9\xae"
)

DOCUMENT_SUMMARY_STREAM = "\x05DocumentSummaryInformation"

# --- VARENUM type tags (MS-OLEPS 2.12 / MS-VT) ------------------------------

VT_EMPTY = 0x0000
VT_NULL = 0x0001
VT_I2 = 0x0002
VT_I4 = 0x0003
VT_R4 = 0x0004
VT_R8 = 0x0005
VT_CY = 0x0006
VT_DATE = 0x0007
VT_BSTR = 0x0008
VT_ERROR = 0x000A
VT_BOOL = 0x000B
VT_VARIANT = 0x000C
VT_DECIMAL = 0x000E
VT_I1 = 0x0010
VT_UI1 = 0x0011
VT_UI2 = 0x0012
VT_UI4 = 0x0013
VT_I8 = 0x0014
VT_UI8 = 0x0015
VT_LPSTR = 0x001E
VT_LPWSTR = 0x001F
VT_FILETIME = 0x0040
VT_BLOB = 0x0041
VT_STREAM = 0x0042
VT_STORAGE = 0x0043
VT_STREAMED_OBJECT = 0x0044
VT_STORED_OBJECT = 0x0045
VT_BLOB_OBJECT = 0x0046
VT_CF = 0x0047
VT_CLSID = 0x0048
VT_VERSIONED_STREAM = 0x0049
VT_VECTOR = 0x1000

# Fixed sizes of scalar value bodies (i.e. excluding the 2-byte type + 2-byte
# padding that prefix every TypedPropertyValue).
_FIXED_SIZE = {
    VT_I2: 2,
    VT_I4: 4,
    VT_R4: 4,
    VT_R8: 8,
    VT_CY: 8,
    VT_DATE: 8,
    VT_ERROR: 4,
    VT_BOOL: 2,
    VT_I1: 1,
    VT_UI1: 1,
    VT_UI2: 2,
    VT_UI4: 4,
    VT_I8: 8,
    VT_UI8: 8,
    VT_FILETIME: 8,
    VT_CLSID: 16,
}

# Scalar types whose body is "4-byte length prefix + N payload bytes".
_LENGTH_PREFIXED = {
    VT_BSTR,
    VT_LPSTR,
    VT_BLOB,
    VT_STREAM,
    VT_STORAGE,
    VT_STREAMED_OBJECT,
    VT_STORED_OBJECT,
    VT_BLOB_OBJECT,
    VT_CF,
}

PID_DICTIONARY = 0
PID_CODEPAGE = 1
MAX_CUSTOM_PID = 0x7FFFFFFF
MIN_CUSTOM_PID = 2


# --- Decoded value objects ---------------------------------------------------


@dataclass
class RawProperty:
    """A typed value this editor does not model, kept verbatim.

    ``raw`` is the exact on-wire TypedPropertyValue body (the bytes following
    the 2-byte type tag and its 2-byte padding) as found in the source section,
    so an unedited vendor property is re-emitted byte for byte.
    """

    type: int
    raw: bytes

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"RawProperty(type=0x{self.type:04X}, {len(self.raw)} bytes)"


@dataclass
class Property:
    """One entry of a property set."""

    property_id: int
    type: int
    value: object
    # Section-relative offset of the TypedPropertyValue in the source stream.
    offset: int
    # The exact source bytes covering the whole TypedPropertyValue including
    # its type tag, from its declared offset up to the start of the next
    # declared property (or the end of the section), minus trailing padding.
    raw_tpv: Optional[bytes] = None
    name: Optional[str] = None


@dataclass
class PropertySection:
    fmtid: bytes
    offset: int
    size: int
    behavior_version: int
    properties: Dict[int, Property] = field(default_factory=dict)
    # property id -> name (the dictionary, pid 0)
    names: Dict[int, str] = field(default_factory=dict)
    # True when this section's bytes came straight out of the source and must
    # be copied verbatim (built-in sections, or untouched sections).
    original_bytes: Optional[bytes] = None
    codepage: int = 1252
    # Source order of the pid/offset table.
    ordered_pids: List[int] = field(default_factory=list)


@dataclass
class PropertySetStream:
    version: int
    byte_order: int
    os_version: int
    clsid: bytes
    sections: List[PropertySection]
    header_bytes: bytes  # bytes 0 .. first section offset (header + GUID array)

    @property
    def user_defined(self) -> Optional[PropertySection]:
        for sec in self.sections:
            if sec.fmtid == FMTID_USER_DEFINED_PROPERTIES:
                return sec
        return None


# --- Helpers -----------------------------------------------------------------


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _codepage_name(cpid: int) -> str:
    # MS-OLEPS code page identifiers are Windows code page numbers; 1200 is
    # the special "Unicode" behaviour (strings are UTF-16LE).
    if cpid == 1200:
        return "utf-16-le"
    if cpid in (1201, 65001):
        # 1201 = UTF-16BE in some registries; OLEPS uses 65001 for UTF-8.
        return "utf-16-be" if cpid == 1201 else "utf-8"
    try:
        return codecs.lookup(f"cp{cpid}").name
    except LookupError:
        return f"cp{cpid}"


def _decode_codepage_bytes(data: bytes, cpid: int) -> str:
    if cpid == 1200:
        # UTF-16LE, must be an even number of bytes.
        if len(data) % 2:
            raise OlepsFormatError(
                "Unicode (CP1200) string has an odd number of bytes",
            )
        return data.decode("utf-16-le")
    if cpid == 65001:
        return data.decode("utf-8")
    try:
        return data.decode(f"cp{cpid}")
    except LookupError as exc:
        raise OlepsFormatError(
            f"section code page {cpid} is not supported by this Python build"
        ) from exc
    except UnicodeDecodeError as exc:
        raise OlepsFormatError(
            f"bytes are not decodable in the section code page {cpid}: {exc}"
        ) from exc


# --- Sizing of typed values (for strict bounds checks) -----------------------


def _scalar_span(
    vtype: int,
    buf: bytes,
    body_off: int,
    limit: int,
    *,
    stream: str,
    section_index: int,
    pid: int,
) -> int:
    """Return the unpadded body size of one scalar TypedPropertyValue body.

    ``body_off`` is section-relative.  Bounds failures raise immediately.
    """
    if vtype in _FIXED_SIZE:
        return _FIXED_SIZE[vtype]
    if vtype == VT_DECIMAL:
        return 14
    if vtype == VT_VERSIONED_STREAM:
        # VersionedStream: GUID (16) + u32 version + u32 size + bytes.
        head = body_off + 16 + 4
        if head + 4 > limit:
            raise OlepsFormatError(
                "VT_VERSIONED_STREAM header is truncated",
                stream=stream, section=section_index,
                property_id=pid, offset=body_off,
            )
        (n,) = struct.unpack_from("<I", buf, head)
        return 16 + 4 + 4 + n
    if vtype in _LENGTH_PREFIXED:
        if body_off + 4 > limit:
            raise OlepsFormatError(
                f"type 0x{vtype:04X} length prefix is truncated",
                stream=stream, section=section_index,
                property_id=pid, offset=body_off,
            )
        (n,) = struct.unpack_from("<I", buf, body_off)
        return 4 + n
    if vtype == VT_LPWSTR:
        # UnicodeString: u32 cch + cch UTF-16 code units.
        if body_off + 4 > limit:
            raise OlepsFormatError(
                "VT_LPWSTR character count is truncated",
                stream=stream, section=section_index,
                property_id=pid, offset=body_off,
            )
        (cch,) = struct.unpack_from("<I", buf, body_off)
        return 4 + cch * 2
    if vtype in (VT_EMPTY, VT_NULL):
        return 0
    return -1  # unknown type


def _checked_span(
    vtype: int,
    buf: bytes,
    body_off: int,
    limit: int,
    *,
    stream: str,
    section_index: int,
    pid: int,
) -> int:
    """Full unpadded span of a TypedPropertyValue body of any known type.

    Returns -1 when the type is not modelled closely enough to compute the
    span from its type tags; the caller then retains the bytes up to the next
    declared property (still bounds-checked against the section).
    """
    if vtype & VT_VECTOR:
        base = vtype & ~VT_VECTOR
        if body_off + 4 > limit:
            raise OlepsFormatError(
                "VT_VECTOR element count is truncated",
                stream=stream, section=section_index,
                property_id=pid, offset=body_off,
            )
        (count,) = struct.unpack_from("<I", buf, body_off)
        cursor = body_off + 4
        if base == VT_VARIANT:
            for _ in range(count):
                cursor = _align4(cursor)
                if cursor + 4 > limit:
                    raise OlepsFormatError(
                        "VT_VECTOR|VT_VARIANT element header is truncated",
                        stream=stream, section_index=section_index,
                        property_id=pid, offset=cursor,
                    )
                (elem_type,) = struct.unpack_from("<H", buf, cursor)
                elem_body = cursor + 4
                elem_span = _scalar_span(
                    elem_type, buf, elem_body, limit,
                    stream=stream, section_index=section_index, pid=pid,
                )
                if elem_span < 0:
                    # Unmodelled element type: keep the vector raw.
                    return -1
                cursor = elem_body + elem_span
            return cursor - body_off
        for _ in range(count):
            if base in (VT_LPSTR, VT_BSTR, VT_LPWSTR) or base in _LENGTH_PREFIXED:
                cursor = _align4(cursor)
            elem_span = _scalar_span(
                base, buf, cursor, limit,
                stream=stream, section_index=section_index, pid=pid,
            )
            if elem_span < 0:
                return -1
            cursor += elem_span
        return cursor - body_off
    return _scalar_span(
        vtype, buf, body_off, limit,
        stream=stream, section_index=section_index, pid=pid,
    )


# --- Decoding ----------------------------------------------------------------


def parse_property_set_stream(
    data: bytes,
    *,
    stream_name: str = DOCUMENT_SUMMARY_STREAM,
) -> PropertySetStream:
    """Strictly parse a complete MS-OLEPS property set stream."""

    if len(data) < 48:
        raise OlepsFormatError(
            f"property stream is only {len(data)} bytes; a PropertySetStream "
            "header needs at least 48 bytes",
            stream=stream_name, offset=len(data),
        )
    # MS-OLEPS 2.18: wByteOrder (u16, must be 0xFFFE) then wFormatVersion
    # (u16, 0 or 1).
    (byte_order, version) = struct.unpack_from("<HH", data, 0)
    (os_version,) = struct.unpack_from("<I", data, 4)
    (clsid,) = struct.unpack_from("<16s", data, 8)
    (c_sections,) = struct.unpack_from("<I", data, 24)

    if byte_order != 0xFFFE:
        raise OlepsFormatError(
            f"bad byte order marker 0x{byte_order:04X} (expected 0xFFFE)",
            stream=stream_name, offset=2,
        )
    if version not in (0, 1):
        raise OlepsFormatError(
            f"unsupported property set stream version {version} "
            "(MS-OLEPS defines 0 and 1 only)",
            stream=stream_name, offset=0,
        )
    if c_sections == 0:
        raise OlepsFormatError(
            "property set stream declares zero sections",
            stream=stream_name, offset=24,
        )
    if c_sections > 2:
        raise OlepsFormatError(
            f"property set stream declares {c_sections} sections; CFB summary "
            "streams carry at most two property sets",
            stream=stream_name, offset=24,
        )
    guid_array_end = 28 + 20 * c_sections
    if guid_array_end > len(data):
        raise OlepsFormatError(
            "section GUID/offset array runs past the end of the stream",
            stream=stream_name, offset=28,
        )

    sections: List[PropertySection] = []
    section_bounds: List[Tuple[int, int]] = []
    for i in range(c_sections):
        ent = 28 + i * 20
        (fmtid,) = struct.unpack_from("<16s", data, ent)
        (sec_off,) = struct.unpack_from("<I", data, ent + 16)
        if sec_off < guid_array_end:
            raise OlepsFormatError(
                f"section {i} offset {sec_off} overlaps the stream header/"
                f"GUID array (which ends at {guid_array_end})",
                stream=stream_name, section=i, offset=sec_off,
            )
        if sec_off + 8 > len(data):
            raise OlepsFormatError(
                f"section {i} header is truncated at stream offset {sec_off}",
                stream=stream_name, section=i, offset=sec_off,
            )
        (sec_size, n_props) = struct.unpack_from("<II", data, sec_off)
        if sec_size < 8:
            raise OlepsFormatError(
                f"section {i} declares size {sec_size}, smaller than its "
                "8-byte Size/Count header",
                stream=stream_name, section=i, offset=sec_off,
            )
        if sec_off + sec_size > len(data):
            raise OlepsFormatError(
                f"section {i} declares {sec_size} bytes at offset {sec_off} "
                f"but the stream is only {len(data)} bytes",
                stream=stream_name, section=i, offset=sec_off,
            )
        table_bytes = 8 + 8 * n_props
        if table_bytes > sec_size:
            raise OlepsFormatError(
                f"section {i} property identifier table ({n_props} entries, "
                f"{table_bytes} bytes) does not fit in the {sec_size}-byte "
                "section",
                stream=stream_name, section=i, offset=sec_off + 4,
            )
        section_bounds.append((sec_off, sec_off + sec_size))

    # Sections must not overlap each other.
    order = sorted(range(c_sections), key=lambda i: section_bounds[i][0])
    for a, b in zip(order, order[1:]):
        end_a = section_bounds[a][1]
        start_b = section_bounds[b][0]
        if start_b < end_a:
            raise OlepsFormatError(
                f"sections {a} and {b} overlap: section {a} ends at "
                f"{end_a}, section {b} starts at {start_b}",
                stream=stream_name, section=b, offset=start_b,
            )

    for i in range(c_sections):
        ent = 28 + i * 20
        (fmtid,) = struct.unpack_from("<16s", data, ent)
        (sec_off,) = struct.unpack_from("<I", data, ent + 16)
        sec = _parse_section(
            data, sec_off, fmtid, version,
            stream_name=stream_name, section_index=i,
        )
        sections.append(sec)

    return PropertySetStream(
        version=version,
        byte_order=byte_order,
        os_version=os_version,
        clsid=clsid,
        sections=sections,
        header_bytes=bytes(data[:guid_array_end]),
    )


def _parse_section(
    data: bytes,
    sec_off: int,
    fmtid: bytes,
    behavior_version: int,
    *,
    stream_name: str,
    section_index: int,
) -> PropertySection:
    (sec_size, n_props) = struct.unpack_from("<II", data, sec_off)
    sec_end = sec_off + sec_size
    table_end = sec_off + 8 + 8 * n_props

    pids: List[int] = []
    offsets: List[int] = []
    for j in range(n_props):
        pid, rel_off = struct.unpack_from(
            "<II", data, sec_off + 8 + j * 8
        )
        if rel_off < 8 or sec_off + rel_off >= sec_end:
            raise OlepsFormatError(
                f"property id {pid} offset {rel_off} points outside its "
                f"section (section size {sec_size})",
                stream=stream_name, section=section_index,
                property_id=pid, offset=rel_off,
            )
        if pid in pids:
            raise OlepsFormatError(
                f"property id {pid} appears twice in the same section's "
                "identifier table; name/value correspondence is ambiguous",
                stream=stream_name, section=section_index,
                property_id=pid, offset=rel_off,
            )
        pids.append(pid)
        offsets.append(rel_off)

    # Sort by offset to determine each property's byte span and to detect
    # overlaps.  Two properties may share an offset only when one of them is
    # zero-sized (which never happens for well-formed TPVs) -> always reject.
    order_idx = sorted(range(n_props), key=lambda k: offsets[k])
    spans: Dict[int, Tuple[int, int]] = {}
    prev_end: Optional[int] = None
    prev_pid: Optional[int] = None
    for k in order_idx:
        rel = offsets[k]
        abs_off = sec_off + rel
        (vtype,) = struct.unpack_from("<H", data, abs_off)
        body_rel = rel + 4
        limit = sec_end - sec_off
        known_span = _checked_span(
            vtype, data, sec_off + body_rel, sec_end,
            stream=stream_name, section_index=section_index, pid=pids[k],
        )
        if known_span >= 0:
            end_rel = body_rel + known_span
            if end_rel > limit:
                raise OlepsFormatError(
                    f"property id {pids[k]} (type 0x{vtype:04X}) needs "
                    f"{known_span} body bytes ending at section offset "
                    f"{end_rel}, past the {limit}-byte section",
                    stream=stream_name, section=section_index,
                    property_id=pids[k], offset=rel,
                )
        else:
            # Unknown type: its structural span is "up to the next declared
            # property".  This still proves the type tag itself is in-section
            # and keeps the bytes verbatim.
            later = [
                offsets[m] for m in range(n_props)
                if offsets[m] > rel
            ]
            end_rel = min(later) if later else sec_size
        spans[pids[k]] = (rel, end_rel)
        if prev_end is not None and rel < prev_end:
            raise OlepsFormatError(
                f"property id {pids[k]} at section offset {rel} overlaps the "
                f"bytes of property id {prev_pid} (which ends at "
                f"section offset {prev_end})",
                stream=stream_name, section=section_index,
                property_id=pids[k], offset=rel,
            )
        prev_end = end_rel
        prev_pid = pids[k]

    section = PropertySection(
        fmtid=fmtid,
        offset=sec_off,
        size=sec_size,
        behavior_version=behavior_version,
        ordered_pids=pids,
    )

    # Decode the dictionary (pid 0) first; names resolve every other pid.
    if PID_DICTIONARY in pids:
        dict_rel = offsets[pids.index(PID_DICTIONARY)]
        (dict_vt,) = struct.unpack_from("<H", data, sec_off + dict_rel)
        if dict_vt != VT_BLOB:
            raise OlepsFormatError(
                f"dictionary property (pid 0) has type 0x{dict_vt:04X}; "
                "VT_BLOB (0x0041) is required for a property name dictionary",
                stream=stream_name, section=section_index,
                property_id=PID_DICTIONARY, offset=dict_rel,
            )
        section.names = _parse_dictionary(
            data,
            sec_off + dict_rel + 4,
            spans[PID_DICTIONARY][1] - (dict_rel + 4),
            behavior_version,
            stream_name=stream_name,
            section_index=section_index,
        )

    codepage = 1252
    if PID_CODEPAGE in pids:
        cp_rel = offsets[pids.index(PID_CODEPAGE)]
        (cp_vt,) = struct.unpack_from("<H", data, sec_off + cp_rel)
        if cp_vt != VT_I2:
            raise OlepsFormatError(
                f"code page property (pid 1) has type 0x{cp_vt:04X}; "
                "VT_I2 (0x0002) is required",
                stream=stream_name, section=section_index,
                property_id=PID_CODEPAGE, offset=cp_rel,
            )
        (codepage,) = struct.unpack_from(
            "<h", data, sec_off + cp_rel + 4
        )
    section.codepage = codepage

    for k, pid in enumerate(pids):
        rel = offsets[k]
        abs_off = sec_off + rel
        (vtype,) = struct.unpack_from("<H", data, abs_off)
        start_rel, end_rel = spans[pid]
        raw_tpv = bytes(data[sec_off + start_rel: sec_off + end_rel])
        value = _decode_value(
            vtype,
            data,
            sec_off + rel + 4,
            sec_off + end_rel,
            codepage,
            stream_name=stream_name,
            section_index=section_index,
            pid=pid,
        )
        section.properties[pid] = Property(
            property_id=pid,
            type=vtype,
            value=value,
            offset=rel,
            raw_tpv=raw_tpv,
            name=section.names.get(pid),
        )

    # Name/value correspondence must be unambiguous in a user-defined section:
    # every dictionary name maps to an existing property, and every custom
    # property carries a dictionary name.
    if fmtid == FMTID_USER_DEFINED_PROPERTIES:
        name_seen: Dict[str, int] = {}
        for pid, name in section.names.items():
            key = name.lower()
            if key in name_seen:
                raise OlepsFormatError(
                    f"dictionary maps two property ids ({name_seen[key]} and "
                    f"{pid}) to the same case-insensitive name {name!r}",
                    stream=stream_name, section=section_index,
                    property_id=pid,
                )
            name_seen[key] = pid
            if pid not in section.properties:
                raise OlepsFormatError(
                    f"dictionary name {name!r} names property id {pid} which "
                    "has no TypedPropertyValue in this section",
                    stream=stream_name, section=section_index,
                    property_id=pid,
                )
        for pid in pids:
            if pid in (PID_DICTIONARY, PID_CODEPAGE):
                continue
            if pid not in section.names:
                raise OlepsFormatError(
                    f"custom property id {pid} has no entry in the property "
                    "name dictionary; its name/value correspondence cannot "
                    "be established",
                    stream=stream_name, section=section_index,
                    property_id=pid,
                )

    section.original_bytes = bytes(data[sec_off:sec_end])
    return section


def _parse_dictionary(
    data: bytes,
    blob_body_abs: int,
    blob_body_len: int,
    behavior_version: int,
    *,
    stream_name: str,
    section_index: int,
) -> Dict[int, str]:
    # blob body layout: u32 cb + cb bytes.  Caller points at the u32.
    if blob_body_len < 4:
        raise OlepsFormatError(
            "dictionary blob length prefix is truncated",
            stream=stream_name, section=section_index,
            property_id=PID_DICTIONARY, offset=blob_body_abs,
        )
    (cb,) = struct.unpack_from("<I", data, blob_body_abs)
    if 4 + cb > blob_body_len:
        raise OlepsFormatError(
            f"dictionary blob declares {cb} payload bytes but only "
            f"{blob_body_len - 4} are available inside its property span",
            stream=stream_name, section=section_index,
            property_id=PID_DICTIONARY, offset=blob_body_abs,
        )
    p = blob_body_abs + 4
    end = p + cb
    names: Dict[int, str] = {}

    if behavior_version >= 1:
        if cb < 4:
            raise OlepsFormatError(
                "v1 dictionary blob payload is too small for an entry count",
                stream=stream_name, section=section_index,
                property_id=PID_DICTIONARY, offset=p,
            )
        (count,) = struct.unpack_from("<I", data, p)
        p += 4
        entry_iter = range(count)
    else:
        # v0 has no entry count; entries run until the blob ends.
        count = None
        entry_iter = iter(int, 1)  # unbounded, loop exits when p == end

    idx = 0
    for _ in entry_iter:
        if p >= end:
            break
        if p + 8 > end:
            raise OlepsFormatError(
                f"dictionary entry {idx} header is truncated",
                stream=stream_name, section=section_index,
                property_id=PID_DICTIONARY, offset=p,
            )
        (pid,) = struct.unpack_from("<I", data, p)
        (key_len,) = struct.unpack_from("<I", data, p + 4)
        p += 8
        if key_len == 0 or p + key_len > end:
            raise OlepsFormatError(
                f"dictionary entry {idx} (property id {pid}) name is empty "
                "or runs past the dictionary blob",
                stream=stream_name, section=section_index,
                property_id=pid, offset=p,
            )
        key_bytes = data[p:p + key_len]
        p += key_len
        name = _decode_dictionary_key(
            key_bytes,
            stream_name=stream_name,
            section_index=section_index,
            pid=pid,
        )
        if pid in names:
            raise OlepsFormatError(
                f"dictionary lists property id {pid} more than once",
                stream=stream_name, section=section_index,
                property_id=pid,
            )
        names[pid] = name
        idx += 1

    if p != end:
        raise OlepsFormatError(
            f"dictionary has {end - p} trailing bytes that do not form a "
            "complete entry",
            stream=stream_name, section=section_index,
            property_id=PID_DICTIONARY, offset=p,
        )
    if count is not None and idx != count:
        raise OlepsFormatError(
            f"dictionary entry count {count} does not match the {idx} "
            "entries parsed from the blob",
            stream=stream_name, section=section_index,
            property_id=PID_DICTIONARY, offset=blob_body_abs,
        )
    return names


def _decode_dictionary_key(
    key_bytes: bytes,
    *,
    stream_name: str,
    section_index: int,
    pid: int,
) -> str:
    if not key_bytes:
        raise OlepsFormatError(
            f"dictionary entry for property id {pid} has an empty name",
            stream=stream_name, section=section_index, property_id=pid,
        )
    if len(key_bytes) % 2 == 0 and key_bytes[-2:] == b"\x00\x00":
        try:
            return key_bytes[:-2].decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise OlepsFormatError(
                f"dictionary entry for property id {pid} is not valid "
                f"UTF-16LE: {exc}",
                stream=stream_name, section=section_index,
                property_id=pid,
            ) from exc
    if key_bytes[-1:] == b"\x00":
        try:
            return key_bytes[:-1].decode("latin-1")
        except UnicodeDecodeError as exc:  # pragma: no cover - latin-1 never fails
            raise OlepsFormatError(str(exc)) from exc
    raise OlepsFormatError(
        f"dictionary entry for property id {pid} is missing its NUL "
        "terminator",
        stream=stream_name, section=section_index, property_id=pid,
    )


def _decode_value(
    vtype: int,
    buf: bytes,
    body_abs: int,
    end_abs: int,
    codepage: int,
    *,
    stream_name: str,
    section_index: int,
    pid: int,
) -> object:
    """Decode a bounds-checked typed value to a Python object.

    Unknown types and types outside this editor's model become
    :class:`RawProperty` carrying the exact source bytes.
    """
    body = bytes(buf[body_abs:end_abs])
    if vtype == VT_LPSTR:
        (n,) = struct.unpack_from("<I", body, 0)
        if 4 + n > len(body):
            raise OlepsFormatError(
                "VT_LPSTR payload is truncated inside its property span",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        raw = body[4:4 + n]
        if not raw.endswith(b"\x00"):
            raise OlepsFormatError(
                "VT_LPSTR value is missing its terminating NUL byte",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        return _decode_codepage_bytes(raw[:-1], codepage)
    if vtype == VT_LPWSTR:
        (cch,) = struct.unpack_from("<I", body, 0)
        if 4 + cch * 2 > len(body):
            raise OlepsFormatError(
                "VT_LPWSTR payload is truncated inside its property span",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        raw = body[4:4 + cch * 2]
        return raw.decode("utf-16-le")
    if vtype == VT_BSTR:
        (n,) = struct.unpack_from("<I", body, 0)
        if 4 + n > len(body):
            raise OlepsFormatError(
                "VT_BSTR payload is truncated inside its property span",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        return bytes(body[4:4 + n])
    if vtype in (VT_BLOB, VT_STREAM, VT_STORAGE, VT_STREAMED_OBJECT,
                 VT_STORED_OBJECT, VT_BLOB_OBJECT, VT_CF):
        (n,) = struct.unpack_from("<I", body, 0)
        if 4 + n > len(body):
            raise OlepsFormatError(
                f"type 0x{vtype:04X} payload is truncated inside its "
                "property span",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        return RawProperty(vtype, bytes(body[4:4 + n]))
    if vtype == VT_I4:
        (val,) = struct.unpack_from("<i", body, 0)
        return val
    if vtype == VT_I2:
        (val,) = struct.unpack_from("<h", body, 0)
        return val
    if vtype == VT_BOOL:
        (val,) = struct.unpack_from("<H", body, 0)
        if val not in (0x0000, 0xFFFF):
            raise OlepsFormatError(
                f"VT_BOOL has invalid VARIANT_BOOL value 0x{val:04X} "
                "(only 0x0000 and 0xFFFF are legal)",
                stream=stream_name, section=section_index,
                property_id=pid, offset=body_abs,
            )
        return val == 0xFFFF
    if vtype in _FIXED_SIZE or vtype == VT_DECIMAL:
        return RawProperty(vtype, body)
    if vtype & VT_VECTOR:
        return RawProperty(vtype, body)
    return RawProperty(vtype, body)


# --- Encoding ----------------------------------------------------------------


def encode_lpwstr(text: str) -> bytes:
    """Build a VT_LPWSTR TypedPropertyValue (type tag + padded body)."""
    encoded = text.encode("utf-16-le")
    cch = len(encoded) // 2
    body = struct.pack("<I", cch) + encoded
    return struct.pack("<H", VT_LPWSTR) + b"\x00\x00" + body


def encode_i4(value: int) -> bytes:
    if not -(1 << 31) <= value < (1 << 31):
        raise OverflowError("VT_I4 requires a signed 32-bit integer")
    return struct.pack("<Hh", VT_I4, 0) + struct.pack("<i", value)


def encode_bool(value: bool) -> bytes:
    return struct.pack("<HHH", VT_BOOL, 0, 0xFFFF if value else 0x0000)


def encode_editable_value(value: object) -> bytes:
    """Encode one caller-supplied value (str/int/bool)."""
    if isinstance(value, bool):
        return encode_bool(value)
    if isinstance(value, int):
        return encode_i4(value)
    if isinstance(value, str):
        return encode_lpwstr(value)
    raise TypeError(
        "writable custom property values must be str, int or bool; got "
        f"{type(value).__name__}"
    )


def _encode_dictionary(
    names: Dict[int, str],
    behavior_version: int,
) -> bytes:
    """Encode the pid-0 dictionary as a VT_BLOB TypedPropertyValue.

    Behaviour version 1 (the common case): payload starts with a u32 entry
    count; every entry is ``u32 pid, u32 key-length, key bytes``.  Behaviour
    version 0: no entry count and each entry carries only ``u32 pid`` followed
    by a self-describing length-prefixed key string (MS-OLEPS 2.13).
    """
    payload = bytearray()
    if behavior_version >= 1:
        payload += struct.pack("<I", len(names))
    for pid in sorted(names):
        name = names[pid]
        # Dictionary keys are ASCII names per the editor contract; emit them
        # as code-page (single-byte) key strings with one NUL terminator, the
        # layout produced by Windows/Office and read by olefile.
        key = name.encode("ascii") + b"\x00"
        if behavior_version >= 1:
            payload += struct.pack("<II", pid, len(key)) + key
        else:
            # v0 DictionaryEntry: u32 pid + CodePageString (u32 len + bytes).
            payload += struct.pack("<II", pid, len(key)) + key
    blob = struct.pack("<I", len(payload)) + bytes(payload)
    return struct.pack("<HH", VT_BLOB, 0) + blob


def rebuild_user_defined_section(
    section: PropertySection,
    edits: "Dict[str, bytes | None]",
) -> bytes:
    """Apply name-keyed edits and return the new section bytes.

    ``edits`` maps ASCII property name -> encoded TypedPropertyValue bytes,
    or ``None`` for deletion.  Unedited properties keep their exact source
    TPV bytes (including vendor-specific types).
    """
    # Resolve names per MS-OLEPS: case-insensitive, unique within the section.
    name_to_pid: Dict[str, int] = {}
    for pid, name in section.names.items():
        key = name.lower()
        if key in name_to_pid:
            raise OlepsFormatError(
                f"duplicate case-insensitive dictionary name {name!r}"
            )
        name_to_pid[key] = pid

    used_pids = {
        pid for pid in section.properties
        if pid not in (PID_DICTIONARY, PID_CODEPAGE)
    }
    tpv_by_pid: Dict[int, bytes] = {}
    names = dict(section.names)

    # Validate the whole batch before mutating anything.  The service layer
    # normally checks names first; this keeps the codec self-contained too.
    from .errors import PropertyUpdateError

    for raw_name in edits:
        if not isinstance(raw_name, str) or not raw_name:
            raise PropertyUpdateError(
                "property names must be non-empty strings"
            )
        try:
            raw_name.encode("ascii")
        except UnicodeEncodeError as exc:
            raise PropertyUpdateError(
                f"new property name {raw_name!r} must be ASCII"
            ) from exc
        if any(ord(ch) < 0x20 for ch in raw_name):
            raise PropertyUpdateError(
                f"property name {raw_name!r} contains control characters"
            )

    for raw_name, encoded in edits.items():
        key = raw_name.lower()
        existing_pid = name_to_pid.get(key)
        if encoded is None:
            if existing_pid is None:
                from .errors import PropertyUpdateError as _PUE
                raise _PUE(
                    f"cannot delete {raw_name!r}: no such custom property"
                )
            used_pids.discard(existing_pid)
            names.pop(existing_pid, None)
            continue
        if existing_pid is None:
            # Allocate the smallest free pid >= 2.
            new_pid = MIN_CUSTOM_PID
            while new_pid in used_pids or new_pid in names:
                new_pid += 1
            if new_pid > MAX_CUSTOM_PID:
                raise OverflowError("no free property id available")
            used_pids.add(new_pid)
            names[new_pid] = raw_name
            name_to_pid[key] = new_pid
            tpv_by_pid[new_pid] = encoded
        else:
            tpv_by_pid[existing_pid] = encoded

    # Preserve unedited properties byte for byte.
    for pid, prop in section.properties.items():
        if pid in (PID_DICTIONARY, PID_CODEPAGE):
            continue
        if pid in used_pids and pid not in tpv_by_pid:
            assert prop.raw_tpv is not None
            tpv_by_pid[pid] = prop.raw_tpv

    # Keep the source behaviour version: v0 streams stay v0 (their dictionary
    # has no entry-count prefix), v1 streams stay v1.
    behavior = section.behavior_version

    # Lay out: size/count header, identifier table, pid 0 dictionary,
    # pid 1 code page, then all custom properties sorted by pid.
    custom_pids = sorted(p for p in used_pids)
    table_pids = [PID_DICTIONARY, PID_CODEPAGE] + custom_pids
    n_props = len(table_pids)
    table_size = 8 + 8 * n_props

    chunks: List[Tuple[int, bytes]] = []
    cursor = table_size
    # Dictionary.
    dict_tpv = _encode_dictionary(
        {pid: names[pid] for pid in sorted(names) if pid in names},
        behavior,
    )
    cursor = _align4(cursor)
    dict_off = cursor
    chunks.append((PID_DICTIONARY, dict_tpv))
    cursor += len(dict_tpv)
    # Code page (keep the section's original code page; new text is always
    # emitted as VT_LPWSTR so no code-page conversion is ever required).
    cursor = _align4(cursor)
    cp_off = cursor
    cp_tpv = struct.pack("<HHh", VT_I2, 0, section.codepage)
    chunks.append((PID_CODEPAGE, cp_tpv))
    cursor += len(cp_tpv)

    offsets: Dict[int, int] = {
        PID_DICTIONARY: dict_off,
        PID_CODEPAGE: cp_off,
    }
    for pid in custom_pids:
        tpv = tpv_by_pid[pid]
        cursor = _align4(cursor)
        offsets[pid] = cursor
        chunks.append((pid, tpv))
        cursor += len(tpv)

    body = bytearray()
    # Size/count filled in below.
    body += b"\x00\x00\x00\x00" + struct.pack("<I", n_props)
    for pid in table_pids:
        body += struct.pack("<II", pid, offsets[pid])
    # Emit in offset order with 4-byte alignment padding.
    out_cursor = table_size
    for pid, tpv in chunks:
        target = offsets[pid]
        if target > out_cursor:
            body += b"\x00" * (target - out_cursor)
            out_cursor = target
        body += tpv
        out_cursor += len(tpv)

    total_size = _align4(len(body))
    if len(body) < total_size:
        body += b"\x00" * (total_size - len(body))
    struct.pack_into("<I", body, 0, total_size)
    return bytes(body)


def encode_property_set_stream(
    pss: PropertySetStream,
    new_user_section: Optional[bytes],
) -> bytes:
    """Rebuild the whole stream, keeping non-edited sections' original bytes."""
    sections_out: List[Tuple[bytes, bytes]] = []
    for sec in pss.sections:
        if (
            new_user_section is not None
            and sec.fmtid == FMTID_USER_DEFINED_PROPERTIES
        ):
            sections_out.append((sec.fmtid, new_user_section))
        else:
            assert sec.original_bytes is not None
            sections_out.append((sec.fmtid, sec.original_bytes))

    out = bytearray()
    # Rebuild a canonical 28-byte PropertySetStream header (wByteOrder first,
    # then wFormatVersion) regardless of the source's byte layout quirks.
    out += struct.pack(
        "<HHI16sI",
        0xFFFE,
        pss.version,
        pss.os_version,
        pss.clsid,
        len(sections_out),
    )
    first_off = 28 + 20 * len(sections_out)
    offsets: List[int] = []
    cursor = first_off
    bodies: List[bytes] = []
    for _fmtid, body in sections_out:
        offsets.append(cursor)
        bodies.append(body)
        cursor += len(body)
    for (fmtid, _body), off in zip(sections_out, offsets):
        out += fmtid + struct.pack("<I", off)
    for body in bodies:
        if len(out) < first_off:  # pragma: no cover - defensive
            out += b"\x00" * (first_off - len(out))
        out += body
    return bytes(out)
