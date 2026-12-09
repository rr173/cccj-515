#!/usr/bin/env python3
"""Comprehensive self-test for the cfb_props capability.

Run::

    python3 -I /workspace/cfb_props_selftest/run_selftest.py

Coverage:
* round trip of str/int/bool, add/replace/delete, case-insensitive names;
* Windows-1252 and UTF-16 (CP1200) sections, unicode beyond the source code
  page stored as VT_LPWSTR;
* mini stream <-> normal stream transitions across the 4096-byte cutoff;
* verbatim preservation of the built-in section and of unedited vendor
  properties (unknown types / vectors) including pid, name and raw bytes;
* all other CFB stream paths and bytes unchanged, source never mutated,
  destination committed atomically;
* a malformed-stream matrix, every failure located and batch-atomic with no
  output file; same-process reuse after a failure;
* independent cross-reader checks (olefile for the CFB container, a separate
  spec-only OLEPS reader for the property semantics).
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import olefile  # noqa: E402

from cfb_delivery.strict_cfb import StrictCfb  # noqa: E402
from cfb_props import (  # noqa: E402
    DELETE,
    CfbRewriteError,
    OlepsFormatError,
    PropertyUpdateError,
    RawProperty,
    read_custom_properties,
    update_custom_properties,
)
from cfb_props.oleps import (  # noqa: E402
    FMTID_DOCUMENT_SUMMARY_INFORMATION,
    FMTID_USER_DEFINED_PROPERTIES,
    VT_BOOL,
    VT_I4,
    VT_LPSTR,
    VT_LPWSTR,
    parse_property_set_stream,
)
from cfb_props_selftest.fixtures import (  # noqa: E402
    _builtin_section,
    boolean,
    build_summary_stream,
    i4,
    lpstr,
    lpwstr,
    write_minimal_cfb,
)
from cfb_props_selftest.independent_oleps import (  # noqa: E402
    independent_read_user_defined,
)

PASS = 0


def check(cond: bool, label: str) -> None:
    global PASS
    if not cond:
        raise AssertionError(label)
    PASS += 1
    print(f"  ok  {label}")


def sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def dsi_bytes(path: str) -> bytes:
    with StrictCfb.open(path) as c:
        e = c.resolve(("\x05DocumentSummaryInformation",))
        return b"".join(c.open_reader(e).iter_chunks())


def all_other_streams(path: str):
    out = {}
    with StrictCfb.open(path) as c:
        for e in c.entries:
            if e.etype == 2 and e.path is not None and \
                    e.path != ("\x05DocumentSummaryInformation",):
                out[e.path] = b"".join(
                    c.open_reader(e).iter_chunks()
                )
    return out


def main() -> int:
    work = tempfile.mkdtemp(prefix="cfb_props_selftest_")
    print(f"workdir: {work}")

    # ------------------------------------------------------------------ T1
    print("T1 basic add/replace/delete round trip (CP1252)")
    summary = build_summary_stream(
        codepage=1252,
        properties=[
            (2, VT_LPSTR, lpstr("Run-001")),
            (3, VT_I4, i4(123)),
            (4, VT_BOOL, boolean(True)),
            (5, VT_LPWSTR, lpwstr("héllo")),
        ],
        names={2: "RunId", 3: "Count", 4: "Retest", 5: "Uni"},
    )
    src = os.path.join(work, "t1.cfb")
    write_minimal_cfb(src, {
        "\x05DocumentSummaryInformation": summary,
        "Other/stream.bin": b"peer" * 500,
        "empty.txt": b"",
    })
    before = read_custom_properties(src)
    check(before["RunId"].value == "Run-001", "existing LPSTR read")
    check(before["Uni"].value == "héllo", "existing LPWSTR read")
    check(before["Retest"].value is True, "existing bool read")

    dst = os.path.join(work, "t1_out.cfb")
    src_hash = sha(src)
    rep = update_custom_properties(src, {
        "RunId": "RT-2026-00042-é-中文",
        "CalibNo": 4242,
        "Retest": False,
        "Count": DELETE,
    }, dst)
    check(sha(src) == src_hash, "source file byte-identical after edit")
    check(set(rep.added) == {"CalibNo"}, "report added")
    check(set(rep.replaced) == {"Retest", "RunId"}, "report replaced")
    check(set(rep.deleted) == {"Count"}, "report deleted")
    check("Count" not in read_custom_properties(dst), "deleted property gone")

    props = read_custom_properties(dst)
    check(props["RunId"].type == VT_LPWSTR
          and props["RunId"].value == "RT-2026-00042-é-中文",
          "replaced unicode text as VT_LPWSTR")
    check(props["CalibNo"].type == VT_I4 and props["CalibNo"].value == 4242,
          "new VT_I4")
    check(props["Retest"].type == VT_BOOL and props["Retest"].value is False,
          "bool replaced to false")
    check(props["Uni"].value == "héllo", "untouched property kept")
    check(all_other_streams(src) == all_other_streams(dst),
          "all other streams byte-identical")

    # independent spec reader agrees
    indep = independent_read_user_defined(dsi_bytes(dst))
    check(indep["RunId"] == (VT_LPWSTR, "RT-2026-00042-é-中文"),
          "independent reader: RunId")
    check(indep["CalibNo"] == (VT_I4, 4242), "independent reader: CalibNo")
    check(indep["Retest"] == (VT_BOOL, False), "independent reader: bool")
    ole = olefile.OleFileIO(dst)
    check(ole.exists("Other/stream.bin") and ole.exists("empty.txt"),
          "olefile opens the output and sees every path")

    # ------------------------------------------------------------------ T2
    print("T2 unicode beyond source code page; CP1200 section")
    uni = build_summary_stream(
        codepage=1200,
        properties=[
            (2, VT_LPWSTR, lpwstr("日本語-ε")),
            (3, VT_I4, i4(-7)),
        ],
        names={2: "Label", 3: "N"},
    )
    src2 = os.path.join(work, "t2.cfb")
    write_minimal_cfb(src2, {"\x05DocumentSummaryInformation": uni})
    dst2 = os.path.join(work, "t2_out.cfb")
    update_custom_properties(src2, {"N": 8, "Added": "Ωmega-Ω"}, dst2)
    p2 = read_custom_properties(dst2)
    check(p2["Label"].value == "日本語-ε" and p2["Label"].type == VT_LPWSTR,
          "CP1200 existing unicode preserved")
    check(p2["N"].value == 8, "CP1200 int edited")
    check(p2["Added"].value == "Ωmega-Ω" and p2["Added"].type == VT_LPWSTR,
          "new unicode beyond any ANSI code page stored as LPWSTR")
    indep2 = independent_read_user_defined(dsi_bytes(dst2))
    check(indep2["Added"][1] == "Ωmega-Ω", "independent reader unicode")

    # ------------------------------------------------------------------ T3
    print("T3 mini <-> normal 4096-byte cutoff transitions")
    small_sum = build_summary_stream(
        properties=[(2, VT_LPSTR, lpstr("R1"))], names={2: "RunId"})
    src3 = os.path.join(work, "t3.cfb")
    write_minimal_cfb(src3, {
        "\x05DocumentSummaryInformation": small_sum,
        "big.bin": b"P" * 4800,
        "mini2.bin": b"x" * 100,
    })
    with StrictCfb.open(src3) as c:
        check(c.resolve(("\x05DocumentSummaryInformation",)).is_mini,
              "source DSI starts as mini stream")
    dst3 = os.path.join(work, "t3_grown.cfb")
    long_text = "复测-é🎉" * 400  # 2000 chars / 4000+ UTF-16 bytes + overhead
    update_custom_properties(src3, {"RunId": long_text}, dst3)
    with StrictCfb.open(dst3) as c:
        e = c.resolve(("\x05DocumentSummaryInformation",))
        check((not e.is_mini) and e.size >= 4096,
              "grown DSI reclassified as normal stream")
        check(b"".join(c.open_reader(c.resolve(("big.bin",))).iter_chunks())
              == b"P" * 4800, "normal peer intact after growth")
        check(b"".join(c.open_reader(c.resolve(("mini2.bin",))).iter_chunks())
              == b"x" * 100, "mini peer intact after growth")
    check(read_custom_properties(dst3)["RunId"].value == long_text,
          "long text readable after growth")
    dst3b = os.path.join(work, "t3_shrunk.cfb")
    update_custom_properties(dst3, {"RunId": "r"}, dst3b)
    with StrictCfb.open(dst3b) as c:
        check(c.resolve(("\x05DocumentSummaryInformation",)).is_mini,
              "shrunk DSI reclassified back to mini stream")
    olefile.OleFileIO(dst3).close()
    olefile.OleFileIO(dst3b).close()
    check(True, "both cutoff-crossing files open in olefile")

    # ------------------------------------------------------------------ T4
    print("T4 built-in section bytes preserved exactly")
    custom_builtin = _builtin_section()
    sum4 = build_summary_stream(
        builtin_section=custom_builtin,
        properties=[(2, VT_LPSTR, lpstr("R1"))], names={2: "RunId"})
    src4 = os.path.join(work, "t4.cfb")
    write_minimal_cfb(src4, {"\x05DocumentSummaryInformation": sum4})
    dst4 = os.path.join(work, "t4_out.cfb")
    update_custom_properties(src4, {"RunId": "z"}, dst4)

    def builtin_bytes(path):
        pss = parse_property_set_stream(dsi_bytes(path))
        for s in pss.sections:
            if s.fmtid == FMTID_DOCUMENT_SUMMARY_INFORMATION:
                return s.original_bytes
        raise AssertionError("no builtin section")

    check(builtin_bytes(src4) == builtin_bytes(dst4),
          "built-in summary section byte-identical")

    # ------------------------------------------------------------------ T5
    print("T5 vendor unknown types / vectors retained verbatim")
    vendor_vector = (
        struct.pack("<I", 2)
        + struct.pack("<HHi", VT_I4, 0, 4242)
        + struct.pack("<HHQ", 0x0600, 0, 99)   # unmodelled element type
    )
    vendor_stream = struct.pack("<I", 10) + b"VENDOR\x00\x00\x00\x00"
    sum5 = build_summary_stream(
        properties=[
            (2, VT_LPSTR, lpstr("Run-001")),
            (3, VT_I4, i4(7)),
            (4, 0x100C, vendor_vector),
            (5, 0x0044, vendor_stream),
        ],
        names={2: "RunId", 3: "Count", 4: "VendorVec", 5: "VendorStream"},
    )
    src5 = os.path.join(work, "t5.cfb")
    write_minimal_cfb(src5, {
        "\x05DocumentSummaryInformation": sum5,
        "data.bin": b"\xde\xad" * 1000,
    })
    before_sec = parse_property_set_stream(dsi_bytes(src5)).user_defined
    dst5 = os.path.join(work, "t5_out.cfb")
    update_custom_properties(src5, {
        "RunId": "RT-LONG-é🎉" * 200,   # crosses 4096
        "Count": 99,
        "VendorStream": DELETE,
    }, dst5)
    after_sec = parse_property_set_stream(dsi_bytes(dst5)).user_defined
    bv = before_sec.properties[4]
    av = after_sec.properties[4]
    check(av.property_id == 4 and av.name == "VendorVec"
          and av.type == 0x100C, "vendor vector pid/name/type retained")
    check(av.raw_tpv == bv.raw_tpv, "vendor vector raw TPV bytes identical")
    check(isinstance(av.value, RawProperty)
          and av.value.raw == vendor_vector,
          "vendor vector value retained as RawProperty")
    check("VendorStream"
          not in {p.name for p in after_sec.properties.values()},
          "deleted vendor property gone")
    props5 = read_custom_properties(dst5)
    check(props5["Count"].value == 99, "common int edited alongside vendor")
    check(isinstance(props5["VendorVec"].value, RawProperty),
          "vendor prop surfaces as raw through the read API")
    check(all_other_streams(src5) == all_other_streams(dst5),
          "peer streams identical in vendor scenario")
    indep5 = independent_read_user_defined(dsi_bytes(dst5))
    check(indep5["VendorVec"][0] == 0x100C
          and indep5["VendorVec"][1][0] == "RAW",
          "independent reader keeps vendor vector raw")

    # ------------------------------------------------------------------ T6
    print("T6 malformed stream matrix: located errors, no output, reuse")
    base = build_summary_stream(
        properties=[(2, VT_LPSTR, lpstr("R1")), (3, VT_I4, i4(5))],
        names={2: "RunId", 3: "Count"})
    uoff = struct.unpack_from("<I", base, 28 + 20 + 16)[0]
    rows = [struct.unpack_from("<II", base, uoff + 8 + 8 * k)
            for k in range(struct.unpack_from("<I", base, uoff + 4)[0])]
    row_of = {pid: k for k, (pid, _) in enumerate(rows)}

    def malformed(label: str, raw: bytes):
        p = os.path.join(work, f"bad_{label}.cfb")
        write_minimal_cfb(
            p, {"\x05DocumentSummaryInformation": raw, "peer": b"q"})
        out = os.path.join(work, f"bad_{label}_out.cfb")
        sentinel = os.path.join(work, f"sent_{label}")
        open(sentinel, "wb").write(b"KEEP")
        try:
            update_custom_properties(p, {"RunId": "z"}, out)
        except OlepsFormatError as e:
            check(not os.path.exists(out), f"{label}: no output created")
            check(open(sentinel, "rb").read() == b"KEEP",
                  f"{label}: existing files untouched")
            check("section" in str(e) or "offset" in str(e)
                  or "stream" in str(e), f"{label}: error is located ({e})")
            return
        raise AssertionError(f"{label}: should have failed")

    raw = bytearray(base)
    struct.pack_into("<I", raw, uoff, 99999)
    malformed("section_oversize", bytes(raw))

    raw = bytearray(base)
    struct.pack_into("<I", raw, uoff + 8 + 8 + 4, 99999)
    malformed("prop_out_of_range", bytes(raw))

    raw = bytearray(base)
    pid2_off = dict(rows)[2]
    struct.pack_into(
        "<I", raw, uoff + 8 + 8 * row_of[3] + 4, pid2_off)
    malformed("overlapping_properties", bytes(raw))

    raw = bytearray(base)
    struct.pack_into("<I", raw, uoff + dict(rows)[2] + 4, 9999)
    malformed("truncated_lpstr", bytes(raw))

    bad_vec = struct.pack("<I", 10) + struct.pack("<i", 1)
    malformed("truncated_vector", build_summary_stream(
        properties=[(2, 0x1003, bad_vec)], names={2: "V"}))

    malformed("dictionary_orphan", build_summary_stream(
        properties=[(3, VT_I4, i4(5))],
        names={2: "Ghost", 3: "Count"}))
    malformed("unnamed_property", build_summary_stream(
        properties=[(2, VT_LPSTR, lpstr("R1")), (3, VT_I4, i4(5))],
        names={2: "RunId"}))

    raw = bytearray(base)
    struct.pack_into("<H", raw, 0, 0x1234)
    malformed("bad_byte_order", bytes(raw))

    raw = bytearray(base)
    struct.pack_into("<I", raw, uoff + dict(rows)[0] + 4, 9999)
    malformed("dictionary_blob_truncated", bytes(raw))

    bad_w = struct.pack("<I", 50) + "ab".encode("utf-16-le")
    malformed("truncated_lpwstr", build_summary_stream(
        properties=[(2, VT_LPWSTR, bad_w)], names={2: "W"}))
    malformed("truncated_overall", base[:60])

    # duplicate pid rows, hand built
    dup_rows = [(0, 0), (1, 0), (2, 0), (2, 0)]
    sec = bytearray(struct.pack("<II", 0, len(dup_rows)))
    body = bytearray()
    cursor = 8 + 8 * len(dup_rows)
    for pid, val in dup_rows:
        sec += struct.pack("<II", pid, cursor)
        body += struct.pack("<HHI", VT_I4, 0, val)
        cursor += 8
    sec += body
    struct.pack_into("<I", sec, 0, len(sec))
    hdr = struct.pack("<HHI16sI", 0xFFFE, 1, 0x20006, b"\x00" * 16, 2)
    blob = bytearray(hdr)
    cur = len(hdr) + 40
    for fmt, b in ((FMTID_DOCUMENT_SUMMARY_INFORMATION, _builtin_section()),
                   (FMTID_USER_DEFINED_PROPERTIES, bytes(sec))):
        blob += fmt + struct.pack("<I", cur)
        cur += len(b)
    blob += _builtin_section() + bytes(sec)
    malformed("duplicate_pid", bytes(blob))

    # same-process reuse: legal record still works after the failures
    good = os.path.join(work, "reuse_good.cfb")
    write_minimal_cfb(good, {
        "\x05DocumentSummaryInformation": build_summary_stream(
            properties=[(2, VT_LPSTR, lpstr("R"))], names={2: "RunId"})})
    reuse_out = os.path.join(work, "reuse_out.cfb")
    update_custom_properties(good, {"RunId": "recovered"}, reuse_out)
    check(read_custom_properties(reuse_out)["RunId"].value == "recovered",
          "process still handles legal records after malformed inputs")

    # ------------------------------------------------------------------ T7
    print("T7 batch validation and destination contracts")
    g = os.path.join(work, "t7.cfb")
    write_minimal_cfb(g, {
        "\x05DocumentSummaryInformation": build_summary_stream(
            properties=[(2, VT_LPSTR, lpstr("R"))], names={2: "RunId"})})

    def expect_pue(label, batch):
        try:
            update_custom_properties(g, batch, os.path.join(work, "x.cfb"))
        except PropertyUpdateError:
            check(True, f"{label} rejected")
            return
        raise AssertionError(label)

    expect_pue("delete missing", {"Nope": DELETE})
    expect_pue("int out of range", {"X": 1 << 40})
    expect_pue("non-ascii name", {"X名": 1})
    expect_pue("empty batch", {})
    expect_pue("float value", {"X": 3.14})
    expect_pue("empty name", {"": 1})
    expect_pue("case-colliding same property",
               {"RunId": "a", "runid": "b"})
    expect_pue("case-colliding new names", {"New": 1, "NEW": 2})

    try:
        update_custom_properties(g, {"RunId": "x"}, g)
    except CfbRewriteError:
        check(True, "source == destination rejected")
    else:
        raise AssertionError("same-file should be rejected")

    existing = os.path.join(work, "existing.cfb")
    write_minimal_cfb(existing, {"keep": b"original"})
    keep_bytes = open(existing, "rb").read()
    bad = os.path.join(work, "t7_bad.cfb")
    write_minimal_cfb(bad, {"\x05DocumentSummaryInformation": base[:60]})
    try:
        update_custom_properties(bad, {"RunId": "x"}, existing)
    except OlepsFormatError:
        pass
    check(open(existing, "rb").read() == keep_bytes,
          "pre-existing destination preserved on failure")
    check(not [f for f in os.listdir(work)
               if f.startswith(".cfb-props-")],
          "no temporary files left behind")

    # ------------------------------------------------------------------ T8
    print("T8 v0 behaviour version and case-insensitive name rules")
    v0 = build_summary_stream(
        version=0,
        properties=[(2, VT_LPSTR, lpstr("old"))], names={2: "RunId"})
    v0p = os.path.join(work, "v0.cfb")
    write_minimal_cfb(v0p, {"\x05DocumentSummaryInformation": v0})
    v0o = os.path.join(work, "v0_out.cfb")
    update_custom_properties(v0p, {"RunId": "new-é", "Extra": 9}, v0o)
    p8 = read_custom_properties(v0o)
    check(p8["RunId"].value == "new-é" and p8["Extra"].value == 9,
          "v0 dictionary parsed and edited")
    check(parse_property_set_stream(dsi_bytes(v0o)).version == 0,
          "stream behaviour version preserved")
    co = os.path.join(work, "case.cfb")
    update_custom_properties(g, {"runid": "CASE"}, co)
    check("RunId" in read_custom_properties(co)
          and read_custom_properties(co)["RunId"].value == "CASE",
          "case-insensitive match keeps original name spelling")

    # ------------------------------------------------------------------ T9
    print("T9 nested storage tree fully preserved")
    streams = {
        "\x05DocumentSummaryInformation": sum5,
        "Calib/offset.bin": bytes(range(256)) * 8,
        "Calib/nested/deep.bin": b"deep" * 300,
        "Waveforms/raw.wav": b"WAVE" * 2000,
        "root.txt": b"root",
        "empty": b"",
    }
    src9 = os.path.join(work, "t9.cfb")
    write_minimal_cfb(src9, streams)
    dst9 = os.path.join(work, "t9_out.cfb")
    update_custom_properties(src9, {"NewProp": True, "Num": -5}, dst9)
    with StrictCfb.open(src9) as a, StrictCfb.open(dst9) as b:
        pa = {e.path: e.etype for e in a.entries if e.path is not None}
        pb = {e.path: e.etype for e in b.entries if e.path is not None}
        check(pa == pb, "full directory path set identical")
        for path in pa:
            if path == ("\x05DocumentSummaryInformation",):
                continue
            if pa[path] == 2:
                ba = b"".join(a.open_reader(a.resolve(path)).iter_chunks())
                bb = b"".join(b.open_reader(b.resolve(path)).iter_chunks())
                check(ba == bb, f"bytes preserved: {'/'.join(path)}")
    olefile.OleFileIO(dst9).close()
    check(True, "nested-tree output opens in olefile")

    # ------------------------------------------------------------------ T10
    print("T10 real Office document (lenient real-world input)")
    real = "/workspace/tests/images/test-ole-file.doc"
    if os.path.exists(real):
        h = sha(real)
        pss = parse_property_set_stream(dsi_bytes(real))
        check(pss.version == 0 and len(pss.sections) == 1,
              "real doc property stream strictly parsed")
        check(read_custom_properties(real) == {},
              "real doc without custom section reads as empty")
        try:
            update_custom_properties(
                real, {"X": 1}, os.path.join(work, "doc_out.cfb"))
        except PropertyUpdateError:
            check(True, "editing a section-less stream is a clean error")
        check(sha(real) == h, "real doc never modified")

    print(f"\nALL {PASS} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
