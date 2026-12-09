#!/usr/bin/env python3
"""Comprehensive self-verification for cfb_delivery.

Runs entirely against fixtures under /tmp/cfb_selftest/run-<pid> and uses the
workspace olefile checkout as an independent CFB reader to cross-check every
delivered file.  Exit code 0 only if every check passes.
"""

from __future__ import annotations

import hashlib
import glob
import json
import os
import shutil
import struct
import subprocess
import sys
import traceback

WORKSPACE = "/workspace"
sys.path.insert(0, WORKSPACE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cfb_factory as fac  # noqa: E402
from cfb_delivery import deliver, CfbFormatError, PathSelectionError, OutputError  # noqa: E402
from cfb_delivery.strict_cfb import StrictCfb  # noqa: E402

RUN_DIR = f"/tmp/cfb_selftest/run-{os.getpid()}"
shutil.rmtree(RUN_DIR, ignore_errors=True)
os.makedirs(RUN_DIR, exist_ok=True)

PASS = 0
FAIL = 0
FAILURES = []


def check(cond: bool, msg: str) -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {msg}")
    else:
        FAIL += 1
        FAILURES.append(msg)
        print(f"  FAIL  {msg}")


def section(name: str) -> None:
    print(f"\n=== {name} ===")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ole_read(path: str, segments) -> bytes:
    import olefile  # from /workspace via sys.path
    ole = olefile.OleFileIO(path)
    try:
        return ole.openstream(list(segments)).read()
    finally:
        ole.close()


def ole_list(path: str):
    import olefile
    ole = olefile.OleFileIO(path)
    try:
        return [tuple(p) for p in ole.listdir(streams=True, storages=True)]
    finally:
        ole.close()


def raw_contains(path: str, needles) -> bool:
    data = open(path, "rb").read()
    return any(n in data for n in needles)


def utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


# ---------------------------------------------------------------------------
# Test 1: rich fixture functional delivery + leakage suppression
# ---------------------------------------------------------------------------

def test_rich_delivery():
    section("T1 rich fixture: subset delivery, bytes, tree, leakage scan")
    rich = os.path.join(RUN_DIR, "rich.cfb")
    b = fac.make_rich_fixture(rich)
    src_hash_before = sha256_file(rich)

    out = os.path.join(RUN_DIR, "rich-delivered.cfb")
    approved = [
        ["Calibration", "offset.bin"],
        ["Calibration", "params.json"],
        ["waveform.bin"],
    ]
    report = deliver(rich, approved, out)
    check(os.path.exists(out), "recipient file created")
    check(len(report.entries) == 3, f"report lists 3 entries (got {len(report.entries)})")
    check(report.verified, "read-back verification ran and passed")
    check(sha256_file(rich) == src_hash_before, "source CFB unchanged after delivery")

    # Independent reader: olefile must open the output without fatal defects.
    try:
        out_list = set(ole_list(out))
        expected_list = {
            ("Calibration",),
            ("Calibration", "offset.bin"),
            ("Calibration", "params.json"),
            ("waveform.bin",),
        }
        check(out_list == expected_list,
              f"olefile directory exactly matches approved+ancestors: {sorted(out_list)}")
    except Exception as exc:
        check(False, f"olefile opened output: {type(exc).__name__}: {exc}")
        traceback.print_exc()
        return

    # Byte equality against the independent olefile reader of the source.
    for seg in approved:
        try:
            src_bytes = ole_read(rich, seg)
            dst_bytes = ole_read(out, seg)
            check(src_bytes == dst_bytes,
                  f"olefile byte-equal along original path {'/'.join(seg)} "
                  f"({len(dst_bytes)} bytes)")
        except Exception as exc:
            check(False, f"compare {'/'.join(seg)}: {type(exc).__name__}: {exc}")

    # Our own strict parser on the output.
    with StrictCfb.open(out) as cfb:
        paths = {p for p, t, s in cfb.enumerate_paths()}
        check(paths == {("Calibration",), ("Calibration", "offset.bin"),
                        ("Calibration", "params.json"), ("waveform.bin",)},
              "strict parser sees exactly the permitted tree")

    # Raw-byte leakage scan of the delivered file.
    forbidden_ascii = [
        fac.SECRET_FREE, fac.SECRET_SLACK, fac.SECRET_UNAPPROVED,
        b"SECRET-FREE-SPACE-MARKER", b"SECRET-STREAM-SLACK",
        b"UNAPPROVED-TAIL", b"KEYDATA",
    ]
    forbidden_utf16 = [
        utf16(fac.SECRET_ABANDONED_NAME),
        utf16("SecretVault"), utf16("keys.dat"), utf16("hidden.wav"),
        utf16("SECRET_ABANDONED_STREAM_NAME"),
    ]
    leaked = [n for n in forbidden_ascii + forbidden_utf16
              if raw_contains(out, [n])]
    check(not leaked, f"no forbidden markers/names in output raw bytes (leaked={leaked[:3]})")

    # The approved waveform's distinctive nonzero segments must be present.
    wav = ole_read(out, ["waveform.bin"])
    check(len(wav) == 307323, f"waveform exact length {len(wav)}")
    check(wav[0:8] != b"\x00" * 8 and b"WAVESEG" not in wav[:16],
          "waveform payload content preserved (first bytes non-zero pattern)")
    check(wav[65536 + 0] == 0xA0, "multi-segment non-zero sample at 64KiB preserved")

    # `file` recognizes the output as a CFB.
    try:
        proc = subprocess.run(["file", out], capture_output=True, text=True, timeout=30)
        check("Composite Document" in proc.stdout or "OLE" in proc.stdout,
              f"file(1) recognizes output as CFB: {proc.stdout.strip()}")
    except Exception as exc:
        check(False, f"file(1) check failed: {exc}")


# ---------------------------------------------------------------------------
# Test 2: real olefile test fixture with control-char names and boundaries
# ---------------------------------------------------------------------------

def test_real_doc():
    section("T2 real Word .doc: control-char mini stream + 4096 boundary streams")
    src = "/workspace/tests/images/test-ole-file.doc"
    out = os.path.join(RUN_DIR, "doc-delivered.cfb")
    approved = [["\x01CompObj"], ["WordDocument"], ["1Table"]]
    report = deliver(src, approved, out)
    check(len(report.entries) == 3, "3 streams delivered from real .doc")
    out_list = set(ole_list(out))
    check(out_list == {("\x01CompObj",), ("WordDocument",), ("1Table",)},
          f"output listing exact: {sorted(out_list)}")
    for seg in approved:
        a = ole_read(src, seg)
        b = ole_read(out, seg)
        check(a == b, f"real fixture bytes equal for {seg[0]!r} ({len(b)})")
    # Unapproved names/content must be absent.
    check(not raw_contains(out, [utf16("\x05SummaryInformation"),
                                 utf16("\x05DocumentSummaryInformation")]),
          "unapproved SummaryInformation names absent from raw output")
    summ = ole_read(src, ["\x05SummaryInformation"])
    probe = summ[100:200]
    check(not raw_contains(out, [probe]), "unapproved SummaryInformation content absent")


# ---------------------------------------------------------------------------
# Test 3: selection errors and case rules
# ---------------------------------------------------------------------------

def test_selection_errors():
    section("T3 missing path / storage path / case-insensitive matching")
    rich = os.path.join(RUN_DIR, "rich.cfb")
    out = os.path.join(RUN_DIR, "sel-out.cfb")

    bad_cases = [
        (["Calibration", "Missing.bin"], "not found", "segments"),
        (["Nope", "thing"], "not found", "segments"),
        ([""], "empty", "segments"),
        ("Calibration//offset.bin", "empty segment", "string"),
    ]
    for bad, kw, form in bad_cases:
        spec = [bad] if form == "segments" else bad
        try:
            deliver(rich, spec, out)
            check(False, f"expected PathSelectionError for {bad}")
        except PathSelectionError as exc:
            check(kw in str(exc).lower() or kw in str(exc),
                  f"missing/invalid path rejected with reason ({kw}): {str(exc)[:120]}")
        check(not os.path.exists(out), f"no recipient created for bad path {bad}")

    try:
        deliver(rich, [["Calibration"]], out)
        check(False, "storage path must be rejected")
    except PathSelectionError as exc:
        check("storage" in str(exc).lower(), f"storage path explicitly rejected: {str(exc)[:140]}")
    check(not os.path.exists(out), "no recipient created when selecting a storage")

    # Case-insensitive match; source casing preserved in output.
    out2 = os.path.join(RUN_DIR, "case-out.cfb")
    report = deliver(rich, [["calibration", "OFFSET.BIN"], ["WAVEFORM.BIN"]], out2)
    check(len(report.entries) == 2, "case-variant paths matched")
    lst = set(ole_list(out2))
    check(lst == {("Calibration",), ("Calibration", "offset.bin"), ("waveform.bin",)},
          f"source canonical names preserved in output: {sorted(lst)}")
    check(ole_read(rich, ["Calibration", "offset.bin"])
          == ole_read(out2, ["Calibration", "offset.bin"]),
          "case-matched stream bytes correct")

    # Native CFB/Win32 backslash separator in string form.
    out3 = os.path.join(RUN_DIR, "backslash-out.cfb")
    r3 = deliver(rich, "Calibration\\offset.bin", out3)
    check(len(r3.entries) == 1 and os.path.exists(out3),
          "backslash-separated CFB path accepted as equivalent")
    check(ole_read(rich, ["Calibration", "offset.bin"])
          == ole_read(out3, ["Calibration", "offset.bin"]),
          "backslash path delivers correct bytes")


# ---------------------------------------------------------------------------
# Malformed fixture construction
# ---------------------------------------------------------------------------

def _write_defect_fixture(kind: str) -> str:
    path = os.path.join(RUN_DIR, f"defect-{kind}.cfb")
    b = fac.CfbBuilder()
    payload = (b"defect-fixture-payload-" * 40)  # 960 B -> mini? <4096 yes
    ids = b.add_payload_chain(payload, name="s1")
    b.add_mini_packed([(b"mini-one", b"\x00")])
    if kind == "fat-oob":
        b.fat_overrides[ids[0]] = 0x000FFFFF
    elif kind == "chain-cycle":
        # Need at least two chain sectors: make payload > 512.
        pass
    elif kind == "overlap":
        pass
    b.add_dir_record(fac.dir_entry("Root Entry", 5, 0, child=1,
                                   start=b.root_start, size=b.root_size))
    b.add_dir_record(fac.dir_entry("Stream1", 2, 1, color=1,
                                   start=ids[0], size=len(payload)))
    b.save(path)

    if kind == "chain-cycle":
        b2 = fac.CfbBuilder()
        data = bytes((i & 0xFF for i in range(5000)))  # 10 sectors, >= cutoff
        cids = b2.add_payload_chain(data, name="cyc")
        b2.fat_overrides[cids[1]] = cids[2]
        b2.fat_overrides[cids[2]] = cids[1]  # loop between sectors 1 and 2
        b2.add_dir_record(fac.dir_entry("Root Entry", 5, 0, child=1))
        b2.add_dir_record(fac.dir_entry("CycleStream", 2, 1, color=1,
                                        start=cids[0], size=len(data)))
        b2.save(path)
    elif kind == "overlap":
        b2 = fac.CfbBuilder()
        # Two 4096-byte normal streams (8 sectors each, exactly at the mini
        # cutoff boundary) sharing their final sector.
        priv_a = [b2.add_sector(f"A-private-{i}".encode().ljust(512, b"\x00"))
                  for i in range(7)]
        priv_b = [b2.add_sector(f"B-private-{i}".encode().ljust(512, b"\x00"))
                  for i in range(7)]
        shared = b2.add_sector(b"SHARED-ALLOCATION-UNIT".ljust(512, b"\x00"))
        chain_a = priv_a + [shared]
        chain_b = priv_b + [shared]
        b2.chains["streamA"] = chain_a
        b2.chains["streamB"] = chain_b
        b2.add_dir_record(fac.dir_entry("Root Entry", 5, 0, child=1))
        b2.add_dir_record(fac.dir_entry("A", 2, 1, color=1,
                                        start=chain_a[0], size=4096))
        b2.add_dir_record(fac.dir_entry("B", 2, 2, color=1,
                                        start=chain_b[0], size=4096))
        b2.save(path)
    elif kind == "bad-dir-start":
        b3 = fac.CfbBuilder()
        ids3 = b3.add_payload_chain(b"x" * 100, name="s")
        b3.header_overrides["first_dir"] = 999999
        b3.add_dir_record(fac.dir_entry("Root Entry", 5, 0, child=1))
        b3.add_dir_record(fac.dir_entry("S", 2, 1, start=ids3[0], size=100))
        b3.save(path)
    elif kind == "difat-oob":
        b4 = fac.CfbBuilder()
        ids4 = b4.add_payload_chain(b"x" * 100, name="s")
        b4.header_difat_overrides[0] = 999999
        b4.add_dir_record(fac.dir_entry("Root Entry", 5, 0, child=1))
        b4.add_dir_record(fac.dir_entry("S", 2, 1, start=ids4[0], size=100))
        b4.save(path)
    elif kind == "dir-cycle":
        b5 = fac.CfbBuilder()
        ids5 = b5.add_payload_chain(b"x" * 4200, name="s")  # normal stream
        recs = [fac.dir_entry("Root Entry", 5, 0, child=1)]
        for i in range(9):  # 10 records -> 3 directory sectors
            recs.append(fac.dir_entry(f"E{i}", 2, 1 + i, color=1,
                                      start=ids5[0], size=4200))
        for r in recs:
            b5.add_dir_record(r)
        b5.save(path)
        # Patch the directory chain's first FAT pointer to self, using the
        # geometry recorded by the builder (no parse of the pre-patch file).
        d0 = b5._dir_chain_ids[0]
        fat_sec_id = b5._fat_sector_ids[d0 // 128]
        with open(path, "r+b") as fh:
            off = (fat_sec_id + 1) * 512 + (d0 % 128) * 4
            fh.seek(off)
            fh.write(struct.pack("<I", d0))  # self-loop in directory chain
    elif kind == "bad-magic":
        good = os.path.join(RUN_DIR, "tiny-good.cfb")
        fac.make_tiny_good(good)
        shutil.copy(good, path)
        with open(path, "r+b") as fh:
            fh.seek(0)
            fh.write(b"\x00\x00\x00\x00")
    elif kind == "short-header":
        good = os.path.join(RUN_DIR, "tiny-good.cfb")
        fac.make_tiny_good(good)
        with open(good, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:200])
    elif kind == "trunc-aligned":
        good = os.path.join(RUN_DIR, "tiny-good2.cfb")
        fac.make_tiny_good(good)
        with open(good, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:-512])
    elif kind == "trunc-unaligned":
        good = os.path.join(RUN_DIR, "tiny-good3.cfb")
        fac.make_tiny_good(good)
        with open(good, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:-700])
    elif kind == "unapproved-cycle":
        # Rich fixture with a cycle planted in the UNAPPROVED hidden.wav chain.
        rp = os.path.join(RUN_DIR, "rich-base.cfb")
        fac.make_rich_fixture(rp)
        _plant_unapproved_cycle(rp)
        shutil.copy(rp, path)
    return path


def _plant_unapproved_cycle(path: str) -> None:
    """Mutate hidden.wav chain (sid6 record start) to create a back-edge."""
    with StrictCfb.open(path) as cfb:
        hidden = next(e for e in cfb.entries if e.name == "hidden.wav")
        chain = list(hidden.chain)
        fat = cfb.fat
        target_index = chain[3]
        back_value = chain[1]
        # Locate the FAT sector that holds fat[target_index].
        fat_locations = cfb.fat_locations
        slot = target_index // 128
        fat_sec_id = fat_locations[slot]
    with open(path, "r+b") as fh:
        off = (fat_sec_id + 1) * 512 + (target_index % 128) * 4
        fh.seek(off)
        fh.write(struct.pack("<I", back_value))


EXPECTED_KEYWORDS = {
    "bad-magic": ["magic"],
    "short-header": ["512", "header"],
    "trunc-aligned": ["outside", "truncat", "DIFAT", "FAT"],
    "trunc-unaligned": ["multiple", "truncat"],
    "fat-oob": ["outside", "range", "allocation table"],
    "chain-cycle": ["cycle"],
    "overlap": ["overlap"],
    "bad-dir-start": ["directory sector", "outside"],
    "difat-oob": ["DIFAT", "outside"],
    "dir-cycle": ["cycle"],
    "unapproved-cycle": ["cycle"],
}


def test_malformed_matrix_and_atomicity():
    section("T4 malformed matrix: rejection reasons, recipient preservation, reuse")
    kinds = list(EXPECTED_KEYWORDS.keys())
    sentinel = b"ORIGINAL-RECIPIENT-CONTENT-MUST-REMAIN-UNCHANGED-0123456789"

    for kind in kinds:
        path = _write_defect_fixture(kind)
        recipient = os.path.join(RUN_DIR, f"recipient-{kind}.cfb")
        with open(recipient, "wb") as fh:
            fh.write(sentinel)
        before = sha256_file(recipient)
        tmp_glob = os.path.join(RUN_DIR, ".cfb-delivery-*.tmp")
        try:
            deliver(path, [["Stream1"] if kind not in
                    ("unapproved-cycle", "overlap", "dir-cycle",
                     "bad-dir-start", "difat-oob", "bad-magic",
                     "short-header", "trunc-aligned", "trunc-unaligned",
                     "chain-cycle") else ["Anything"]],
                    recipient)
            check(False, f"{kind}: malformed file was ACCEPTED")
        except CfbFormatError as exc:
            msg = str(exc)
            kws = EXPECTED_KEYWORDS[kind]
            ok = any(k.lower() in msg.lower() for k in kws)
            check(ok, f"{kind}: rejected with reason containing {kws} -> {msg[:160]}")
        except PathSelectionError as exc:
            # For some defects selection may happen after validation; but our
            # pipeline validates first, so a format error is expected.
            check(False, f"{kind}: wrong exception PathSelectionError: {exc}")
        except Exception as exc:
            check(False, f"{kind}: unexpected {type(exc).__name__}: {exc}")
            traceback.print_exc()
        after = sha256_file(recipient)
        check(after == before and open(recipient, "rb").read() == sentinel,
              f"{kind}: existing recipient preserved byte-for-byte")
        leftovers = glob.glob(tmp_glob)
        check(not leftovers, f"{kind}: no temp files left behind ({leftovers})")

        # Absent-recipient variant: no file may be created at the target path.
        absent = os.path.join(RUN_DIR, f"absent-{kind}.cfb")
        try:
            deliver(path, [["x"]], absent)
            check(False, f"{kind}: accepted on absent-recipient run")
        except CfbFormatError:
            pass
        except Exception:
            pass
        check(not os.path.exists(absent), f"{kind}: no new recipient file created on failure")

    # Same-process recovery: malformed -> legal -> malformed -> legal.
    good = os.path.join(RUN_DIR, "reuse-good.cfb")
    fac.make_tiny_good(good)
    bad = _write_defect_fixture("bad-magic")
    seq = [
        (bad, False), (good, True), (os.path.join(RUN_DIR, "defect-chain-cycle.cfb"), False),
        (good, True), (os.path.join(RUN_DIR, "rich.cfb"), True),
    ]
    for i, (p, should_ok) in enumerate(seq):
        out = os.path.join(RUN_DIR, f"reuse-out-{i}.cfb")
        try:
            r = deliver(p, [["Stream1"]] if "tiny" in p or p.endswith("reuse-good.cfb")
                        else [["Calibration", "offset.bin"]], out)
            ok = os.path.exists(out) and len(r.entries) >= 1
            check(should_ok == ok, f"same-process reuse step {i} (ok={should_ok}, got={ok})")
        except CfbFormatError:
            check(not should_ok, f"same-process reuse step {i} correctly rejected")
        except Exception as exc:
            check(False, f"reuse step {i} unexpected {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Test 5: successful atomic replacement of an existing recipient
# ---------------------------------------------------------------------------

def test_atomic_replace():
    section("T5 successful delivery atomically replaces existing recipient")
    good = os.path.join(RUN_DIR, "tiny-good.cfb")
    out = os.path.join(RUN_DIR, "replace-target.cfb")
    with open(out, "wb") as fh:
        fh.write(b"stale recipient contents that must be replaced")
    r = deliver(good, [["Stream1"], ["Empty"]], out)
    data = open(out, "rb").read()
    check(b"stale recipient" not in data and data[:8] == fac.MAGIC,
          "recipient replaced by valid CFB")
    lst = set(ole_list(out))
    check(lst == {("Stream1",), ("Empty",)}, f"replaced output listing: {sorted(lst)}")
    check(ole_read(good, ["Stream1"]) == ole_read(out, ["Stream1"]),
          "replaced output stream bytes correct")
    check(r.entries[-1].layout == "empty", "empty stream reported with empty layout")


# ---------------------------------------------------------------------------
# Test 6: CLI subprocess
# ---------------------------------------------------------------------------

def test_cli():
    section("T6 CLI subprocess end-to-end and exit codes")
    rich = os.path.join(RUN_DIR, "rich.cfb")
    out = os.path.join(RUN_DIR, "cli-out.cfb")
    cmd = [sys.executable, "-I", "/workspace/cfb_delivery/__main__.py",
           "-i", rich, "-o", out,
           "-a", "Calibration/offset.bin", "-a", "waveform.bin", "--json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    check(proc.returncode == 0, f"CLI deliver exit 0 (rc={proc.returncode}) stderr={proc.stderr[:300]}")
    check(os.path.exists(out), "CLI output exists")
    try:
        report = json.loads(proc.stdout)
        check(len(report["entries"]) == 2 and report["verified"], "CLI --json report valid")
    except Exception as exc:
        check(False, f"CLI JSON parse: {exc}; stdout={proc.stdout[:200]}")
    check(set(ole_list(out)) == {("Calibration",), ("Calibration", "offset.bin"),
                                 ("waveform.bin",)}, "CLI output tree correct")

    # Positional form via the root launcher: deliver_cfb.py IN OUT PATH...
    pos_out = os.path.join(RUN_DIR, "cli-positional-out.cfb")
    proc = subprocess.run([sys.executable, "-I", "/workspace/deliver_cfb.py",
                           rich, pos_out, "Calibration/params.json"],
                          capture_output=True, text=True, timeout=120)
    check(proc.returncode == 0,
          f"root launcher positional form exit 0: {proc.stderr[:300]}")
    check(set(ole_list(pos_out)) == {("Calibration",),
                                     ("Calibration", "params.json")},
          "positional CLI delivers the requested nested stream")

    # Manifest mode with explicit segment arrays (control-char name).
    doc = "/workspace/tests/images/test-ole-file.doc"
    mpath = os.path.join(RUN_DIR, "manifest.json")
    mout = os.path.join(RUN_DIR, "cli-manifest-out.cfb")
    with open(mpath, "w") as fh:
        json.dump({"input": doc, "output": mout,
                   "paths": [["\x01CompObj"], "WordDocument"]}, fh)
    proc = subprocess.run([sys.executable, "-I", "/workspace/cfb_delivery/__main__.py",
                           "-m", mpath], capture_output=True, text=True, timeout=120)
    check(proc.returncode == 0, f"CLI manifest exit 0: {proc.stderr[:300]}")
    check(set(ole_list(mout)) == {("\x01CompObj",), ("WordDocument",)},
          "manifest with segment arrays works (control-char name)")

    # CLI rejection exit code.
    bad = os.path.join(RUN_DIR, "defect-bad-magic.cfb")
    if not os.path.exists(bad):
        fac.make_tiny_good(os.path.join(RUN_DIR, "tiny-good.cfb"))
        shutil.copy(os.path.join(RUN_DIR, "tiny-good.cfb"), bad)
        with open(bad, "r+b") as fh:
            fh.seek(0); fh.write(b"\x00" * 8)
    proc = subprocess.run([sys.executable, "-I", "/workspace/cfb_delivery/__main__.py",
                           "-i", bad, "-o", os.path.join(RUN_DIR, "cli-bad-out.cfb"),
                           "-a", "Stream1"], capture_output=True, text=True, timeout=60)
    check(proc.returncode == 3, f"malformed CLI exits 3 (got {proc.returncode})")
    check("magic" in proc.stderr.lower() or "CFB" in proc.stderr,
          f"CLI stderr explains rejection: {proc.stderr[:200]}")
    check(not os.path.exists(os.path.join(RUN_DIR, "cli-bad-out.cfb")),
          "CLI failure creates no recipient")

    # list subcommand.
    proc = subprocess.run([sys.executable, "-I", "/workspace/cfb_delivery/__main__.py",
                           "list", rich], capture_output=True, text=True, timeout=60)
    check(proc.returncode == 0 and "waveform.bin" in proc.stdout,
          f"CLI list works (rc={proc.returncode})")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    print(f"Self-test run dir: {RUN_DIR}")
    tests = [
        test_rich_delivery,
        test_real_doc,
        test_selection_errors,
        test_malformed_matrix_and_atomicity,
        test_atomic_replace,
        test_cli,
    ]
    for t in tests:
        try:
            t()
        except Exception:
            global FAIL
            FAIL += 1
            FAILURES.append(t.__name__ + " raised")
            section(f"EXCEPTION in {t.__name__}")
            traceback.print_exc()
    print(f"\n==== RESULT: {PASS} passed, {FAIL} failed ====")
    if FAIL:
        print("Failures:")
        for f in FAILURES:
            print(" -", f)
        return 1
    print("ALL SELF-TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
