"""Test-only low-level CFB v3 fixture factory.

This is NOT part of the delivered capability.  It builds CFB files with the
kind of messy/malformed layouts the review station must handle: fragmented
chains, stream-tail slack, secret bytes in FREE sectors, abandoned directory
slots, MiniFAT mini streams, and raw FAT/DIFAT/directory mutations.

Run as a script to generate the large memory-test waveform fixture::

    python3 cfb_factory.py big /tmp/cfb_selftest/big.cfb 256
    python3 cfb_factory.py rich /tmp/cfb_selftest/rich.cfb
"""

from __future__ import annotations

import os
import struct
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREE = 0xFFFFFFFF
END = 0xFFFFFFFE
FAT_MARK = 0xFFFFFFFD
DIF_MARK = 0xFFFFFFFC
NOSTREAM = 0xFFFFFFFF

SECTOR = 512
MINI = 64


def dir_entry(
    name: str,
    etype: int,
    sid: int,
    *,
    color: int = 1,
    left: int = NOSTREAM,
    right: int = NOSTREAM,
    child: int = NOSTREAM,
    start: int = FREE,
    size: int = 0,
    clsid: bytes = b"\x00" * 16,
    name_override: Optional[bytes] = None,
    name_len_override: Optional[int] = None,
) -> bytes:
    """Build a 128-byte directory entry."""
    if name_override is not None:
        name_field = name_override[:64].ljust(64, b"\x00")
        name_len = name_len_override if name_len_override is not None else len(name_override)
    else:
        raw = name.encode("utf-16-le") + b"\x00\x00"
        name_field = raw.ljust(64, b"\x00")
        name_len = len(raw)
    return struct.pack(
        "<64sHBBIII16sIQQIII",
        name_field, name_len, etype, color & 0xFF,
        left, right, child, clsid,
        0, 0, 0,
        start & 0xFFFFFFFF, size & 0xFFFFFFFF, (size >> 32) & 0xFFFFFFFF,
    )


class CfbBuilder:
    """Imperative CFB image builder.

    Sector ids are indices into ``self.sectors``; the final file is the
    512-byte header followed by the concatenated sectors.
    """

    def __init__(self) -> None:
        self.sectors: List[bytearray] = []
        self.dir_records: List[bytes] = []
        # Chain bookkeeping: chain name -> ordered sector ids; applied to FAT.
        self.chains: Dict[str, List[int]] = {}
        # Raw FAT value overrides keyed by sector id (for malformed fixtures).
        self.fat_overrides: Dict[int, int] = {}
        # Header field overrides.
        self.header_overrides: Dict[str, int] = {}
        self.header_difat_overrides: Dict[int, int] = {}
        self.extra_header_bytes: bytes = b""
        # Mini stream state.
        self.mini_fat_values: Optional[List[int]] = None
        self.minifat_chain_name = "minifat"
        self.root_chain_name = "root-mini"
        self.first_minifat: int = FREE
        self.num_minifat_sectors: int = 0
        self.root_start: int = FREE
        self.root_size: int = 0
        # DIFAT extra chain control
        self.force_difat: bool = False
        self._difat_sector_ids: List[int] = []
        self._fat_sector_ids: List[int] = []
        self._dir_chain_ids: List[int] = []

    # -- sector allocation ---------------------------------------------------

    def add_sector(self, data: bytes = b"", *, fill: int = 0) -> int:
        if len(data) > SECTOR:
            raise ValueError("sector data too large")
        sec = bytearray([fill]) * SECTOR
        sec[:len(data)] = data
        self.sectors.append(sec)
        return len(self.sectors) - 1

    def add_zero_sector(self) -> int:
        return self.add_sector(b"")

    def write_u32(self, sid: int, offset: int, value: int) -> None:
        struct.pack_into("<I", self.sectors[sid], offset, value & 0xFFFFFFFF)

    def write_bytes(self, sid: int, offset: int, data: bytes) -> None:
        self.sectors[sid][offset:offset + len(data)] = data

    # -- payload chains ------------------------------------------------------

    def add_payload_chain(
        self,
        data: bytes = b"",
        *,
        name: str,
        fragment: bool = False,
        slack: bytes = b"",
        pattern_block: Optional[Callable[[int], bytes]] = None,
        total_size: Optional[int] = None,
    ) -> List[int]:
        """Allocate sectors carrying *data* and return the chain sector ids.

        If ``fragment`` is true, a FREE filler sector is inserted between
        every payload sector.  ``slack`` is appended after the payload in the
        final sector (bytes beyond the declared stream size).
        ``pattern_block(block_index)`` may generate each 512-byte block for
        very large streams without holding all data in memory; in that mode
        ``total_size`` gives the stream length.
        """
        ids: List[int] = []
        if pattern_block is not None:
            if total_size is None:
                total_size = len(data)
            n_blocks = (total_size + SECTOR - 1) // SECTOR
            for bi in range(n_blocks):
                block = pattern_block(bi)
                if len(block) != SECTOR:
                    raise ValueError("pattern block must be exactly 512 bytes")
                if bi == n_blocks - 1 and slack:
                    block = block[:SECTOR - len(slack)] + slack
                sid = self.add_sector(block)
                ids.append(sid)
                if fragment and bi < n_blocks - 1:
                    self.add_zero_sector()
            self.chains[name] = ids
            return ids

        assert isinstance(data, bytes)
        n_blocks = (len(data) + SECTOR - 1) // SECTOR
        for bi in range(n_blocks):
            chunk = data[bi * SECTOR:(bi + 1) * SECTOR]
            if bi == n_blocks - 1 and slack:
                chunk = chunk + slack
            sid = self.add_sector(chunk)
            ids.append(sid)
            if fragment and bi < n_blocks - 1:
                self.add_zero_sector()
        self.chains[name] = ids
        return ids

    def add_free_secret_sector(self, marker: bytes) -> int:
        return self.add_sector(marker.ljust(SECTOR, b"\x00"))

    # -- directory -----------------------------------------------------------

    def add_dir_record(self, record: bytes) -> int:
        if len(record) != 128:
            raise ValueError("directory record must be 128 bytes")
        self.dir_records.append(record)
        return len(self.dir_records) - 1

    # -- mini streams --------------------------------------------------------

    def add_mini_packed(
        self,
        mini_streams: Sequence[Tuple[bytes, bytes]],
        *,
        secret_padding: bytes = b"\x00",
    ) -> Tuple[List[Tuple[int, int]], List[int]]:
        """Pack mini streams contiguously into a root container.

        Each item is ``(payload, tail_padding)`` where tail_padding fills the
        rest of the last 64-byte mini sector (use a secret marker to simulate
        stale mini-sector slack).  Returns ``[(base_mini_unit, size), ...]``
        and the MiniFAT chain values list (one u32 per mini unit).
        """
        container = bytearray()
        minifat: List[int] = []
        placements: List[Tuple[int, int]] = []
        cursor_unit = 0
        for payload, padding in mini_streams:
            n_units = (len(payload) + MINI - 1) // MINI
            base = cursor_unit
            placements.append((base, len(payload)))
            packed = payload
            tail = n_units * MINI - len(payload)
            if tail:
                packed += padding * ((tail + len(padding) - 1) // len(padding))
                packed = packed[: n_units * MINI]
            container += packed
            for i in range(n_units):
                minifat.append(
                    base + i + 1 if i < n_units - 1 else END
                )
            cursor_unit += n_units
        # Pad container to whole 512-byte sectors with canonical zeros.
        while len(container) % SECTOR:
            container += b"\x00"
        root_ids: List[int] = []
        for off in range(0, len(container), SECTOR):
            root_ids.append(self.add_sector(bytes(container[off:off + SECTOR])))
        self.chains[self.root_chain_name] = root_ids
        self.root_start = root_ids[0]
        self.root_size = cursor_unit * MINI

        # MiniFAT table sectors (values in chain order).
        mf_bytes = b"".join(struct.pack("<I", v) for v in minifat)
        while len(mf_bytes) % SECTOR:
            mf_bytes += b"\xff" * 4  # unused MiniFAT slots = FREE
        mf_ids: List[int] = []
        for off in range(0, len(mf_bytes), SECTOR):
            mf_ids.append(self.add_sector(mf_bytes[off:off + SECTOR]))
        self.chains[self.minifat_chain_name] = mf_ids
        self.first_minifat = mf_ids[0]
        self.num_minifat_sectors = len(mf_ids)
        self.mini_fat_values = minifat
        return placements, minifat

    # -- assembly ------------------------------------------------------------

    def _plan_tables(self) -> None:
        """Append FAT/DIFAT/directory sectors and compute final geometry."""
        # Directory sectors are appended now (their content is fixed).
        dir_blob = b"".join(self.dir_records)
        dir_sector_count = (len(dir_blob) + SECTOR - 1) // SECTOR
        dir_blob = dir_blob.ljust(dir_sector_count * SECTOR, b"\x00")
        self._dir_chain_ids = []
        for off in range(0, len(dir_blob), SECTOR):
            self._dir_chain_ids.append(self.add_sector(dir_blob[off:off + SECTOR]))
        self.chains["directory"] = list(self._dir_chain_ids)

        content_count = len(self.sectors)  # sectors appended so far

        # Fixed-point FAT/DIFAT sizing.  T = content + F + D sectors; the
        # FAT holds 128 entries per FAT sector so 128F >= T, and the DIFAT
        # can name 109 + 127D FAT sectors.
        f = max(1, (content_count + 126) // 127)
        d = (max(0, f - 109) + 126) // 127 if f > 109 or self.force_difat else 0
        for _ in range(20):
            f_new = max(1, (content_count + d + 126) // 127)
            d_new = (max(0, f_new - 109) + 126) // 127 if f_new > 109 else 0
            if (f_new, d_new) == (f, d):
                break
            f, d = f_new, d_new
        self._fat_count = f
        self._difat_count = d

        # Append FAT sectors (their content is built after fat[] is known).
        self._fat_sector_ids = []
        for _ in range(f):
            self._fat_sector_ids.append(self.add_zero_sector())
        # Append DIFAT sectors.
        self._difat_sector_ids = []
        for _ in range(d):
            self._difat_sector_ids.append(self.add_zero_sector())

        total = len(self.sectors)
        assert total == content_count + f + d

        fat = [FREE] * (f * 128)
        # Self markers.
        for i, sid in enumerate(self._fat_sector_ids):
            fat[sid] = FAT_MARK
        for sid in self._difat_sector_ids:
            fat[sid] = DIF_MARK
        # Chain pointers.
        for _name, ids in self.chains.items():
            for i, sid in enumerate(ids):
                fat[sid] = ids[i + 1] if i + 1 < len(ids) else END
        # Overrides (malformed fixtures).
        for sid, val in self.fat_overrides.items():
            fat[sid] = val
        # Write FAT sector contents (each FAT sector holds 128 entries whose
        # global index range is its DIFAT slot order; here FAT sectors are
        # the last-but-d sectors in allocation order and DIFAT lists them in
        # that same order, so FAT sector k holds fat[128k:128k+128]).
        for k, sid in enumerate(self._fat_sector_ids):
            for j in range(128):
                self.write_u32(sid, j * 4, fat[k * 128 + j])

        # DIFAT sector contents.
        for j, dsid in enumerate(self._difat_sector_ids):
            for k in range(127):
                fi = 109 + 127 * j + k
                if fi < f:
                    self.write_u32(dsid, k * 4, self._fat_sector_ids[fi])
                else:
                    self.write_u32(dsid, k * 4, FREE)
            nxt = (self._difat_sector_ids[j + 1]
                   if j + 1 < len(self._difat_sector_ids) else END)
            self.write_u32(dsid, 127 * 4, nxt)

    def build_header(self) -> bytes:
        h = bytearray(512)
        h[0:8] = MAGIC
        struct.pack_into("<HHHHHH", h, 24, 0x003E, 3, 0xFFFE, 9, 6, 0)
        first_dir = self._dir_chain_ids[0]
        fields = dict(
            num_dir_sectors=0,
            num_fat_sectors=self._fat_count,
            first_dir=first_dir,
            tx_sig=0,
            cutoff=4096,
            first_minifat=self.first_minifat,
            num_minifat=self.num_minifat_sectors,
            first_difat=(self._difat_sector_ids[0]
                         if self._difat_sector_ids else FREE),
            num_difat=self._difat_count,
        )
        fields.update(self.header_overrides)
        struct.pack_into("<LLLLLLLLLL", h, 36,
                         0, fields["num_dir_sectors"],
                         fields["num_fat_sectors"], fields["first_dir"],
                         fields["tx_sig"], fields["cutoff"],
                         fields["first_minifat"], fields["num_minifat"],
                         fields["first_difat"], fields["num_difat"])
        # Header DIFAT: first 109 FAT sector locations in order.
        for i in range(109):
            if i < self._fat_count:
                val = self._fat_sector_ids[i]
            else:
                val = FREE
            if i in self.header_difat_overrides:
                val = self.header_difat_overrides[i]
            struct.pack_into("<I", h, 76 + i * 4, val)
        if self.extra_header_bytes:
            h[0:len(self.extra_header_bytes)] = self.extra_header_bytes
        return bytes(h)

    def save(self, path: str) -> str:
        self._plan_tables()
        header = self.build_header()
        blob = header + b"".join(bytes(s) for s in self.sectors)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(blob)
        return path

    # -- convenience mutations after save ------------------------------------

    def patch_file(self, path: str, offset: int, data: bytes) -> None:
        with open(path, "r+b") as fh:
            fh.seek(offset)
            fh.write(data)


# ---------------------------------------------------------------------------
# High-level fixtures
# ---------------------------------------------------------------------------

SECRET_FREE = b"SECRET-FREE-SPACE-MARKER-7f3a9c"
SECRET_SLACK = b"SECRET-STREAM-SLACK-MARKER-2b81"
SECRET_UNAPPROVED = b"SECRET-UNAPPROVED-PAYLOAD-MARKER-9d4e"
SECRET_ABANDONED_NAME = "SECRET_ABANDONED_STREAM_NAME"


def make_rich_fixture(path: str) -> CfbBuilder:
    """Legal v3 CFB with approved targets, unapproved streams and leak zones."""
    b = CfbBuilder()

    # --- Approved small (mini) streams inside nested storage ---------------
    cal_offset = bytes((i * 37 + 11) & 0xFF for i in range(137))  # 137 B
    cal_params = bytes((i * 13 + 5) & 0xFF for i in range(3000))  # 3000 B mini

    # --- Approved large normal waveform (~300 KiB, fragmented, slack) -------
    wave = b""
    for seg in range(6):
        wave += bytes([(seg * 7 + i) & 0xFF for i in range(51200)])
    # 6*51200 = 307200 bytes; add multi-segment nonzero sample pattern.
    wave = bytearray(wave)
    for marker_off in (0, 65536, 131072, 200704, 262144):
        for i in range(64):
            wave[marker_off + i] = (0xA0 + (i % 16)) & 0xFF
    # Make the length non-sector-aligned so the last 512-byte sector has a
    # genuine unused tail that can carry stale slack bytes.
    wave += bytes((i * 3 + 1) & 0xFF for i in range(123))
    wave = bytes(wave)

    # --- Unapproved streams with secret content ---------------------------
    secret_keys = SECRET_UNAPPROVED + b"\x00" * 200 + b"KEYDATA" * 40  # ~500 B mini
    hidden_wav = b"RIFF" + SECRET_UNAPPROVED + b"\x11" * 4096 + b"WAVE"  # >4096 normal

    # --- Leak zones: FREE sectors with secret remnants ---------------------
    b.add_free_secret_sector(SECRET_FREE + b"<<free>>")
    b.add_free_secret_sector(b"\x00" * 100 + SECRET_FREE + b"tail")

    # Allocate payload chains (ids needed for directory records).
    off_ids = b.add_payload_chain(cal_offset, name="cal/offset",
                                  fragment=False)  # mini actually -> container
    # NOTE: mini streams are packed via add_mini_packed below; the chains above
    # are not used for mini. We instead build the mini container explicitly:
    # (Remove the stray sectors? They remain as normal sectors with chains in
    #  b.chains and would be claimed as normal chains -- that's fine for a
    #  fixture only if directory does NOT reference them; but our validator
    #  validates chains only for directory streams/root; unreferenced chains
    #  in b.chains still get FAT pointers and occupy sectors, no conflict.)
    params_placeholder = b.add_payload_chain(cal_params, name="cal/params-placeholder")

    mini_placements, _mf = b.add_mini_packed([
        (cal_offset, SECRET_SLACK),          # 137 B -> 3 mini units, slack leak
        (cal_params, b"\x00"),                # 3000 B -> 47 mini units
        (secret_keys, b"X"),                 # unapproved mini stream
    ])
    off_base, _ = mini_placements[0]
    params_base, _ = mini_placements[1]
    secret_base, _ = mini_placements[2]

    wave_ids = b.add_payload_chain(
        wave, name="waveform", fragment=True, slack=SECRET_SLACK
    )
    hidden_ids = b.add_payload_chain(
        hidden_wav, name="hidden", fragment=False, slack=b"UNAPPROVED-TAIL"
    )

    # --- Directory records --------------------------------------------------
    # Consistent pointer tree (right-chain siblings; our strict walker and
    # olefile both accept this; colors are illustrative):
    #   sid0 Root Entry            child=1
    #   sid1 Calibration (storage) right=4, child=2
    #   sid2 offset.bin (mini)     right=3
    #   sid3 params.json (mini)    leaf
    #   sid4 SecretVault (storage)  right=6, child=5
    #   sid5 keys.dat (mini)       leaf
    #   sid6 waveform.bin (normal)  right=7
    #   sid7 hidden.wav (normal)   leaf
    #   sid8 abandoned type-0 record carrying a secret name
    b.add_dir_record(dir_entry("Root Entry", 5, 0, color=1, child=1,
                               start=b.root_start, size=b.root_size))
    b.add_dir_record(dir_entry("Calibration", 1, 1, color=1,
                               right=4, child=2))
    b.add_dir_record(dir_entry("offset.bin", 2, 2, color=0, right=3,
                               start=off_base, size=len(cal_offset)))
    b.add_dir_record(dir_entry("params.json", 2, 3, color=1,
                               start=params_base, size=len(cal_params)))
    b.add_dir_record(dir_entry("SecretVault", 1, 4, color=1,
                               right=6, child=5))
    b.add_dir_record(dir_entry("keys.dat", 2, 5, color=0,
                               start=secret_base, size=len(secret_keys)))
    b.add_dir_record(dir_entry("waveform.bin", 2, 6, color=1, right=7,
                               start=wave_ids[0], size=len(wave)))
    b.add_dir_record(dir_entry("hidden.wav", 2, 7, color=1,
                               start=hidden_ids[0], size=len(hidden_wav)))

    # Abandoned directory slot: type 0 with a secret name and junk.
    abandoned_name = SECRET_ABANDONED_NAME.encode("utf-16-le") + b"\x00\x00"
    abandoned_raw = bytearray(128)
    abandoned_raw[:len(abandoned_name)] = abandoned_name
    struct.pack_into("<H", abandoned_raw, 64, len(abandoned_name))
    abandoned_raw[66] = 0  # unallocated
    abandoned_raw[67] = 0
    struct.pack_into("<III", abandoned_raw, 68, NOSTREAM, NOSTREAM, NOSTREAM)
    struct.pack_into("<I", abandoned_raw, 116, 0x12345678)
    struct.pack_into("<Q", abandoned_raw, 120, 0xDEADBEEF)
    b.add_dir_record(bytes(abandoned_raw))

    b.save(path)
    return b


def make_big_fixture(path: str, size_mib: int = 256) -> str:
    """Legal CFB with one ~size_mib approved normal stream + mini streams."""
    b = CfbBuilder()
    total = size_mib * 1024 * 1024
    block_count = total // SECTOR  # exact multiple of 512

    # Multiple distinct non-zero sample segments spread through the stream.
    segment_offsets = [0, total // 4, total // 2, 3 * total // 4]
    segment_sectors = {off // SECTOR for off in segment_offsets}

    def pattern_block(bi: int) -> bytes:
        if bi in segment_sectors or any(
            abs(bi - so // SECTOR) < 8 for so in segment_offsets
        ):
            # Non-zero 16-bit sample-like data with segment tag.
            base = bi * SECTOR
            out = bytearray(SECTOR)
            for i in range(0, SECTOR, 2):
                sample = ((bi * 131 + i * 17 + (i >> 1) * 7) & 0xFFFF)
                if sample < 0x100:
                    sample += 0x1000
                struct.pack_into("<H", out, i, sample)
            # Embed a readable segment marker at the start of tagged segments.
            if bi in segment_sectors:
                tag = f"WAVESEG@{base:012d}".encode()
                out[:len(tag)] = tag
            return bytes(out)
        # Mostly quiet (zero) blocks with a faint deterministic pattern so
        # the stream is not all zeros but stays cheap.
        return bytes([(bi * 7 + (i % 31)) & 0xFF for i in range(SECTOR)])

    # add_payload_chain with pattern_block uses len(data) as size carrier.
    wave_ids = b.add_payload_chain(
        name="wave-big", fragment=False, pattern_block=pattern_block,
        total_size=total,
    )

    cal1 = bytes((i * 53 + 3) & 0xFF for i in range(2048))
    cal2 = b"CALIBRATION-RECORD-" * 40  # 800 B
    cal3 = bytes(range(256)) * 4  # 1024 B
    placements, _ = b.add_mini_packed([(cal1, b"\x00"), (cal2, b"\x00"),
                                       (cal3, b"\x00")])
    c1, _ = placements[0]
    c2, _ = placements[1]
    c3, _ = placements[2]

    # Directory: 0 root, 1 storage Calib, 2..4 mini streams, 5 big wave.
    b.add_dir_record(dir_entry("Root Entry", 5, 0, child=1,
                               start=b.root_start, size=b.root_size))
    b.add_dir_record(dir_entry("Calib", 1, 1, child=2))
    b.add_dir_record(dir_entry("cal1.bin", 2, 2, color=1,
                                start=c1, size=len(cal1)))
    b.add_dir_record(dir_entry("cal2.json", 2, 3, color=1,
                              start=c2, size=len(cal2)))
    b.add_dir_record(dir_entry("cal3.dat", 2, 4, color=0,
                                start=c3, size=len(cal3)))
    b.add_dir_record(dir_entry("wave256.raw", 2, 5, color=1,
                              start=wave_ids[0], size=total))
    # Root tree: child=1 (Calib); Calib child=2 with RB chain 2.right=3,
    # 3.right=4; root also needs wave as sibling of Calib -> root.child=5?
    # Rebuild root tree: root.child=5; wave sid5.left=1; Calib child=2.
    b.dir_records[0] = dir_entry("Root Entry", 5, 0, child=5,
                                  start=b.root_start, size=b.root_size)
    b.dir_records[5] = dir_entry("wave256.raw", 2, 5, color=1,
                                 left=1, start=wave_ids[0], size=total)
    b.dir_records[1] = dir_entry("Calib", 1, 1, child=2)
    b.dir_records[2] = dir_entry("cal1.bin", 2, 2, color=1,
                                  right=3, start=c1, size=len(cal1))
    b.dir_records[3] = dir_entry("cal2.json", 2, 3, color=1,
                                 right=4, start=c2, size=len(cal2))
    b.dir_records[4] = dir_entry("cal3.dat", 2, 4, color=0,
                                 start=c3, size=len(cal3))
    b.save(path)
    return path


def make_tiny_good(path: str) -> str:
    """Small canonical CFB with one normal stream and one empty stream."""
    b = CfbBuilder()
    payload = b"hello-cfb-delivery-" * 100  # 1900 B (<4096 -> mini actually)
    # Force it normal by making >= 4096.
    payload = (b"hello-cfb-delivery-" * 250)[: 4200]
    ids = b.add_payload_chain(payload, name="s1")
    empty_placements: List[Tuple[int, int]] = []
    placements, _ = b.add_mini_packed([(b"mini-data-xyz", b"\x00")])
    mbase, msize = placements[0]
    b.add_dir_record(dir_entry("Root Entry", 5, 0, child=1,
                               start=b.root_start, size=b.root_size))
    b.add_dir_record(dir_entry("Stream1", 2, 1, color=1,
                               start=ids[0], size=len(payload)))
    b.add_dir_record(dir_entry("Empty", 2, 2, color=1,
                               start=END, size=0))
    # Root RB: child=1; sid1.right=2 (empty as sibling) — but empty is a
    # stream at root level too. Fine.
    b.dir_records[0] = dir_entry("Root Entry", 5, 0, child=1,
                                 start=b.root_start, size=b.root_size)
    b.dir_records[1] = dir_entry("Stream1", 2, 1, color=1, right=2,
                                 start=ids[0], size=len(payload))
    b.save(path)
    return path


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "big":
        out = sys.argv[2]
        mib = int(sys.argv[3]) if len(sys.argv) > 3 else 256
        p = make_big_fixture(out, mib)
        print(p, os.path.getsize(p))
    elif len(sys.argv) >= 2 and sys.argv[1] == "rich":
        out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/cfb_selftest/rich.cfb"
        b = make_rich_fixture(out)
        print(out, os.path.getsize(out))
    else:
        print("usage: cfb_factory.py {rich PATH | big PATH MIB}")
        sys.exit(2)
