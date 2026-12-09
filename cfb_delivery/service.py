"""Review-station delivery orchestration.

The public :func:`deliver` function ties together strict source validation,
path matching, clean output construction, read-back verification and atomic
recipient commit.  It is stateless across calls, so a long-lived review
station process can reject a malformed file and immediately deliver the next
legal one.

Failure contract
----------------
* Source is always opened read-only and never modified.
* The recipient path is touched only by an atomic ``os.replace`` after the
  temporary output has been fully written and verified.
* On any failure the temporary file is removed; an existing recipient is
  left byte-for-byte unchanged and a previously absent recipient path is not
  created.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Union

from .builder import BuildResult, build_clean_cfb
from .errors import CfbDeliveryError, OutputError, PathSelectionError
from .strict_cfb import (
    STGTY_STORAGE,
    STGTY_STREAM,
    StrictCfb,
    DirEntry,
)

PathInput = Union[str, Sequence[str]]
PathsInput = Union[PathInput, Sequence[PathInput]]

VERIFY_CHUNK = 1 << 20

# String path separators: '/' (olefile/Unix syntax used by this station's
# CLI) and '\\' (the native CFB/Win32 storage path separator).  Splitting on
# each separator character preserves empty segments (leading/trailing or
# repeated separators are rejected as malformed paths).
_PATH_SPLIT_RE = re.compile(r"[\\/]")


@dataclass
class DeliveredEntry:
    path: str
    name: str
    size: int
    layout: str  # normal | mini | empty
    source_sid: int
    output_sid: int


@dataclass
class DeliveryReport:
    input_path: str
    output_path: str
    entries: List[DeliveredEntry] = field(default_factory=list)
    payload_bytes: int = 0
    output_size: int = 0
    verified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input": self.input_path,
            "output": self.output_path,
            "payload_bytes": self.payload_bytes,
            "output_size": self.output_size,
            "verified": self.verified,
            "entries": [
                {
                    "path": e.path,
                    "name": e.name,
                    "size": e.size,
                    "layout": e.layout,
                    "source_sid": e.source_sid,
                    "output_sid": e.output_sid,
                }
                for e in self.entries
            ],
        }


def normalize_paths(paths: PathsInput) -> List[List[str]]:
    """Normalize the operator manifest into lists of exact CFB segments.

    Accepted forms:

    * ``"A/B/stream"`` or ``"A\\B\\stream"`` - separator-delimited CFB path
      (both ``/`` and the native CFB ``\\`` separator are accepted, matching
      olefile's Unix path syntax and the Win32 storage convention);
    * ``["A", "B", "stream"]`` - explicit segments (unambiguous even if a CFB
      name itself contains a separator character);
    * a list mixing the above.

    Case is preserved in the delivered directory names; matching against CFB
    names is case-insensitive per the CFB name rule.
    """
    if isinstance(paths, str):
        raw_items: Sequence[PathInput] = [paths]
    elif paths and isinstance(paths[0], str):
        # List of slash-strings.
        raw_items = list(paths)  # type: ignore[arg-type]
    else:
        # List of segment lists/tuples (or a single segment list passed as
        # ["A","B"] which the branch above already handles as strings).
        raw_items = list(paths)  # type: ignore[arg-type]

    normalized: List[List[str]] = []
    for item in raw_items:
        if isinstance(item, str):
            segments = _PATH_SPLIT_RE.split(item)
        elif isinstance(item, (list, tuple)):
            segments = [str(s) for s in item]
        else:
            raise PathSelectionError(
                f"unsupported path specification {item!r}: expected a string "
                "or a list of name segments"
            )
        if not segments or any(s == "" for s in segments):
            raise PathSelectionError(
                f"invalid path {item!r}: paths must be non-empty and must "
                "not contain empty segments (no leading/trailing/repeated "
                "separators)",
                requested=str(item),
            )
        normalized.append(segments)
    if not normalized:
        raise PathSelectionError(
            "no approved stream paths were supplied", requested=""
        )
    return normalized


def load_manifest(path: str) -> Dict[str, Any]:
    """Load a JSON delivery manifest.

    Manifest schema::

        {
          "input": "/path/to/source.cfb",
          "output": "/path/to/recipient.cfb",
          "paths": ["Calibration/offset.bin", ["Waveforms", "raw.wav"]]
        }
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise CfbDeliveryError(f"cannot read manifest {path!r}: {exc}") from exc
    if not isinstance(data, dict):
        raise CfbDeliveryError("manifest must be a JSON object")
    return data


def _same_file(path_a: str, path_b: str) -> bool:
    try:
        return os.path.samefile(path_a, path_b)
    except OSError:
        return os.path.abspath(path_a) == os.path.abspath(path_b)


def _verify_output(
    tmp_path: str,
    src: StrictCfb,
    resolved: List[DirEntry],
    built: BuildResult,
) -> None:
    """Re-parse the temp output and compare every approved stream byte-wise."""
    with StrictCfb.open(tmp_path) as dst:
        # The output tree must contain exactly the approved paths plus their
        # ancestor storages and the root.
        dst_paths = {p for p, etype, _size in dst.enumerate_paths()
                     if etype == STGTY_STREAM}
        expected_paths = {tuple(e.path) for e in resolved}
        if dst_paths != expected_paths:
            missing = sorted("/".join(p) for p in expected_paths - dst_paths)
            extra = sorted("/".join(p) for p in dst_paths - expected_paths)
            raise OutputError(
                "verified output directory does not match the approved "
                f"manifest (missing={missing}, extra={extra})"
            )

        by_sid = {be.sid: be for be in built.entries}
        for src_entry in resolved:
            segments = tuple(src_entry.path)  # type: ignore[arg-type]
            dst_entry = dst.resolve(segments)
            if dst_entry.etype != STGTY_STREAM:
                raise OutputError(
                    f"output path {'/'.join(segments)} is not a stream"
                )
            if dst_entry.size != src_entry.size:
                raise OutputError(
                    f"size mismatch for {'/'.join(segments)}: source "
                    f"{src_entry.size}, output {dst_entry.size}"
                )
            src_reader = src.open_reader(src_entry)
            dst_reader = dst.open_reader(dst_entry)
            compared = 0
            while True:
                a = src_reader.read(VERIFY_CHUNK)
                b = dst_reader.read(VERIFY_CHUNK)
                if not a and not b:
                    break
                if a != b:
                    raise OutputError(
                        f"byte mismatch while verifying approved stream "
                        f"{'/'.join(segments)} at offset {compared}"
                    )
                compared += len(a)
            if compared != src_entry.size:
                raise OutputError(
                    f"verified length mismatch for {'/'.join(segments)}: "
                    f"compared {compared}, declared {src_entry.size}"
                )


def deliver(
    input_path: str,
    approved_paths: PathsInput,
    output_path: str,
    *,
    verify: bool = True,
) -> DeliveryReport:
    """Deliver a cleaned CFB containing exactly the approved streams.

    :param input_path: local source CFB v3 file (opened read-only).
    :param approved_paths: one path string (``/``-separated), a list of path
        strings, or a list of segment lists.
    :param output_path: recipient file path.  An existing file is replaced
        atomically only after the new file is built and verified.
    :param verify: re-parse and byte-compare the temporary output before
        commit (default True).
    :returns: :class:`DeliveryReport`.
    :raises CfbFormatError: source is malformed/unsupported.
    :raises PathSelectionError: a requested path is missing or is a storage.
    :raises OutputError: output cannot be built or committed.
    """
    if not isinstance(input_path, str) or not input_path:
        raise PathSelectionError("input_path must be a non-empty path string")
    if not isinstance(output_path, str) or not output_path:
        raise OutputError("output_path must be a non-empty path string")

    segments_list = normalize_paths(approved_paths)

    abs_input = os.path.abspath(input_path)
    abs_output = os.path.abspath(output_path)
    if _same_file(abs_input, abs_output):
        raise OutputError(
            "recipient path is the same file as the source CFB; the source "
            "must remain unchanged, choose a different recipient path"
        )

    out_dir = os.path.dirname(abs_output) or "."
    if not os.path.isdir(out_dir):
        raise OutputError(
            f"recipient directory does not exist: {out_dir!r}"
        )
    if os.path.exists(abs_output) and os.path.isdir(abs_output):
        raise OutputError(
            f"recipient path is an existing directory: {abs_output!r}"
        )

    # Open and fully validate the source before touching the recipient area.
    with StrictCfb.open(abs_input) as src:
        resolved: List[DirEntry] = []
        seen_sids = set()
        for segments in segments_list:
            entry = src.resolve(segments)
            if entry.etype == STGTY_STORAGE:
                raise PathSelectionError(
                    f"selected path {'/'.join(segments)} is a storage "
                    f"directory (sid={entry.sid}), not a stream; only "
                    "stream paths may be approved for delivery",
                    requested="/".join(segments),
                    nearest="/".join(segments),
                )
            if entry.etype != STGTY_STREAM:
                raise PathSelectionError(
                    f"selected path {'/'.join(segments)} has unsupported "
                    f"directory object type {entry.etype}",
                    requested="/".join(segments),
                )
            if entry.sid not in seen_sids:
                seen_sids.add(entry.sid)
                resolved.append(entry)

        # Create the temp file in the recipient directory so the final commit
        # is an atomic rename on the same filesystem.
        fd, tmp_path = tempfile.mkstemp(
            prefix=".cfb-delivery-", suffix=".tmp", dir=out_dir
        )
        os.close(fd)
        try:
            built = build_clean_cfb(src, resolved, tmp_path)
            if verify:
                _verify_output(tmp_path, src, resolved, built)

            # Commit atomically.  On POSIX os.replace replaces an existing
            # regular recipient in one atomic operation.
            try:
                os.chmod(tmp_path, 0o644)
                os.replace(tmp_path, abs_output)
            except OSError as exc:
                raise OutputError(
                    f"cannot commit delivery to {abs_output!r}: {exc}"
                ) from exc
        except BaseException:
            # Never leave a temp file behind; never touch the recipient.
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    entries = [
        DeliveredEntry(
            path="/".join(be.segments),
            name=be.name,
            size=be.size,
            layout=be.mode,
            source_sid=next(
                e.sid for e in resolved
                if tuple(e.path) == tuple(be.segments)  # type: ignore[arg-type]
            ),
            output_sid=be.sid,
        )
        for be in built.entries
    ]
    return DeliveryReport(
        input_path=abs_input,
        output_path=abs_output,
        entries=entries,
        payload_bytes=built.total_payload_bytes,
        output_size=built.file_size,
        verified=verify,
    )


def list_cfb_paths(input_path: str) -> List[Dict[str, Any]]:
    """Return the tree-reachable paths of a CFB (used by the ``list`` CLI)."""
    with StrictCfb.open(os.path.abspath(input_path)) as cfb:
        return [
            {"path": "/".join(p), "type": "storage" if etype == 1 else "stream",
             "size": size}
            for p, etype, size in cfb.enumerate_paths()
        ]
