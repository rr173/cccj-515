"""High level name-keyed editing of custom properties inside a CFB v3 file.

The public entry points are :func:`read_custom_properties`,
:func:`update_custom_properties` and the sentinel :data:`DELETE`.  The whole
edit batch is validated and encoded *before* any output file is touched: a
malformed property stream or an invalid batch never creates or overwrites the
destination, and leaves the source file byte-identical.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Tuple

from cfb_delivery.strict_cfb import StrictCfb

from .errors import CfbRewriteError, OlepsFormatError, PropertyUpdateError
from .oleps import (
    DOCUMENT_SUMMARY_STREAM,
    Property,
    PropertySection,
    RawProperty,
    encode_editable_value,
    encode_property_set_stream,
    parse_property_set_stream,
    rebuild_user_defined_section,
)
from .rewriter import rewrite_cfb

# Public sentinel: value used in an edit batch to delete a property.
DELETE = object()


@dataclass
class CustomProperty:
    """A custom property as seen by a name-keyed caller."""

    name: str
    property_id: int
    type: int
    value: Any

    @property
    def is_raw(self) -> bool:
        """True when the type is outside the editable model (kept verbatim)."""
        return isinstance(self.value, RawProperty)


@dataclass
class UpdateReport:
    output_path: str
    added: Tuple[str, ...]
    replaced: Tuple[str, ...]
    deleted: Tuple[str, ...]
    unchanged: Tuple[str, ...]
    output_size: int


def _load_property_stream(
    cfb: StrictCfb,
) -> Tuple[bytes, Tuple[str, ...], PropertySetStream]:
    entry = cfb.resolve((DOCUMENT_SUMMARY_STREAM,))
    raw = b"".join(cfb.open_reader(entry).iter_chunks(1 << 20))
    if len(raw) != entry.size:
        raise OlepsFormatError(
            f"read {len(raw)} bytes from {DOCUMENT_SUMMARY_STREAM!r}, "
            f"expected {entry.size}",
            stream=DOCUMENT_SUMMARY_STREAM,
        )
    pss = parse_property_set_stream(raw, stream_name=DOCUMENT_SUMMARY_STREAM)
    return raw, entry.path, pss


def read_custom_properties(path: str) -> Dict[str, CustomProperty]:
    """Return the user-defined properties of *path* keyed by name.

    Names follow MS-OLEPS matching rules (case-insensitive within the
    section).  Values of editable types decode to ``str`` / ``int`` /
    ``bool``; any other type is a :class:`RawProperty` so vendor-specific
    values remain inspectable.
    """
    with StrictCfb.open(path) as cfb:
        _raw, _stream_path, pss = _load_property_stream(cfb)
    section = pss.user_defined
    if section is None:
        return {}
    out: Dict[str, CustomProperty] = {}
    for pid, prop in section.properties.items():
        if pid in (0, 1) or prop.name is None:
            continue
        out[prop.name] = CustomProperty(
            name=prop.name,
            property_id=pid,
            type=prop.type,
            value=prop.value,
        )
    return out


def _validate_name(name: object) -> str:
    if not isinstance(name, str) or not name:
        raise PropertyUpdateError(
            "property names must be non-empty strings"
        )
    try:
        name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PropertyUpdateError(
            f"new property name {name!r} must be ASCII"
        ) from exc
    if any(ord(ch) < 0x20 for ch in name):
        raise PropertyUpdateError(
            f"property name {name!r} contains control characters"
        )
    return name


def _classify_batch(
    section: PropertySection,
    changes: Mapping[str, Any],
) -> Tuple[Dict[str, bytes], Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    name_to_pid = {
        name.lower(): pid for pid, name in section.names.items()
    }
    encoded: Dict[str, bytes] = {}
    added, replaced, deleted = [], [], []
    seen_keys: Dict[str, str] = {}
    for name, value in changes.items():
        _validate_name(name)
        key = name.lower()
        if key in seen_keys:
            raise PropertyUpdateError(
                f"batch references the same property twice via names "
                f"{seen_keys[key]!r} and {name!r}; property names match "
                "case-insensitively"
            )
        seen_keys[key] = name
        if value is DELETE:
            if name.lower() not in name_to_pid:
                raise PropertyUpdateError(
                    f"cannot delete {name!r}: no custom property with that "
                    "name exists"
                )
            deleted.append(name)
            encoded[name] = None  # type: ignore[assignment]
            continue
        try:
            encoded[name] = encode_editable_value(value)
        except (TypeError, OverflowError) as exc:
            raise PropertyUpdateError(
                f"invalid value for property {name!r}: {exc}"
            ) from exc
        if name.lower() in name_to_pid:
            replaced.append(name)
        else:
            added.append(name)
    return encoded, tuple(added), tuple(replaced), tuple(deleted)


def update_custom_properties(
    input_path: str,
    changes: Mapping[str, Any],
    output_path: str,
) -> UpdateReport:
    """Apply a batch of name-keyed edits and write a brand-new CFB.

    * New names are ASCII and must follow MS-OLEPS name rules.
    * Writable values: ``str`` (stored as VT_LPWSTR, so characters outside
      the source code page are always representable), signed 32-bit ``int``
      (VT_I4) and ``bool`` (VT_BOOL).
    * ``DELETE`` removes the name.
    * The source CFB is never modified; the destination is written to a
      temporary file in its own directory and atomically replaced.
    """
    if not changes:
        raise PropertyUpdateError("the edit batch is empty")

    # Reject same-inode source/destination up front: the source must stay
    # byte-identical, which an atomic replace of the same path cannot
    # guarantee.
    try:
        src_stat = os.stat(input_path)
    except OSError as exc:
        raise CfbRewriteError(f"cannot stat source {input_path!r}: {exc}") from exc
    if os.path.exists(output_path):
        dst_stat = os.stat(output_path)
        if (
            dst_stat.st_dev == src_stat.st_dev
            and dst_stat.st_ino == src_stat.st_ino
        ):
            raise CfbRewriteError(
                "output path must not be the same file as the input path"
            )

    with StrictCfb.open(input_path) as cfb:
        original_bytes, stream_path, pss = _load_property_stream(cfb)
        section = pss.user_defined
        if section is None:
            raise PropertyUpdateError(
                "the document summary stream has no user-defined property "
                "section (FMTID D5CDD502-2E9C-101B-9397-08002B2CF9AE); "
                "cannot apply name-keyed edits"
            )

        encoded, added, replaced, deleted = _classify_batch(section, changes)
        try:
            new_section = rebuild_user_defined_section(section, encoded)
        except KeyError as exc:
            raise PropertyUpdateError(str(exc)) from exc
        new_stream = encode_property_set_stream(pss, new_section)

        unchanged_before = {
            pid: prop for pid, prop in section.properties.items()
            if prop.name
            and prop.name.lower() not in {n.lower() for n in changes}
        }

        # All validation/encoding has succeeded at this point; build the new
        # compound file via a temp sibling of the destination.
        dest_dir = os.path.dirname(os.path.abspath(output_path)) or "."
        try:
            os.makedirs(dest_dir, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                prefix=".cfb-props-", suffix=".tmp", dir=dest_dir
            )
            os.close(fd)
        except OSError as exc:
            raise CfbRewriteError(
                f"cannot create temporary output in {dest_dir!r}: {exc}"
            ) from exc
        try:
            output_size = rewrite_cfb(
                cfb, {stream_path: new_stream}, tmp_path
            )
        except BaseException:
            _silent_unlink(tmp_path)
            raise

    # Re-open the finished temp file with the strict parser and verify the
    # round trip before committing.
    try:
        _verify_output(
            tmp_path,
            input_path,
            stream_path,
            new_stream,
            changes,
            unchanged_before,
        )
        os.replace(tmp_path, output_path)
    except BaseException:
        _silent_unlink(tmp_path)
        raise

    unchanged = tuple(
        sorted(prop.name for prop in unchanged_before.values())
    )
    return UpdateReport(
        output_path=output_path,
        added=tuple(sorted(added)),
        replaced=tuple(sorted(replaced)),
        deleted=tuple(sorted(deleted)),
        unchanged=unchanged,
        output_size=output_size,
    )


def _verify_output(
    tmp_path: str,
    input_path: str,
    stream_path: Tuple[str, ...],
    new_stream: bytes,
    changes: Mapping[str, Any],
    unchanged_before: Dict[int, Property],
) -> None:
    with StrictCfb.open(tmp_path) as out_cfb:
        entry = out_cfb.resolve(stream_path)
        written = b"".join(
            out_cfb.open_reader(entry).iter_chunks(1 << 20)
        )
        if written != new_stream:
            raise CfbRewriteError(
                "verification failed: the stored summary stream does not "
                "match the encoded bytes"
            )
        reparsed = parse_property_set_stream(
            written, stream_name=DOCUMENT_SUMMARY_STREAM
        )
        sec = reparsed.user_defined
        if sec is None:
            raise CfbRewriteError(
                "verification failed: user-defined section disappeared"
            )
        by_name = {
            prop.name.lower(): prop
            for pid, prop in sec.properties.items()
            if prop.name
        }
        for name, value in changes.items():
            key = name.lower()
            if value is DELETE:
                if key in by_name:
                    raise CfbRewriteError(
                        f"verification failed: deleted property {name!r} "
                        "is still present"
                    )
                continue
            prop = by_name.get(key)
            if prop is None:
                raise CfbRewriteError(
                    f"verification failed: property {name!r} is missing"
                )
            if isinstance(value, bool):
                if prop.type != 0x000B or prop.value is not value:
                    raise CfbRewriteError(
                        f"verification failed: {name!r} did not round-trip "
                        "as VT_BOOL"
                    )
            elif isinstance(value, int):
                if prop.type != 0x0003 or prop.value != value:
                    raise CfbRewriteError(
                        f"verification failed: {name!r} did not round-trip "
                        "as VT_I4"
                    )
            else:
                if prop.type != 0x001F or prop.value != value:
                    raise CfbRewriteError(
                        f"verification failed: {name!r} did not round-trip "
                        "as VT_LPWSTR"
                    )
        for pid, old in unchanged_before.items():
            prop = sec.properties.get(pid)
            if prop is None:
                raise CfbRewriteError(
                    f"verification failed: untouched property id {pid} "
                    f"({old.name!r}) disappeared"
                )
            if prop.raw_tpv != old.raw_tpv:
                raise CfbRewriteError(
                    f"verification failed: untouched property {old.name!r} "
                    "changed encoding"
                )

        # Every other stream must be byte-identical to the source.
        with StrictCfb.open(input_path) as src_cfb:
            src_paths = {
                e.path for e in src_cfb.entries
                if e.etype == 2 and e.path is not None
            }
            out_paths = {
                e.path for e in out_cfb.entries
                if e.etype == 2 and e.path is not None
            }
            if src_paths != out_paths:
                raise CfbRewriteError(
                    "verification failed: the set of stream paths changed"
                )
            for path in sorted(src_paths):
                if path == stream_path:
                    continue
                src_entry = src_cfb.resolve(path)
                out_entry = out_cfb.resolve(path)
                src_bytes = b"".join(
                    src_cfb.open_reader(src_entry).iter_chunks(1 << 20)
                )
                out_bytes = b"".join(
                    out_cfb.open_reader(out_entry).iter_chunks(1 << 20)
                )
                if src_bytes != out_bytes:
                    raise CfbRewriteError(
                        "verification failed: stream "
                        f"{'/'.join(path)!r} changed bytes"
                    )


def _silent_unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass
