"""Errors for the CFB review-station delivery capability.

The delivery pipeline separates three kinds of failure so callers (and the
review station) can react differently:

* :class:`CfbFormatError` - the source compound file is malformed or uses an
  unsupported variant.  The message always carries a structural location and/or
  the path of the directory entry involved.
* :class:`PathSelectionError` - an operator-supplied approved path is missing,
  empty, or denotes a storage rather than a stream.
* :class:`OutputError` - the recipient file cannot be written/committed.

All errors are subclasses of :class:`CfbDeliveryError`, so a single ``except
CfbDeliveryError`` catches every expected, explicitly reported failure.
"""

from __future__ import annotations

from typing import Optional


class CfbDeliveryError(Exception):
    """Base class for every explicitly reported delivery failure."""


class CfbFormatError(CfbDeliveryError):
    """The input CFB cannot be trusted or parsed strictly.

    :param message: human readable reason (English technical terms plus the
        structural location).
    :param location: structural location, e.g. ``"header.magic"`` or
        ``"FAT chain of path 'A/B'"``.
    :param path: CFB path involved, when the defect belongs to a stream or
        storage.
    :param sid: directory entry id involved, when known.
    """

    def __init__(
        self,
        message: str,
        *,
        location: Optional[str] = None,
        path: Optional[str] = None,
        sid: Optional[int] = None,
    ) -> None:
        self.message = message
        self.location = location
        self.path = path
        self.sid = sid
        super().__init__(str(self))

    def __str__(self) -> str:
        parts = [self.message]
        ctx = []
        if self.location:
            ctx.append(f"location={self.location}")
        if self.path is not None:
            ctx.append(f"path={self.path!r}")
        if self.sid is not None:
            ctx.append(f"directory_sid={self.sid}")
        if ctx:
            parts.append(" [" + ", ".join(ctx) + "]")
        return "".join(parts)


class PathSelectionError(CfbDeliveryError):
    """An approved-path manifest cannot be matched against the CFB tree."""

    def __init__(
        self,
        message: str,
        *,
        requested: Optional[str] = None,
        nearest: Optional[str] = None,
    ) -> None:
        self.requested = requested
        self.nearest = nearest
        super().__init__(str(self))

    def __str__(self) -> str:
        s = self.args[0] if self.args else ""
        ctx = []
        if self.requested is not None:
            ctx.append(f"requested={self.requested!r}")
        if self.nearest is not None:
            ctx.append(f"nearest_existing={self.nearest!r}")
        if ctx:
            s += " [" + ", ".join(ctx) + "]"
        return s


class OutputError(CfbDeliveryError):
    """The delivery result could not be produced or atomically committed."""
