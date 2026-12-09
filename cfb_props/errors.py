"""Explicit, locatable errors for the MS-OLEPS / CFB property editor.

Every failure that the editor can diagnose itself derives from
:class:`OlepsError` and carries enough structured context (section index,
property id, byte offset, stream name) for a station log to point at the
offending bytes instead of a generic "parse error".
"""

from __future__ import annotations

from typing import Optional


class OlepsError(Exception):
    """Base class for every failure raised by the property editor."""


class OlepsFormatError(OlepsError):
    """A CFB property stream violates [MS-OLEPS] or is truncated.

    The message always names the stream/section/property or the byte offset
    where the defect was detected.
    """

    def __init__(
        self,
        message: str,
        *,
        stream: Optional[str] = None,
        section: Optional[int] = None,
        property_id: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> None:
        self.message = message
        self.stream = stream
        self.section = section
        self.property_id = property_id
        self.offset = offset
        super().__init__(str(self))

    def __str__(self) -> str:
        ctx = []
        if self.stream is not None:
            ctx.append(f"stream={self.stream!r}")
        if self.section is not None:
            ctx.append(f"section={self.section}")
        if self.property_id is not None:
            ctx.append(f"property_id={self.property_id}")
        if self.offset is not None:
            ctx.append(f"section_offset=0x{self.offset:X}")
        if ctx:
            return f"{self.message} [{' '.join(ctx)}]"
        return self.message


class PropertyUpdateError(OlepsError):
    """The caller-supplied edit batch is invalid (bad names/values/targets)."""


class CfbRewriteError(OlepsError):
    """The rewritten CFB could not be produced, verified or committed."""
