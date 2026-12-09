"""cfb_props - strict MS-OLEPS custom property editing inside CFB v3 files.

Typical use::

    from cfb_props import read_custom_properties, update_custom_properties, DELETE

    props = read_custom_properties("instrument.cfb")
    report = update_custom_properties(
        "instrument.cfb",
        {
            "RunId": "RT-2026-00042-é",  # str -> VT_LPWSTR
            "Retest": True,                    # bool -> VT_BOOL
            "CalibNo": 4242,                   # int -> VT_I4
            "Obsolete": DELETE,                # remove a name
        },
        "instrument-retest.cfb",
    )

The source CFB is never modified; malformed property streams raise
:class:`OlepsFormatError` with the offending section/property/offset before any
output file is created.
"""

from .errors import (
    CfbRewriteError,
    OlepsError,
    OlepsFormatError,
    PropertyUpdateError,
)
from .oleps import (
    RawProperty,
    encode_property_set_stream,
    parse_property_set_stream,
    rebuild_user_defined_section,
)
from .service import (
    DELETE,
    CustomProperty,
    UpdateReport,
    read_custom_properties,
    update_custom_properties,
)

__all__ = [
    "read_custom_properties",
    "update_custom_properties",
    "DELETE",
    "CustomProperty",
    "UpdateReport",
    "RawProperty",
    "OlepsError",
    "OlepsFormatError",
    "PropertyUpdateError",
    "CfbRewriteError",
    "parse_property_set_stream",
    "encode_property_set_stream",
    "rebuild_user_defined_section",
]

__version__ = "1.0.0"
