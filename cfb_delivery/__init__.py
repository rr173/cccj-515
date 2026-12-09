"""cfb_delivery - secure, streaming CFB v3 delivery for the review station.

The package delivers a *minimal clean* Compound File Binary (CFB, OLE2) file
that contains only operator-approved streams and their ancestor storages.

Typical use (Python API)::

    from cfb_delivery import deliver

    report = deliver(
        "/data/instrument.cfb",
        ["Calibration/offset.bin", "Waveforms/raw.wav"],
        "/out/review.cfb",
    )

Command line::

    python -m cfb_delivery -i instrument.cfb \
        -a Calibration/offset.bin -a Waveforms/raw.wav \
        -o review.cfb

See ``cfb_delivery/cli.py`` and ``CFB_DELIVERY.md`` (in the workspace root)
for the full contract.
"""

from .errors import (
    CfbDeliveryError,
    CfbFormatError,
    OutputError,
    PathSelectionError,
)
from .service import DeliveryReport, DeliveredEntry, deliver, list_cfb_paths
from .strict_cfb import StrictCfb

__all__ = [
    "deliver",
    "list_cfb_paths",
    "DeliveryReport",
    "DeliveredEntry",
    "StrictCfb",
    "CfbDeliveryError",
    "CfbFormatError",
    "PathSelectionError",
    "OutputError",
]

__version__ = "1.0.0"
