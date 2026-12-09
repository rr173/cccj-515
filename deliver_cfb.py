#!/usr/bin/env python3
"""Root-level launcher for the cfb_delivery review-station capability.

This is a thin wrapper around :mod:`cfb_delivery.cli` so the capability can
be invoked directly as ``python /workspace/deliver_cfb.py ...`` from any
working directory (the package lives next to this script).

Examples:

    python /workspace/deliver_cfb.py \\
        -i /data/instrument.cfb \\
        -o /review/delivered.cfb \\
        -a Calibration/offset.bin -a Waveforms/raw.wav

    python /workspace/deliver_cfb.py \\
        /data/instrument.cfb /review/delivered.cfb \\
        Calibration/offset.bin Waveforms/raw.wav

    python /workspace/deliver_cfb.py list /data/instrument.cfb
"""

import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from cfb_delivery.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
