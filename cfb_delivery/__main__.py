"""``python -m cfb_delivery`` entry point."""

import os
import sys

# Allow direct execution of this file (``python /workspace/cfb_delivery/__main__.py``)
# by making the workspace root importable.
if __package__ in (None, ""):
    _here = os.path.dirname(os.path.abspath(__file__))
    _root = os.path.dirname(_here)
    if _root not in sys.path:
        sys.path.insert(0, _root)
    __package__ = "cfb_delivery"

from cfb_delivery.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
