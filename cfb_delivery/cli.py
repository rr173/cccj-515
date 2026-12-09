"""Command line interface for the CFB review-station delivery capability.

Examples
--------
One or more approved paths (``/``-separated CFB paths, case-insensitive per
CFB rules)::

    python -m cfb_delivery \\
        --input /data/instrument.cfb \\
        --output /review/delivered.cfb \\
        --allow Calibration/offset.bin \\
        --allow Waveforms/raw.wav

Manifest file (JSON; paths may be strings or explicit segment arrays)::

    python -m cfb_delivery --manifest job.json

List every reachable path in a CFB (also performs the strict validation)::

    python -m cfb_delivery list /data/instrument.cfb
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

# Allow direct execution: ``python /workspace/cfb_delivery/cli.py ...``
if __package__ in (None, ""):
    import os as _os
    sys.path.insert(
        0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    )
    __package__ = "cfb_delivery"

from .errors import CfbDeliveryError, CfbFormatError, OutputError, PathSelectionError
from .service import deliver, list_cfb_paths, load_manifest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfb-delivery",
        description=(
            "Build a clean CFB v3 containing only the approved streams and "
            "their ancestor storages.  The source is strictly validated "
            "(including unapproved streams); malformed files are rejected."
        ),
    )
    parser.add_argument(
        "-i", "--input",
        help="local source CFB v3 file (opened read-only)",
    )
    parser.add_argument(
        "-o", "--output",
        help="recipient CFB file path (atomically replaced on success)",
    )
    parser.add_argument(
        "-a", "--allow", action="append", default=[], metavar="PATH",
        help="approved stream full path, e.g. 'Calibration/offset.bin'; "
             "repeat for multiple streams.  Paths are split on '/' and "
             "matched case-insensitively using CFB name rules.",
    )
    parser.add_argument(
        "-m", "--manifest",
        help="JSON manifest with keys input, output, paths; CLI -i/-o/-a "
             "values are merged on top of the manifest.",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print a machine-readable JSON report on success",
    )
    parser.add_argument(
        "--no-verify", action="store_true",
        help="skip read-back byte verification of the temporary output "
             "(not recommended)",
    )
    parser.add_argument(
        "positionals", nargs="*", metavar="ARG",
        help=argparse.SUPPRESS,
    )
    return parser


def _cmd_list(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="cfb-delivery list",
        description="List tree-reachable streams/storages of a CFB after "
                    "strict validation.",
    )
    parser.add_argument("input", help="CFB file to inspect")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        rows = list_cfb_paths(args.input)
    except CfbFormatError as exc:
        print(f"cfb-delivery: 拒绝畸形 CFB / malformed CFB rejected: {exc}",
              file=sys.stderr)
        return 3
    except CfbDeliveryError as exc:
        print(f"cfb-delivery: error: {exc}", file=sys.stderr)
        return 5
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for row in rows:
            print(f"[{row['type']:8s}] {row['path']} ({row['size']} bytes)")
    return 0


def _cmd_deliver(argv: Sequence[str]) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    # Convenience positional form:
    #   cfb-delivery INPUT.cfb OUTPUT.cfb 'A/stream' ['B/stream' ...]
    if args.positionals:
        if args.input or args.output or args.allow or args.manifest:
            parser.error(
                "positional INPUT OUTPUT PATH... cannot be combined with "
                "-i/--input, -o/--output, -a/--allow or --manifest"
            )
        if len(args.positionals) < 2:
            parser.error(
                "usage: cfb-delivery INPUT.cfb OUTPUT.cfb [APPROVED_PATH ...]"
            )
        input_path = args.positionals[0]
        output_path = args.positionals[1]
        paths: list = list(args.positionals[2:])
    else:
        input_path = args.input
        output_path = args.output
        paths = list(args.allow)

    if args.manifest:
        try:
            manifest = load_manifest(args.manifest)
        except CfbDeliveryError as exc:
            print(f"cfb-delivery: {exc}", file=sys.stderr)
            return 2
        input_path = input_path or manifest.get("input")
        output_path = output_path or manifest.get("output")
        manifest_paths = manifest.get("paths", [])
        if not isinstance(manifest_paths, list):
            print("cfb-delivery: manifest 'paths' must be a list",
                  file=sys.stderr)
            return 2
        for item in manifest_paths:
            if isinstance(item, str):
                paths.append(item)
            elif isinstance(item, list):
                # Explicit segments; encode via a JSON-ish marker handled by
                # the API through a list of lists.  The CLI path list below
                # only carries strings, so call deliver with structured input.
                paths.append(item)  # type: ignore[arg-type]
            else:
                print("cfb-delivery: manifest path entries must be strings "
                      "or segment arrays", file=sys.stderr)
                return 2

    if not input_path or not output_path:
        parser.error("both --input and --output are required "
                     "(or provide them in --manifest)")
    if not paths:
        parser.error("at least one approved path is required via --allow "
                     "or the manifest 'paths' list")

    try:
        report = deliver(
            input_path,
            paths,  # type: ignore[arg-type]
            output_path,
            verify=not args.no_verify,
        )
    except PathSelectionError as exc:
        print(f"cfb-delivery: 路径不匹配 / selected path error: {exc}",
              file=sys.stderr)
        return 4
    except CfbFormatError as exc:
        print(f"cfb-delivery: 拒绝畸形 CFB / malformed CFB rejected: {exc}",
              file=sys.stderr)
        return 3
    except OutputError as exc:
        print(f"cfb-delivery: 交付失败 / output error: {exc}", file=sys.stderr)
        return 5
    except CfbDeliveryError as exc:
        print(f"cfb-delivery: error: {exc}", file=sys.stderr)
        return 5
    except Exception as exc:  # safety net: never emit a raw traceback as the
        # station's contractual failure report; the source is never mutated.
        print(f"cfb-delivery: 交付失败 / unexpected failure: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 6

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"Delivered {len(report.entries)} approved stream(s) -> "
              f"{report.output_path}")
        for e in report.entries:
            print(f"  [{e.layout:6s}] {e.path} ({e.size} bytes)")
        print(f"Output file: {report.output_size} bytes; "
              f"read-back verification: "
              f"{'passed' if report.verified else 'skipped'}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "list":
        return _cmd_list(argv[1:])
    if argv and argv[0] == "deliver":
        return _cmd_deliver(argv[1:])
    return _cmd_deliver(argv)


if __name__ == "__main__":
    raise SystemExit(main())
