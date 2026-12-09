"""Command line interface for cfb_props custom-property editing.

Examples::

    # list custom properties
    python3 -m cfb_props list instrument.cfb

    # set/add properties (type inferred from the JSON-ish value)
    python3 -m cfb_props set instrument.cfb out.cfb \
        --str RunId=RT-001 --int CalibNo=4242 --bool Retest=true \
        --delete Obsolete

Exit codes: 0 success; 2 bad arguments/batch; 3 malformed property stream or
CFB; 5 output/commit failure.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict

from .errors import CfbRewriteError, OlepsFormatError, PropertyUpdateError
from .service import DELETE, read_custom_properties, update_custom_properties


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cfb_props",
        description="Edit MS-OLEPS user-defined properties inside a CFB v3 file.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="print custom properties as JSON")
    p_list.add_argument("input")

    p_set = sub.add_parser("set", help="apply a batch of edits atomically")
    p_set.add_argument("input")
    p_set.add_argument("output")
    p_set.add_argument(
        "--str", dest="strs", action="append", default=[],
        metavar="NAME=VALUE", help="set NAME to a Unicode string (VT_LPWSTR)",
    )
    p_set.add_argument(
        "--int", dest="ints", action="append", default=[],
        metavar="NAME=VALUE", help="set NAME to a signed 32-bit int (VT_I4)",
    )
    p_set.add_argument(
        "--bool", dest="bools", action="append", default=[],
        metavar="NAME=TRUE|FALSE", help="set NAME to a boolean (VT_BOOL)",
    )
    p_set.add_argument(
        "--delete", dest="deletes", action="append", default=[],
        metavar="NAME", help="delete NAME",
    )
    return parser


def _split_kv(token: str) -> tuple:
    if "=" not in token:
        raise PropertyUpdateError(f"expected NAME=VALUE, got {token!r}")
    name, value = token.split("=", 1)
    if not name:
        raise PropertyUpdateError("property name must not be empty")
    return name, value


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "list":
            props = read_custom_properties(args.input)
            payload = {
                name: {
                    "property_id": p.property_id,
                    "type": f"0x{p.type:04X}",
                    "value": (
                        p.value.__dict__ if isinstance(p.value, object)
                        and p.value.__class__.__name__ == "RawProperty"
                        else p.value
                    ),
                }
                for name, p in sorted(props.items())
            }
            json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
            sys.stdout.write("\n")
            return 0

        changes: Dict[str, Any] = {}
        for token in args.strs:
            name, value = _split_kv(token)
            changes[name] = value
        for token in args.ints:
            name, value = _split_kv(token)
            try:
                changes[name] = int(value, 10)
            except ValueError as exc:
                raise PropertyUpdateError(
                    f"--int value for {name!r} is not an integer: {value!r}"
                ) from exc
        for token in args.bools:
            name, value = _split_kv(token)
            low = value.strip().lower()
            if low in ("true", "1", "yes"):
                changes[name] = True
            elif low in ("false", "0", "no"):
                changes[name] = False
            else:
                raise PropertyUpdateError(
                    f"--bool value for {name!r} must be true/false, got {value!r}"
                )
        for name in args.deletes:
            changes[name] = DELETE

        if not changes:
            raise PropertyUpdateError(
                "no edits supplied; use --str/--int/--bool/--delete"
            )
        report = update_custom_properties(args.input, changes, args.output)
        json.dump(
            {
                "output": report.output_path,
                "added": list(report.added),
                "replaced": list(report.replaced),
                "deleted": list(report.deleted),
                "unchanged": list(report.unchanged),
                "output_size": report.output_size,
            },
            sys.stdout, ensure_ascii=False, indent=2,
        )
        sys.stdout.write("\n")
        return 0
    except PropertyUpdateError as exc:
        print(f"argument/batch error: {exc}", file=sys.stderr)
        return 2
    except OlepsFormatError as exc:
        print(f"malformed property stream or CFB: {exc}", file=sys.stderr)
        return 3
    except CfbRewriteError as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
