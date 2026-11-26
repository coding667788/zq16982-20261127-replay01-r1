from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .diffing import diff_case
from .model import load_case
from .repair import repair_case


def _write_json(payload: dict[str, Any], output: str | Path | None) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False)
    if output is None or str(output) == "-":
        sys.stdout.reconfigure(encoding="utf-8")
        print(text)
    else:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="policyshard",
        description="Symbolic security-policy diff and bounded repair solver.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    diff_parser = sub.add_parser("diff", help="Compare baseline and candidate in a CASE file")
    diff_parser.add_argument("case", help="Path to a JSON CASE file")
    diff_parser.add_argument("-o", "--output", help="Write JSON report here instead of stdout")

    repair_parser = sub.add_parser("repair", help="Choose the minimum-cost optional replacements")
    repair_parser.add_argument("case", help="Path to a JSON repair CASE file")
    repair_parser.add_argument("-o", "--output", help="Write JSON report here instead of stdout")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        case = load_case(args.case)
        if args.command == "diff":
            payload = diff_case(case)
        elif args.command == "repair":
            payload = repair_case(case)
        else:  # pragma: no cover - argparse enforces this
            parser.error(f"unknown command {args.command!r}")
            return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"policyshard: error: {exc}", file=sys.stderr)
        return 2

    _write_json(payload, getattr(args, "output", None))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
