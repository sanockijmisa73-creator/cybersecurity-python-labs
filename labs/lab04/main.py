"""Command-line interface for the NVD reporting utility."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER


def load_response(path: str | Path) -> Any:
    """Read an offline JSON response as UTF-8."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise ValueError("Cannot read input file") from None
    except (UnicodeError, ValueError):
        raise ValueError("Invalid UTF-8 JSON input") from None


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, obtain and validate data, and return an exit code."""
    parser = argparse.ArgumentParser(description="NVD CVE report")
    parser.add_argument("--cve", required=True)
    parser.add_argument("--input", type=Path)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", args.cve):
        parser.error("Invalid CVE identifier")
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not 1 <= VARIANT_NUMBER <= 15
    ):
        parser.error("Variant must be an integer from 1 to 15")
    try:
        payload = (
            load_response(args.input)
            if args.input is not None
            else api_client.fetch_response(args.cve)
        )
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
