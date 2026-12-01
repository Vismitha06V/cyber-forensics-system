import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

from evidence_core.hashing import hash_file
from evidence_core.seal import seal_csv, verify_csv
from evidence_cli import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence",
        description="Seal and verify CSV evidence integrity with a SHA-256 hash chain.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    seal_parser = subparsers.add_parser(
        "seal",
        help="Seal a CSV file into a portable .evbundle JSON file.",
    )
    seal_parser.add_argument("file", help="Path to the source CSV file.")
    seal_parser.add_argument(
        "--case",
        required=True,
        dest="case_id",
        help="Case identifier used to name the output bundle (<id>.evbundle).",
    )
    seal_parser.add_argument(
        "--out",
        default=".",
        dest="out_dir",
        help="Output directory for <id>.evbundle (default: current directory).",
    )

    check_parser = subparsers.add_parser(
        "check",
        help="Verify a CSV copy against a sealed .evbundle file.",
    )
    check_parser.add_argument("bundle", help="Path to the .evbundle file.")
    check_parser.add_argument("copy_csv", help="Path to the CSV copy to verify.")

    return parser


def _cmd_seal(file_path: str, case_id: str, out_dir: str) -> int:
    source = Path(file_path)
    if not source.is_file():
        print(f"Error: source CSV not found: {source}", file=sys.stderr)
        return 1

    clean_case = case_id.strip()
    if not clean_case or any(sep in clean_case for sep in ("/", "\\", "..")):
        print(f"Error: invalid case id: {case_id!r}", file=sys.stderr)
        return 1

    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = output_dir / f"{clean_case}.evbundle"

    chain = seal_csv(source)
    bundle = {
        "case_id": clean_case,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_filename": source.name,
        "row_count": chain["record_count"],
        "file_sha256": hash_file(source),
        "chain": chain,
        "tool_version": __version__,
    }

    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    print(f"Sealed bundle: {bundle_path}")
    print(f"Case ID: {bundle['case_id']}")
    print(f"Source file: {bundle['source_filename']}")
    print(f"Rows sealed: {bundle['row_count']}")
    print(f"Blocks sealed: {len(chain['blocks'])}")
    print(f"File SHA-256: {bundle['file_sha256']}")
    return 0


def _cmd_check(bundle_path_str: str, copy_csv_str: str) -> int:
    bundle_path = Path(bundle_path_str)
    copy_csv = Path(copy_csv_str)

    if not bundle_path.is_file():
        print(f"Error: bundle file not found: {bundle_path}", file=sys.stderr)
        return 1
    if not copy_csv.is_file():
        print(f"Error: CSV file not found: {copy_csv}", file=sys.stderr)
        return 1

    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        result = verify_csv(bundle, copy_csv)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"Error: invalid bundle or CSV ({exc})", file=sys.stderr)
        return 1

    intact = result["chain_intact"] and result["altered_count"] == 0
    chain_label = "INTACT" if result["chain_intact"] else "BROKEN"

    print(f"Chain status: {chain_label} ({result['chain_message']})")
    print(f"Records checked: {result['records_checked']}")
    print(f"Altered row numbers: {result['altered_rows']}")
    print(f"Summary: {result['summary']}")
    return 0 if intact else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "seal":
        return _cmd_seal(args.file, args.case_id, args.out_dir)
    if args.command == "check":
        return _cmd_check(args.bundle, args.copy_csv)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
