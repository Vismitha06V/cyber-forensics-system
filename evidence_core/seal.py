import csv
from pathlib import Path
from typing import Union

from evidence_core.chain import EvidenceChain, GENESIS_HASH


def _read_csv_rows(path: Union[str, Path]) -> list[dict]:
    """Read all rows from a CSV file as plain dictionaries of column -> value."""
    with open(path, "r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle, restkey="__extra__", restval=None)
        return [dict(row) for row in reader]


def seal_csv(path: Union[str, Path], block_size: int = 1000) -> dict:
    """Read any CSV, hash each row across all columns, and return the chain as a dict."""
    if block_size <= 0:
        raise ValueError("block_size must be a positive integer")

    rows = _read_csv_rows(path)
    chain = EvidenceChain()
    for start in range(0, len(rows), block_size):
        chain.add_block(rows[start : start + block_size])

    result = chain.to_dict()
    result["block_size"] = block_size
    result["record_count"] = len(rows)
    return result


def _build_summary(chain_intact: bool, chain_message: str, records_checked: int, altered_count: int) -> str:
    if not chain_intact:
        if altered_count > 0:
            return (
                f"Chain integrity check failed ({chain_message}) and "
                f"{altered_count} of {records_checked} records did not match."
            )
        return f"Chain integrity check failed: {chain_message}."
    if altered_count == 0:
        return f"All {records_checked} records match the sealed chain with 0 altered rows."
    return f"Chain is intact, but {altered_count} of {records_checked} records were altered."


def verify_csv(seal: dict, path: Union[str, Path]) -> dict:
    """Verify a CSV file against a sealed chain dict and report any altered rows."""
    chain_data = seal["chain"] if isinstance(seal, dict) and "chain" in seal and "blocks" not in seal else seal
    chain = EvidenceChain.from_dict(chain_data)
    ok, message = chain.verify()
    rows = _read_csv_rows(path)
    altered = chain.verify_records(rows)
    altered_count = len(altered)

    return {
        "chain_intact": ok,
        "chain_message": message,
        "records_checked": len(rows),
        "altered_rows": altered,
        "altered_count": altered_count,
        "summary": _build_summary(ok, message, len(rows), altered_count),
    }
