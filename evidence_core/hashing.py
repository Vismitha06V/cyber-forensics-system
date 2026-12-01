import hashlib
import json
from pathlib import Path
from typing import Union


def hash_record(record: dict) -> str:
    """SHA-256 fingerprint of one evidence record.

    Keys are sorted and values serialized the same way every time, so the
    same record always produces the same hash.
    """
    canonical = json.dumps(record, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def hash_file(path: Union[str, Path], chunk_size: int = 65536) -> str:
    """Compute the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()
