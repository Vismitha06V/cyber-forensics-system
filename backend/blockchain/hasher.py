import hashlib
import json


def hash_record(record: dict) -> str:
    """SHA-256 fingerprint of one evidence record.

    Keys are sorted and values serialized the same way every time, so the
    same record always produces the same hash.
    """
    canonical = json.dumps(record, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()