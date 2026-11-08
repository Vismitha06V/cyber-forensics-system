import hashlib
import json
from datetime import datetime, timezone

from backend.blockchain.hasher import hash_record

GENESIS_HASH = "0" * 64


class Block:
    def __init__(self, index: int, record_hashes: list, previous_hash: str):
        self.index = index
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.record_hashes = record_hashes
        self.previous_hash = previous_hash
        self.hash = self.compute_hash()

    def compute_hash(self) -> str:
        body = json.dumps(
            {
                "index": self.index,
                "timestamp": self.timestamp,
                "record_hashes": self.record_hashes,
                "previous_hash": self.previous_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "record_hashes": self.record_hashes,
            "previous_hash": self.previous_hash,
            "hash": self.hash,
        }


class EvidenceChain:
    def __init__(self):
        self.blocks = [Block(0, [], GENESIS_HASH)]

    def add_block(self, records: list) -> Block:
        """Hash each record and seal them into a new block."""
        record_hashes = [hash_record(r) for r in records]
        block = Block(len(self.blocks), record_hashes, self.blocks[-1].hash)
        self.blocks.append(block)
        return block

    def verify(self) -> tuple[bool, str]:
        """Return (is_valid, message). Detects any edited block."""
        for i, block in enumerate(self.blocks):
            if block.hash != block.compute_hash():
                return False, f"Block {i} content was altered"
            if i > 0 and block.previous_hash != self.blocks[i - 1].hash:
                return False, f"Chain broken between block {i - 1} and {i}"
        return True, "Chain is intact"

    def verify_records(self, records: list) -> list:
        """Check records against the hashes stored in the chain.

        Returns the indexes of records that no longer match.
        """
        stored = [h for b in self.blocks for h in b.record_hashes]
        return [
            i for i, r in enumerate(records)
            if i >= len(stored) or hash_record(r) != stored[i]
        ]