import hashlib
import json
from datetime import datetime, timezone
from typing import Optional

from evidence_core.hashing import hash_record

GENESIS_HASH = "0" * 64


class Block:
    def __init__(
        self,
        index: int,
        record_hashes: list,
        previous_hash: str,
        timestamp: Optional[str] = None,
        block_hash: Optional[str] = None,
    ):
        self.index = index
        self.timestamp = timestamp if timestamp is not None else datetime.now(timezone.utc).isoformat()
        self.record_hashes = list(record_hashes)
        self.previous_hash = previous_hash
        self.hash = block_hash if block_hash is not None else self.compute_hash()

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

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        return cls(
            index=int(data["index"]),
            record_hashes=list(data["record_hashes"]),
            previous_hash=str(data["previous_hash"]),
            timestamp=str(data["timestamp"]),
            block_hash=str(data["hash"]),
        )


class EvidenceChain:
    def __init__(self, blocks: Optional[list] = None):
        if blocks is not None:
            self.blocks = list(blocks)
        else:
            self.blocks = [Block(0, [], GENESIS_HASH)]

    def add_block(self, records: list) -> Block:
        """Hash each record and seal them into a new block."""
        record_hashes = [hash_record(r) for r in records]
        block = Block(len(self.blocks), record_hashes, self.blocks[-1].hash)
        self.blocks.append(block)
        return block

    def verify(self) -> tuple[bool, str]:
        """Return (is_valid, message). Detects any edited block."""
        if not self.blocks:
            return False, "Chain has no blocks"
        if self.blocks[0].previous_hash != GENESIS_HASH:
            return False, "Genesis block previous_hash does not match expected genesis hash"
        for i, block in enumerate(self.blocks):
            if block.hash != block.compute_hash():
                return False, f"Block {i} content was altered"
            if i > 0 and block.previous_hash != self.blocks[i - 1].hash:
                return False, f"Chain broken between block {i - 1} and {i}"
        return True, "Chain is intact"

    def verify_records(self, records: list) -> list:
        """Check records against the hashes stored in the chain.

        Returns the 0-based indexes of records that are altered, extra, or missing.
        """
        stored = [h for b in self.blocks for h in b.record_hashes]
        altered = [
            i for i, r in enumerate(records)
            if i >= len(stored) or hash_record(r) != stored[i]
        ]
        if len(records) < len(stored):
            altered.extend(range(len(records), len(stored)))
        return altered

    def to_dict(self) -> dict:
        return {
            "genesis_hash": GENESIS_HASH,
            "blocks": [block.to_dict() for block in self.blocks],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceChain":
        blocks = [Block.from_dict(b) for b in data["blocks"]]
        return cls(blocks=blocks)
