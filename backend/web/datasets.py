"""Team datasets: upload a flow CSV, seal it, and later check copies against that seal.

Each dataset lives in its own folder under the data directory:
    datasets/<id>/original.csv   the uploaded file, exactly as received
    datasets/<id>/seal.json      metadata plus the full sealed chain, written once at upload

The full chain is stored, not re-made later, because each block carries the time it was sealed.
A copy is checked against the saved chain, so the check still works after a restart.
Nothing here uses the client's file name on disk.
"""
import hashlib
import json
import re
import shutil
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pandas as pd

from backend.blockchain.chain import EvidenceChain
from backend.blockchain.verifier import seal_evidence, verify_csv

REQUIRED_COLUMNS = ("label", "predicted_label", "is_anomaly")
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_ROWS = 200_000
NAME_MAX = 80
_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")


class DatasetError(Exception):
    """A problem the user can fix. The message is safe to show."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _public(meta: dict) -> dict:
    """What the browser may see: everything except the chain itself."""
    return {k: v for k, v in meta.items() if k != "chain"}


def _read_meta(folder: Path) -> Optional[dict]:
    seal = folder / "seal.json"
    if not seal.is_file():
        return None
    try:
        return json.loads(seal.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_meta(root: Path, dataset_id: str) -> Optional[dict]:
    if not _ID_PATTERN.match(dataset_id or ""):
        return None
    return _read_meta(root / dataset_id)


def can_see(user, meta: dict) -> bool:
    """Admins see every dataset. Everyone else sees only their own team's, and only if they have a team."""
    if user.role == "admin":
        return True
    return bool(user.team) and meta.get("team") == user.team


def list_visible(root: Path, user) -> list[dict]:
    if not root.is_dir():
        return []
    found = []
    for folder in root.iterdir():
        meta = _read_meta(folder) if folder.is_dir() else None
        if meta and can_see(user, meta):
            found.append(_public(meta))
    return sorted(found, key=lambda m: m.get("uploaded_at", ""), reverse=True)


def store_upload(root: Path, name: str, user, content: bytes) -> dict:
    """Validate the CSV, seal it, and save it. Returns the public metadata."""
    name = (name or "").strip()
    if not 1 <= len(name) <= NAME_MAX:
        raise DatasetError(400, f"Give the dataset a name between 1 and {NAME_MAX} characters.")
    if not content:
        raise DatasetError(400, "The file is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise DatasetError(413, "The file is larger than 25 MB.")

    dataset_id = uuid.uuid4().hex
    folder = root / dataset_id
    folder.mkdir(parents=True)
    try:
        original = folder / "original.csv"
        original.write_bytes(content)
        df = _read_csv(original)
        missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
        if missing:
            raise DatasetError(400, "The file is missing these columns: " + ", ".join(missing) + ".")
        if df.empty:
            raise DatasetError(400, "The file has no rows.")
        if len(df) > MAX_ROWS:
            raise DatasetError(400, f"The file has more than {MAX_ROWS:,} rows.")
        if df[list(REQUIRED_COLUMNS)].isna().any().any():
            raise DatasetError(400, "Some rows are missing label, predicted_label or is_anomaly.")

        chain = seal_evidence(str(original))
        meta = {
            "id": dataset_id,
            "name": name,
            "team": user.team,
            "uploaded_by": user.email,
            "uploaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "rows": int(len(df)),
            "blocks": len(chain.blocks) - 1,       # data blocks, not counting the genesis block
            "chain": chain.to_dict(),
        }
        (folder / "seal.json").write_text(json.dumps(meta), encoding="utf-8")
        append_custody(root, dataset_id, user.email, "uploaded",
                       {"file_sha256": sha256_hex(content), "rows": meta["rows"], "blocks": meta["blocks"]})
        return _public(meta)
    except Exception:
        shutil.rmtree(folder, ignore_errors=True)   # never leave a half-sealed dataset behind
        raise


def check_copy(root: Path, meta: dict, content: bytes, actor: str, fmt: str = "json") -> dict:
    """Compare an uploaded copy with the saved seal of a dataset, and record the check in the custody log."""
    if not content:
        raise DatasetError(400, "The copy is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise DatasetError(413, "The file is larger than 25 MB.")

    folder = root / meta["id"]
    chain = EvidenceChain.from_dict(meta["chain"])
    chain_ok, chain_message = chain.verify()
    # The stored original must still match its own seal. If it does not, the server copy was changed.
    stored = verify_csv(chain, str(folder / "original.csv"))

    with tempfile.TemporaryDirectory() as tmp:
        copy_path = Path(tmp) / "copy.csv"
        copy_path.write_bytes(content)
        df = _read_csv(copy_path)
        missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
        if missing:
            raise DatasetError(400, "The copy is missing these columns: " + ", ".join(missing) + ".")
        result = verify_csv(chain, str(copy_path))

    copy_sha256 = sha256_hex(content)
    append_custody(root, meta["id"], actor, "checked", {
        "copy_sha256": copy_sha256,
        "format": fmt,
        "records_checked": result["records_checked"],
        "altered_count": result["altered_count"],
        "stored_original_intact": chain_ok and stored["altered_count"] == 0,
    })
    return {
        "dataset_id": meta["id"],
        "dataset_name": meta["name"],
        "chain_intact": chain_ok,
        "chain_message": chain_message,
        "stored_original_intact": chain_ok and stored["altered_count"] == 0,
        "records_checked": result["records_checked"],
        "altered_rows": result["altered_rows"],
        "altered_count": result["altered_count"],
        "copy_sha256": copy_sha256,
    }


GENESIS_CUSTODY = "0" * 64
_custody_lock = threading.Lock()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entry_hash(body: dict) -> str:
    return sha256_hex(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def read_custody(root: Path, dataset_id: str) -> list:
    """Every custody entry for a dataset, oldest first."""
    path = root / dataset_id / "custody.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def append_custody(root: Path, dataset_id: str, actor: str, action: str, details: dict) -> dict:
    """Add one entry. Each entry holds the hash of the one before, so any edit breaks the chain."""
    with _custody_lock:
        entries = read_custody(root, dataset_id)
        prev = entries[-1]["hash"] if entries else GENESIS_CUSTODY
        body = {
            "n": len(entries),
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "actor": actor,
            "action": action,
            "details": details,
            "prev": prev,
        }
        entry = dict(body, hash=_entry_hash(body))
        with (root / dataset_id / "custody.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


def verify_custody(entries: list) -> tuple[bool, str]:
    prev = GENESIS_CUSTODY
    for i, entry in enumerate(entries):
        if entry.get("n") != i:
            return False, f"Entry {i} is out of order."
        if entry.get("prev") != prev:
            return False, f"Entry {i} does not follow entry {i - 1}."
        body = {k: entry[k] for k in ("n", "at", "actor", "action", "details", "prev")}
        if _entry_hash(body) != entry.get("hash"):
            return False, f"Entry {i} was altered."
        prev = entry["hash"]
    return True, f"{len(entries)} entries, chain intact."


def _read_csv(path: Path) -> pd.DataFrame:
    try:
        return pd.read_csv(path)
    except (pd.errors.ParserError, pd.errors.EmptyDataError, ValueError, UnicodeDecodeError):
        raise DatasetError(400, "The file is not a readable CSV.")
