"""Cases group the datasets for one investigation.

A case is a folder under the data directory:  cases/<id>/case.json
Datasets keep their own custody logs. A case shows each dataset with its log status.
Visibility follows the team rule used for datasets: admins see every case, others see their team's cases only.
"""
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from backend.web import datasets

TITLE_MAX = 80
DESCRIPTION_MAX = 500
_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
_lock = threading.Lock()


class CaseError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _read(folder: Path) -> Optional[dict]:
    path = folder / "case.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_case(root: Path, case_id: str) -> Optional[dict]:
    if not _ID_PATTERN.match(case_id or ""):
        return None
    return _read(root / case_id)


def _save(folder: Path, case: dict) -> None:
    (folder / "case.json").write_text(json.dumps(case, indent=2), encoding="utf-8")


def can_see(user, case: dict) -> bool:
    if user.role == "admin":
        return True
    return bool(user.team) and case.get("team") == user.team


def create_case(root: Path, user, title: str, description: str) -> dict:
    title = (title or "").strip()
    description = (description or "").strip()
    if not 1 <= len(title) <= TITLE_MAX:
        raise CaseError(400, f"Give the case a title between 1 and {TITLE_MAX} characters.")
    if len(description) > DESCRIPTION_MAX:
        raise CaseError(400, f"The description can be at most {DESCRIPTION_MAX} characters.")
    case = {
        "id": uuid.uuid4().hex,
        "title": title,
        "description": description,
        "team": user.team,
        "created_by": user.email,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset_ids": [],
    }
    folder = root / case["id"]
    folder.mkdir(parents=True)
    _save(folder, case)
    return case


def list_visible(root: Path, user) -> list[dict]:
    if not root.is_dir():
        return []
    found = []
    for folder in root.iterdir():
        case = _read(folder) if folder.is_dir() else None
        if case and can_see(user, case):
            found.append({k: case[k] for k in ("id", "title", "team", "created_by", "created_at")}
                         | {"datasets": len(case["dataset_ids"])})
    return sorted(found, key=lambda c: c["created_at"], reverse=True)


def add_dataset(root: Path, datasets_root: Path, case: dict, dataset_meta: dict, user) -> dict:
    """Link a dataset to a case. Both must belong to the same team, and the link is logged on the dataset."""
    if dataset_meta["team"] != case["team"]:
        raise CaseError(400, "A dataset can only be added to a case of the same team.")
    with _lock:
        if dataset_meta["id"] in case["dataset_ids"]:
            return case
        case["dataset_ids"].append(dataset_meta["id"])
        _save(root / case["id"], case)
    datasets.append_custody(datasets_root, dataset_meta["id"], user.email, "added_to_case",
                            {"case_id": case["id"], "case_title": case["title"]})
    return case


def case_view(datasets_root: Path, case: dict) -> dict:
    """The case with each dataset's details and whether its custody log is intact."""
    items = []
    for dataset_id in case["dataset_ids"]:
        meta = datasets.load_meta(datasets_root, dataset_id)
        if meta is None:
            continue
        ok, message = datasets.verify_custody(datasets.read_custody(datasets_root, dataset_id))
        items.append({
            "id": meta["id"], "name": meta["name"], "rows": meta["rows"],
            "uploaded_at": meta["uploaded_at"], "custody_intact": ok, "custody_message": message,
        })
    return {**{k: case[k] for k in ("id", "title", "description", "team", "created_by", "created_at")},
            "datasets": items}
