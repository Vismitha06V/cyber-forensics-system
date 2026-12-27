"""Search and filter the timeline. The text index is built once at startup, not per request."""
from typing import Optional


def build_index(timeline: list) -> list:
    """One lowercase string per event, holding the fields a person can search by."""
    return [
        " ".join(str(e[k]) for k in ("label", "predicted_label", "category", "severity")).lower()
        for e in timeline
    ]


def search_events(timeline: list, index: list, *, text: str = "", label: Optional[str] = None,
                  anomalies_only: bool = False, offset: int = 0, limit: int = 100) -> tuple[list, int]:
    """Return (one page of matching events, total number of matches)."""
    needle = text.strip().lower()
    matches = []
    for position, event in enumerate(timeline):
        if anomalies_only and not event["is_anomaly"]:
            continue
        if label and event["label"] != label and event["predicted_label"] != label:
            continue
        if needle and needle not in index[position]:
            continue
        matches.append(event)
    return matches[offset:offset + limit], len(matches)


def labels_in(timeline: list) -> list:
    """The distinct labels, for the filter list."""
    return sorted({e["label"] for e in timeline} | {e["predicted_label"] for e in timeline})
