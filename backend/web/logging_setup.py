"""Application logging. Records events, never passwords, tokens, cookies or email addresses.

Lines go to the console and to a rotating file (logs/app.log by default, set LOG_DIR to change it).
The file is capped at 5 MB with 5 old copies kept, so it cannot fill the disk.
"""
import logging
import os
from collections import deque
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[2]
LOG_FILE: Optional[Path] = None
_configured = False
FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def configure_logging() -> None:
    global _configured, LOG_FILE
    if _configured:
        return
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(level=level, format=FORMAT)
    log_dir = Path(os.environ.get("LOG_DIR") or ROOT / "logs")
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        LOG_FILE = log_dir / "app.log"
        handler = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
        handler.setFormatter(logging.Formatter(FORMAT))
        logging.getLogger().addHandler(handler)
    except OSError:
        LOG_FILE = None                      # no writable folder: keep logging to the console only
        logging.getLogger("evidence.api").warning("log file could not be opened; logging to the console only")
    _configured = True


def read_recent(lines: int = 200) -> list:
    """The last lines of the log file, oldest first. Empty if there is no file."""
    if LOG_FILE is None or not LOG_FILE.is_file():
        return []
    with LOG_FILE.open("r", encoding="utf-8", errors="replace") as handle:
        return list(deque(handle, maxlen=lines))
