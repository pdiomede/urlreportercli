from __future__ import annotations

import logging
import logging.handlers
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

LOG_DIR_NAME = "logs"
PACKAGE_LOGGER = "urlreporter"

# A process writes one file, rolled over at LOG_MAX_BYTES and kept to
# LOG_BACKUPS old pieces, so a burst of failures cannot fill the disk. The
# web app also deletes whole files after LOG_RETENTION_DAYS (`prune_logs`,
# run hourly): scanner warnings name the sites scanned, and a long-lived
# server otherwise kept every log since its first start.
LOG_MAX_BYTES = 10 * 1024 * 1024
LOG_BACKUPS = 5
LOG_RETENTION_DAYS = 30


@dataclass
class _LogState:
    path: Path | None = None
    handlers: list[logging.Handler] = field(default_factory=list)


_state = _LogState()


def setup_logger(label: str = "default") -> tuple[logging.Logger, Path]:
    """Configure a process-wide file logger at ./logs/error_<ts>.log.

    Attaches the file handler to the *package* logger ('urlreporter'), so
    every submodule logger (`urlreporter.runner`, `urlreporter.scanners.*`,
    etc.) propagates here automatically without having to be re-configured.

    Idempotent across calls within one process: the second call returns the
    same logger and same path. The `label` argument is kept for backward
    compatibility but no longer affects the file name; one process gets one
    log file.
    """
    pkg = logging.getLogger(PACKAGE_LOGGER)

    if _state.path is not None:
        return pkg, _state.path

    logs_dir = Path.cwd() / LOG_DIR_NAME
    logs_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    log_path = logs_dir / f"error_{ts}.log"

    pkg.setLevel(logging.DEBUG)
    pkg.propagate = False  # don't bubble to root (avoids duplicate stderr noise)

    handler = logging.handlers.RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUPS,
        encoding="utf-8",
        delay=True,
    )
    handler.setLevel(logging.WARNING)
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    pkg.addHandler(handler)
    _state.handlers.append(handler)
    _state.path = log_path
    return pkg, log_path


def prune_logs(
    logs_dir: Path | None = None,
    *,
    max_age_days: int = LOG_RETENTION_DAYS,
    now: float | None = None,
) -> int:
    """Delete `error_*.log` files (and their rotated pieces) last written more
    than `max_age_days` ago. This process's own file is never touched, however
    quiet it has been. Returns how many files were removed."""
    logs_dir = logs_dir or Path.cwd() / LOG_DIR_NAME
    cutoff = (time.time() if now is None else now) - max_age_days * 24 * 3600
    own = _state.path.name if _state.path is not None else None
    removed = 0
    try:
        candidates = list(logs_dir.glob("error_*.log*"))
    except OSError:
        return 0
    for path in candidates:
        if own is not None and (path.name == own or path.name.startswith(own + ".")):
            continue
        try:
            if path.is_file() and path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed
