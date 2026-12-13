"""Background job runner for long operations (scans, audits, training)."""
from __future__ import annotations

import traceback
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable

from app.core.logging import get_logger, log

logger = get_logger("jobs")
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="nexus-job")


def submit(name: str, fn: Callable, *args, **kwargs) -> Future:
    def _wrapped():
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # job functions persist their own failure state
            log(logger, "job failed", level=40, job=name, error=str(exc), tb=traceback.format_exc())
            raise

    return _pool.submit(_wrapped)
