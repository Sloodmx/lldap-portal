"""Bounded background jobs (password reset emails, notifications)."""

import threading

# Keep the number of in-flight worker threads bounded.  A slow or unreachable
# LDAP/SMTP server must not let public requests create unbounded threads.
MAX_BACKGROUND_JOBS = 8
_slots = threading.BoundedSemaphore(MAX_BACKGROUND_JOBS)


def spawn(fn, *args) -> bool:
    """Run fn(*args) in a daemon thread if a slot is available.

    Returns False when the pool is saturated or the thread cannot be started.
    The slot is released as soon as the job finishes.
    """
    if not _slots.acquire(blocking=False):
        return False

    def _runner():
        try:
            fn(*args)
        finally:
            _slots.release()

    try:
        thread = threading.Thread(target=_runner, args=(), daemon=True)
        thread.start()
    except (RuntimeError, OSError):
        _slots.release()
        return False
    return True
