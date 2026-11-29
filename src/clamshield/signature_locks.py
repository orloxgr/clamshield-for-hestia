"""Finite lock waits for signature maintenance; scanners remain nonblocking."""
import fcntl
import time

from .errors import Conflict


def acquire(fd, operation, *, timeout, message):
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0: raise Conflict(message) from None
            time.sleep(min(0.1, remaining))
