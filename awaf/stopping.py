"""Stops cleanly on Ctrl+C, and when a system or a container asks for it (2026-12-27)."""
import contextlib
import signal
import threading
import time

ASKED = threading.Event()
SIGNALS = ("SIGINT", "SIGTERM", "SIGBREAK")


def ask(*_):
    ASKED.set()
    raise KeyboardInterrupt


# DuckDB turns a stop during one of its questions into an ordinary error.
def check():
    if ASKED.is_set():
        raise KeyboardInterrupt


# Windows only notices a stop between two short waits.
def sleep(seconds):
    until = time.monotonic() + seconds
    while (left := until - time.monotonic()) > 0:
        check()
        time.sleep(min(1, left))
    check()


@contextlib.contextmanager
def listening():
    ASKED.clear()
    main = threading.current_thread() is threading.main_thread()
    old = {found: signal.signal(found, ask) for name in SIGNALS if main and (found := getattr(signal, name, None)) is not None}
    try:
        yield
    finally:
        for found, before in old.items():
            signal.signal(found, before)
        ASKED.clear()
