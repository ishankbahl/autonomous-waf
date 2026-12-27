"""Makes sure that only one `awaf watch` uses a folder with saved logs (2026-12-27)."""
import errno
import pathlib
import sys

NAME = "watch.lock"
TAKEN = (errno.EACCES, errno.EAGAIN, errno.EDEADLK, errno.EWOULDBLOCK)

if sys.platform == "win32":
    import msvcrt

    def grab(file):
        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
else:
    import fcntl

    def grab(file):
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)


def take(folder, mode="ab"):
    """The open lock file, or None when another run has it. The system lets go of it when a run ends, also after a crash."""
    pathlib.Path(folder).mkdir(parents=True, exist_ok=True)
    file = open(pathlib.Path(folder) / NAME, mode)
    try:
        grab(file)
    except OSError as error:
        if error.errno in TAKEN:
            file.close()
            return None
        # Some network disks have no locks. DuckDB still refuses to open one file twice.
    return file


def taken(folder):
    if not (pathlib.Path(folder) / NAME).is_file():
        return False
    try:
        file = take(folder)
    except OSError:
        try:
            # Someone who may only read there can still try the lock.
            file = take(folder, "rb")
        except PermissionError:
            return True
    if file:
        file.close()
    return file is None
