"""Small files that are read by others while `awaf watch` runs (2026-12-27)."""
import contextlib
import json
import os
import pathlib
import time


# A power cut or a full disk leaves the old file as it was. On Windows a reader can hold the old one for a moment.
def replace_whole(path, text, tries=5, sleep=time.sleep):
    path = pathlib.Path(path)
    part = path.with_name(f"{path.name}.part")
    try:
        with open(part, "w", encoding="utf-8", newline="\n") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        for left in reversed(range(tries)):
            try:
                os.replace(part, path)
                return
            except PermissionError:
                if not left:
                    raise
                sleep(0.1)
    except OSError:
        with contextlib.suppress(OSError):
            part.unlink(missing_ok=True)
        raise


def as_text(found):
    return json.dumps(found, default=str) + "\n"


def read_object(path):
    """What a JSON file holds. None when there is no such file, and a ValueError when it is not whole."""
    try:
        found = json.loads(pathlib.Path(path).read_bytes().decode("utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(found, dict):
        raise ValueError("this is not a JSON object")
    return found
