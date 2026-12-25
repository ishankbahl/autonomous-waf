# Runs `awaf start FOLDER` on a big folder and reports time, peak memory and disk used (2026-12-25)
import ctypes
import json
import pathlib
import subprocess
import sys
import time
from ctypes import wintypes


class Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD), *((n, ctypes.c_size_t) for n in ("peak", "now", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private"))]


def memory(handle):
    m = Memory(cb=ctypes.sizeof(Memory))
    ctypes.windll.psapi.GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(m), m.cb)
    return m.peak


folder, work = sys.argv[1], pathlib.Path(sys.argv[2])
work.mkdir(parents=True, exist_ok=True)
began, disk, steps = time.time(), 0, []
base = getattr(sys, "_base_executable", sys.executable)
code = f"import sys; sys.path[:0] = {[p for p in sys.path if p]!r}; from awaf.cli import main; sys.exit(main())"
p = subprocess.Popen([base, "-u", "-c", code, "start", folder, "--no-open", "--data", str(work / "data"), "--out", str(work / "report")], stdout=open(work / "out.txt", "w"), stderr=subprocess.STDOUT,
                     cwd=pathlib.Path(__file__).resolve().parents[1])
said = 0
while p.poll() is None:
    peak = memory(int(p._handle))
    disk = max(disk, sum(f.stat().st_size for f in (work / "data").rglob("*") if f.is_file()))
    text = (work / "out.txt").read_text(errors="replace").splitlines()
    steps += [(round(time.time() - began), t[:90]) for t in text[said:]]
    said = len(text)
    time.sleep(1)
logs = sum(f.stat().st_size for f in pathlib.Path(folder).rglob("*") if f.is_file())
print(json.dumps({"exit": p.returncode, "seconds": round(time.time() - began), "peak_memory_gb": round(peak / 1e9, 2), "logs_gb": round(logs / 1e9, 2), "most_extra_disk_gb": round(disk / 1e9, 2),
                  "disk_factor": round(1 + disk / logs, 2)}))
print(*steps, sep="\n")
