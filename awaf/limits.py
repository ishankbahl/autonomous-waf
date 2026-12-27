"""How much memory and how many threads the database gets when nobody says so (2026-12-27)."""
import os
import pathlib

MOST, LEAST, MOST_THREADS = 4000, 500, 4


def read(path):
    try:
        return pathlib.Path(path).read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        return ""


# A container sees its own group as the top one. Outside a container every group above can hold a limit too.
def groups(root):
    own = next((line[3:] for line in read(root / "proc/self/cgroup").splitlines() if line.startswith("0::")), "/")
    top = root / "sys/fs/cgroup"
    here = top / own.strip("/")
    return [top] if ".." in own else [here, *(p for p in here.parents if p == top or top in p.parents)]


def memory_limit(root="/"):
    """Bytes this program may use: what the container allows, or what the computer has. None when that is not known."""
    root = pathlib.Path(root)
    texts = [read(g / "memory.max") for g in groups(root)] + [read(root / "sys/fs/cgroup/memory/memory.limit_in_bytes")]
    found = [int(t) for t in texts if t.isdigit()]
    found += [int(line.split()[1]) * 1024 for line in read(root / "proc/meminfo").splitlines() if line.startswith("MemTotal:") and line.split()[1].isdigit()]
    ask = getattr(os, "sysconf", None)
    if not found and ask and "SC_PHYS_PAGES" in getattr(os, "sysconf_names", {}):
        found = [ask("SC_PHYS_PAGES") * ask("SC_PAGE_SIZE")]
    return min((n for n in found if n > 0), default=None)


def thread_limit(root="/"):
    counts = [len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or MOST_THREADS]
    for group in groups(pathlib.Path(root)):
        quota, _, period = read(group / "cpu.max").partition(" ")
        if quota.isdigit() and period.isdigit() and int(period):
            counts.append(max(int(quota) // int(period), 1))
    return min(counts)


def chosen(memory=None, threads=None, root="/"):
    """What DuckDB gets. Half of the memory is left for Python, the copied files and the rest of the computer."""
    found = memory_limit(root)
    return memory or f"{min(max(found // 2 // 1_000_000, LEAST), MOST) if found else MOST}MB", threads or min(thread_limit(root), MOST_THREADS)
