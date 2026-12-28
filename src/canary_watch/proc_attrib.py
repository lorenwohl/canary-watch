"""Attribution via /proc: fd holders, process info, parent chains, cgroups."""
from __future__ import annotations

import hashlib
import os
import re

_PROC = "/proc"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def sanitize(value):
    """Remove control characters from untrusted process metadata."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return _CONTROL.sub(" ", str(value)).strip()


_MAX_EXE_BYTES = 256 * 1024 * 1024


def exe_sha256(pid) -> str | None:
    """SHA-256 hex digest of /proc/<pid>/exe, or None on error/oversize."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    h = hashlib.sha256()
    total = 0
    try:
        with open(f"{_PROC}/{pid}/exe", "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_EXE_BYTES:
                    return None
                h.update(chunk)
    except (OSError, ValueError):
        return None
    return h.hexdigest()


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _parse_status(text):
    info = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        info[key.strip()] = val.strip()
    return info


def process_info(pid):
    """Return dict(pid, ppid, name, cmdline, state, starttime, cgroup) or None."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    status = _read(f"{_PROC}/{pid}/status")
    if status is None:
        return None
    parsed = _parse_status(status)
    try:
        ppid = int(parsed.get("PPid", "0") or 0)
    except ValueError:
        ppid = 0
    raw_cmd = _read(f"{_PROC}/{pid}/cmdline") or ""
    cmdline = raw_cmd.replace("\x00", " ").strip()
    stat = _read(f"{_PROC}/{pid}/stat")
    starttime = None
    if stat:
        # comm may contain spaces/parens; fields after last ')' are 3rd onward.
        try:
            rest = stat.rsplit(")", 1)[1].split()
            # rest[0]=state (field3), starttime is field22 -> rest[19]
            starttime = int(rest[19])
        except (IndexError, ValueError):
            starttime = None
    cgroup = _read(f"{_PROC}/{pid}/cgroup") or ""
    return {
        "pid": pid,
        "ppid": ppid,
        "name": sanitize(parsed.get("Name", "")),
        "cmdline": sanitize(cmdline),
        "state": sanitize(parsed.get("State", "").split("(")[0]),
        "starttime": starttime,
        "cgroup": sanitize(cgroup),
    }


def parent_chain(pid, max_depth=64):
    """Walk PPid up to PID 1 inclusive. Returns [self, parent, ..., pid 1]."""
    chain = []
    seen = set()
    current = pid
    for _ in range(max_depth):
        try:
            current = int(current)
        except (TypeError, ValueError):
            break
        if current <= 0 or current in seen:
            break
        seen.add(current)
        info = process_info(current)
        if info is None:
            break
        chain.append(info)
        if current == 1:
            break
        current = info["ppid"]
    return chain


def _cgroup_lines(raw_cgroup):
    if not raw_cgroup:
        return []
    return [sanitize(ln) for ln in raw_cgroup.splitlines() if ln.strip()]


def deepest_cgroup_unit(pid):
    """Deepest systemd unit (e.g. ssh.service) from cgroup, or ''."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return ""
    if pid <= 0:
        return ""
    raw = _read(f"{_PROC}/{pid}/cgroup")
    if not raw:
        return ""
    return parse_deepest_cgroup_unit(raw)


def parse_deepest_cgroup_unit(raw_cgroup):
    """Parse deepest systemd .service unit (or leaf cgroup) from raw /proc/<pid>/cgroup text."""
    lines = _cgroup_lines(raw_cgroup)
    best = ""
    best_depth = -1
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        path = parts[2].strip("/")
        segs = [s for s in path.split("/") if s]
        for idx, seg in enumerate(segs):
            if seg.endswith(".service") and idx > best_depth:
                best, best_depth = seg, idx
    if not best:
        for line in lines:
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[2].strip():
                segs = [s for s in parts[2].strip("/").split("/") if s]
                if segs and len(segs) - 1 > best_depth:
                    best, best_depth = segs[-1], len(segs) - 1
    return sanitize(best)


def find_openers_with_identity(path):
    """(pid, starttime) pairs with an open fd matching path, captured at match time."""
    target = os.path.realpath(path)
    openers = []
    try:
        entries = os.listdir(_PROC)
    except OSError:
        return openers
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = f"{_PROC}/{entry}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            link = link.rsplit(" (deleted)", 1)[0]
            if link == path or os.path.realpath(link) == target:
                info = process_info(int(entry))
                openers.append((int(entry), info.get("starttime") if info else None))
                break
    return openers


def find_openers(path):
    """PIDs with an open fd whose target is `path` (exact or via /proc path)."""
    return [pid for pid, _ in find_openers_with_identity(path)]
