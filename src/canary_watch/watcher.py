"""Pure-stdlib ctypes Linux inotify watcher + optional SIGSTOP freeze."""
from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import signal
import stat
import struct
import tempfile
import time
from pathlib import Path

from . import proc_attrib

IN_OPEN = 0x00000020
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_CREATE = 0x00000100
IN_MOVED_TO = 0x00000080
IN_ISDIR = 0x40000000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000

IN_NONBLOCK = getattr(os, "O_NONBLOCK", 0o4000)
IN_CLOEXEC = getattr(os, "O_CLOEXEC", 0o2000000)

FILE_MASK = IN_OPEN | IN_DELETE_SELF | IN_MOVE_SELF
DIR_MASK = IN_CREATE | IN_MOVED_TO


def _libc():
    name = ctypes.util.find_library("c") or "libc.so.6"
    lib = ctypes.CDLL(name, use_errno=True)
    lib.inotify_init1.argtypes = [ctypes.c_int]
    lib.inotify_init1.restype = ctypes.c_int
    lib.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    lib.inotify_add_watch.restype = ctypes.c_int
    return lib


def protected_pids(self_pid=None, allowlist=None):
    """PIDs that --freeze must never stop: PID 1, self, self ancestors, and allowlist."""
    pid = int(self_pid) if self_pid is not None else os.getpid()
    prot = {1, pid}
    for entry in proc_attrib.parent_chain(pid):
        try:
            prot.add(int(entry["pid"]))
        except (KeyError, TypeError, ValueError):
            pass
    for p in (allowlist or ()):
        try:
            prot.add(int(p))
        except (TypeError, ValueError):
            pass
    return prot


def freeze_process(pid, allowlist=None, self_pid=None, protected=None, expected_starttime=None):
    """SIGSTOP pid unless it is PID 1, self, a protected ancestor, or allowlisted."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 1:
        return False
    try:
        if self_pid is not None and pid == int(self_pid):
            return False
    except (TypeError, ValueError):
        pass
    if allowlist:
        parsed = set()
        for p in allowlist:
            try: parsed.add(int(p))
            except (TypeError, ValueError): pass
        if pid in parsed:
            return False
    if protected:
        try:
            if pid in {int(p) for p in protected}: return False
        except (TypeError, ValueError):
            if pid in protected: return False
    if expected_starttime is not None:
        info = proc_attrib.process_info(pid)
        if info is None or info.get("starttime") != expected_starttime:
            return False
    try:
        os.kill(pid, signal.SIGSTOP)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    return True


def write_stamp(stamp_path, *, armed_decoys, armed_guards, trips_total, last_trip_epoch, last_event):
    """Atomically write a numbers-only JSON stamp. Refuses symlinks."""
    p = Path(stamp_path)
    parent = p.parent if str(p.parent) else Path(".")
    try:
        if stat.S_ISLNK(os.lstat(parent).st_mode):
            raise ValueError("refusing symlink parent")
    except FileNotFoundError:
        raise ValueError("stamp parent does not exist") from None
    try:
        if stat.S_ISLNK(os.lstat(p).st_mode):
            raise ValueError("refusing symlink stamp path")
    except FileNotFoundError:
        pass
    data = {
        "schema_version": 1,
        "armed_decoys": int(armed_decoys),
        "armed_guards": int(armed_guards),
        "trips_total": int(trips_total),
        "last_trip_epoch": float(last_trip_epoch) if last_trip_epoch is not None else None,
        "last_event": str(last_event) if last_event is not None else None,
        "updated_at": float(time.time()),
    }
    fd, tmp = tempfile.mkstemp(prefix=".canary-stamp-", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return data


class Watcher:
    def __init__(self, paths=(), *, guard_paths=(), allow_exe_sha256=(), allow_pid_identities=None, stamp_path=None, freeze=False, allowlist=None, self_pid=None, poll_timeout=0.2):
        self.paths = [os.path.abspath(str(p)) for p in paths]
        self.guard_paths = {os.path.abspath(str(p)) for p in (guard_paths or ())}
        self.allow_exe_sha256 = {str(h).lower() for h in (allow_exe_sha256 or ())}
        if allow_pid_identities is None:
            self.allow_pid_identities = {}
        elif isinstance(allow_pid_identities, dict):
            self.allow_pid_identities = {int(k): v for k, v in allow_pid_identities.items()}
        else:
            self.allow_pid_identities = {}
            for item in allow_pid_identities:
                try:
                    pid, st = item
                    self.allow_pid_identities[int(pid)] = st
                except Exception:
                    pass
        self.stamp_path = Path(stamp_path) if stamp_path is not None else None
        self.trips_total = 0
        self.last_trip_epoch = None
        self.last_event = None
        self.freeze = bool(freeze)
        self.allowlist = set(int(p) for p in (allowlist or []))
        self.self_pid = int(self_pid) if self_pid is not None else os.getpid()
        self._protected = protected_pids(self.self_pid, self.allowlist)
        self.poll_timeout = poll_timeout
        self._libc = _libc()
        self._fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self._fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        try:
            os.set_inheritable(self._fd, False)
        except OSError:
            pass
        self._watches = {}
        self._by_path = {}
        self._gen = 0
        self.armed_count = 0
        self.failed_paths = []
        try:
            for path in list(self.paths) + sorted(self.guard_paths):
                before = self.armed_count
                self._add_file(path)
                parent = os.path.dirname(path)
                if parent:
                    self._add_dir(parent)
                if self.armed_count == before:
                    self.failed_paths.append(path)
            if self.stamp_path is not None:
                self._emit_stamp()
        except BaseException:
            self.close()
            raise

    def _emit_stamp(self):
        if getattr(self, "stamp_path", None) is None:
            return
        write_stamp(self.stamp_path, armed_decoys=len(getattr(self, "paths", []) or []),
                    armed_guards=len(getattr(self, "guard_paths", set()) or set()),
                    trips_total=getattr(self, "trips_total", 0),
                    last_trip_epoch=getattr(self, "last_trip_epoch", None),
                    last_event=getattr(self, "last_event", None))

    def _record_alert(self, alert):
        if alert is None:
            return None
        self.trips_total = getattr(self, "trips_total", 0) + 1
        self.last_trip_epoch = time.time()
        self.last_event = alert.get("event")
        if getattr(self, "stamp_path", None) is not None:
            try:
                self._emit_stamp()
            except (OSError, ValueError):
                pass
        return alert

    def _is_authorized(self, pid, starttime=None):
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return False
        if pid == getattr(self, "self_pid", os.getpid()):
            return True
        identities = getattr(self, "allow_pid_identities", {}) or {}
        allowlist = getattr(self, "allowlist", set()) or set()
        if pid in allowlist or pid in identities:
            if pid in identities:
                expected = identities.get(pid)
                return expected is not None and starttime is not None and int(expected) == int(starttime)
            return True
        hashes = getattr(self, "allow_exe_sha256", set()) or set()
        if hashes:
            digest = proc_attrib.exe_sha256(pid)
            if digest is not None and digest in {str(h).lower() for h in hashes}:
                return True
        return False

    def _next_gen(self):
        self._gen += 1
        return self._gen

    def _add_file(self, path):
        if path in self._by_path:
            return
        if not os.path.exists(path):
            return
        wd = self._libc.inotify_add_watch(self._fd, path.encode(), FILE_MASK)
        if wd >= 0:
            gen = self._next_gen()
            self._watches[wd] = ("file", path, gen)
            self._by_path[path] = (wd, gen)
            self.armed_count += 1

    def _add_dir(self, path):
        if path in self._by_path:
            return
        wd = self._libc.inotify_add_watch(self._fd, path.encode(), DIR_MASK)
        if wd >= 0:
            gen = self._next_gen()
            self._watches[wd] = ("dir", path, gen)
            self._by_path[path] = (wd, gen)
            self.armed_count += 1

    def close(self):
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1

    def _attribution(self, path, opener_pids=None):
        openers = opener_pids if opener_pids is not None else proc_attrib.find_openers(path)
        culprits = [p for p in openers if p != self.self_pid] or list(openers)
        chain = []
        unit = ""
        if culprits:
            chain = proc_attrib.parent_chain(culprits[0])
            unit = proc_attrib.deepest_cgroup_unit(culprits[0])
        return {
            "event": "open",
            "path": proc_attrib.sanitize(path),
            "openers": [int(p) for p in openers],
            "culprit_pid": int(culprits[0]) if culprits else None,
            "parent_chain": chain,
            "cgroup_unit": unit,
            "timestamp": time.time(),
        }

    def build_alert(self, path, identities=None):
        if identities is None:
            identities = proc_attrib.find_openers_with_identity(path)
        is_guard = os.path.abspath(str(path)) in (getattr(self, "guard_paths", set()) or set())
        targets = identities
        if is_guard:
            unauthorized = [(pid, st) for pid, st in identities if not self._is_authorized(pid, st)]
            if not unauthorized:
                return None
            targets = unauthorized
        alert = self._attribution(path, opener_pids=[p for p, _ in targets])
        if is_guard:
            alert["event"] = "guard_violation"
            alert["openers"] = [int(p) for p, _ in targets]
            alert["unauthorized_openers"] = [int(p) for p, _ in targets]
            alert["culprit_pid"] = int(targets[0][0]) if targets else None
        if getattr(self, "freeze", False):
            prot = protected_pids(self.self_pid, getattr(self, "allowlist", set()))
            frozen = []
            for pid, st in targets:
                if freeze_process(pid, getattr(self, "allowlist", set()), self.self_pid, protected=prot, expected_starttime=st):
                    frozen.append(int(pid))
            alert["frozen"] = frozen
        return self._record_alert(alert)

    def _decode_events(self, data: bytes):
        alerts = []
        offset = 0
        while offset + 16 <= len(data):
            wd, mask, _cookie, length = struct.unpack_from("iIII", data, offset)
            offset += 16
            name = b""
            if length:
                raw = data[offset:offset + length]
                offset += length
                name = raw.split(b"\x00", 1)[0]
            if mask & IN_Q_OVERFLOW:
                alerts.append({
                    "event": "queue_overflow",
                    "path": "",
                    "openers": [],
                    "culprit_pid": None,
                    "parent_chain": [],
                    "cgroup_unit": "",
                    "timestamp": time.time(),
                })
                continue
            entry = self._watches.get(wd)
            if entry is None:
                continue
            kind, path = entry[0], entry[1]
            gen = entry[2] if len(entry) > 2 else None
            if mask & IN_IGNORED:
                self._watches.pop(wd, None)
                cur = self._by_path.get(path)
                if gen is None:
                    # Legacy tuple: only remove if it still maps to this wd
                    if cur == wd or (isinstance(cur, tuple) and cur and cur[0] == wd):
                        self._by_path.pop(path, None)
                elif cur == (wd, gen):
                    self._by_path.pop(path, None)
                continue
            if kind == "file":
                if mask & IN_OPEN:
                    _a = self.build_alert(path)
                    if _a is not None:
                        alerts.append(_a)
                if mask & (IN_DELETE_SELF | IN_MOVE_SELF):
                    self._watches.pop(wd, None)
                    cur = self._by_path.get(path)
                    if gen is None:
                        if cur == wd or (isinstance(cur, tuple) and cur and cur[0] == wd):
                            self._by_path.pop(path, None)
                    elif cur == (wd, gen):
                        self._by_path.pop(path, None)
            elif kind == "dir":
                if mask & (IN_CREATE | IN_MOVED_TO) and name:
                    candidate = os.path.join(path, name.decode("utf-8", "replace"))
                    if (candidate in self.paths or candidate in (getattr(self, "guard_paths", set()) or set())) and not (mask & IN_ISDIR):
                        self._add_file(candidate)
                        time.sleep(0.05)
                        if proc_attrib.find_openers_with_identity(candidate):
                            _a = self.build_alert(candidate)
                            if _a is not None:
                                alerts.append(_a)
        return alerts

    def poll_once(self):
        """Read available events; return list of alert dicts."""
        import select

        r, _, _ = select.select([self._fd], [], [], self.poll_timeout)
        if not r:
            return []
        try:
            data = os.read(self._fd, 65536)
        except (BlockingIOError, OSError):
            return []
        return self._decode_events(data)

    def run(self, alert_cb, stop_event=None):
        try:
            while stop_event is None or not stop_event.is_set():
                for alert in self.poll_once():
                    alert_cb(alert)
        finally:
            self.close()
