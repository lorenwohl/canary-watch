"""CLI: init, watch, self-test, status."""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import re
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__, decoys, proc_attrib
from .watcher import Watcher, freeze_process, write_stamp


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"webhook redirect refused: {code} {newurl}")
    def http_error_302(self, req, fp, code, msg, headers, newurl=None): return self.redirect_request(req, fp, code, msg, headers, newurl or headers.get("Location", ""))
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

CONFIG_NAME = ".canary-watch.json"


def _config_path(target):
    return Path(target) / CONFIG_NAME


def _write_config(path: Path, cfg: dict) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ValueError(f"refusing config path: {exc}") from exc
    else:
        import stat as _stat
        if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode):
            raise ValueError("refusing symlink path")
    data = (json.dumps(cfg, indent=2) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".canary-watch-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data); fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise


def _load_config(target=None, config=None, *, strict=False):
    explicit = bool(config)
    try:
        if explicit:
            p = Path(config)
            if not p.is_file():
                return {}
            data = json.loads(p.read_text())
        elif target:
            p = _config_path(target)
            if not p.is_file():
                return {}
            data = json.loads(p.read_text())
        else:
            return {}
    except (OSError, ValueError) as exc:
        if strict and explicit:
            raise ValueError(str(exc)) from exc
        return {}
    if not isinstance(data, dict):
        if strict and explicit:
            raise ValueError("config must be a JSON object")
        return {}
    return data


def _load_config_or_exit(args):
    try:
        return _load_config(getattr(args, "target", None), getattr(args, "config", None), strict=bool(getattr(args, "config", None)))
    except ValueError as exc:
        print(f"invalid config: {exc}", file=sys.stderr); return None


def _default_paths(target):
    return [str(Path(target) / rel) for rel, _ in decoys.DECOYS]


def _validate_webhook_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname) and parsed.username is None and parsed.password is None


def cmd_init(args):
    target = Path(args.target).expanduser()
    target.mkdir(parents=True, exist_ok=True)
    try:
        prev = _load_config(target=str(target))
    except ValueError as exc:
        print(f"invalid config: {exc}", file=sys.stderr); return 2
    prev_created = set(prev.get("created") or [])
    prev_hashes = dict(prev.get("decoy_hashes") or {}) if isinstance(prev.get("decoy_hashes"), dict) else {}
    try:
        created, hashes = decoys.plant_with_hashes(target, realistic=getattr(args, "realistic", False))
        all_created = sorted(prev_created | set(created))
        merged_hashes = {**prev_hashes, **hashes}
        cfg = {"version": __version__, "target": str(target),
               "paths": _default_paths(target), "created": all_created}
        if merged_hashes:
            cfg["decoy_hashes"] = merged_hashes
        _write_config(_config_path(target), cfg)
    except ValueError as exc:
        print(str(exc), file=sys.stderr); return 2
    for p in created:
        print(f"planted: {proc_attrib.sanitize(p)}")
    if not created:
        print("no new decoys planted (existing files preserved)")
    print(f"config: {proc_attrib.sanitize(str(_config_path(target)))}")
    return 0


def _deliver(alert, args):
    text = json.dumps(alert)
    if getattr(args, "json", False):
        print(text, flush=True)
    elif alert.get("event") == "queue_overflow":
        print("[canary-watch] WARNING: inotify event queue overflowed; some opens may have been missed", flush=True)
    else:
        print(f"[canary-watch] {alert.get('path')} opened by pid={alert.get('culprit_pid')} "
              f"openers={alert.get('openers')} unit={alert.get('cgroup_unit')}", flush=True)
        for e in alert.get("parent_chain", []):
            print(f"  chain pid={e['pid']} ppid={e['ppid']} name={e['name']} cmdline={e['cmdline']}", flush=True)
    if getattr(args, "webhook", None):
        if not _validate_webhook_url(args.webhook):
            print("webhook refused: only http:// and https:// URLs are allowed", file=sys.stderr, flush=True)
        else:
            try:
                req = urllib.request.Request(args.webhook, data=text.encode(),
                                             headers={"Content-Type": "application/json"}, method="POST")
                opener = urllib.request.build_opener(_NoRedirectHandler())
                with opener.open(req, timeout=5):
                    pass
            except Exception as exc:  # webhook failure must not kill watcher
                print(f"webhook failed: {exc}", file=sys.stderr, flush=True)
    if getattr(args, "exec", None):
        env = dict(os.environ, CANARY_ALERT_JSON=text)
        try:
            subprocess.run(args.exec, shell=True, input=text, text=True, env=env, timeout=10)
        except Exception as exc:
            print(f"exec hook failed: {exc}", file=sys.stderr, flush=True)


def cmd_watch(args):
    if getattr(args, "webhook", None) and not _validate_webhook_url(args.webhook):
        print("webhook refused: only http:// and https:// URLs are allowed", file=sys.stderr)
        return 2
    paths = list(args.paths or [])
    cfg = _load_config_or_exit(args)
    if cfg is None:
        return 2
    if not paths:
        paths = cfg.get("paths") or _default_paths(args.target or str(Path.home()))
    paths = [str(Path(p).expanduser()) for p in paths]
    if not paths:
        print("no paths to watch", file=sys.stderr); return 2
    allowlist = []
    if args.allowlist:
        for x in str(args.allowlist).split(","):
            if not re.fullmatch(r"[0-9]+", x):
                print(f"invalid --allowlist entry: {x!r}", file=sys.stderr); return 2
            allowlist.append(int(x))
    allow_hashes = []
    for h in (getattr(args, "allow_exe_sha256", None) or []):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(h)):
            print(f"invalid --allow-exe-sha256 value: {h!r} (expected 64 hex chars)", file=sys.stderr); return 2
        allow_hashes.append(str(h).lower())
    guard_paths = [str(Path(p).expanduser()) for p in (getattr(args, "guard", None) or [])]
    try:
        watcher = Watcher(paths, guard_paths=guard_paths, allow_exe_sha256=allow_hashes, stamp_path=getattr(args, "stamp", None), freeze=args.freeze, allowlist=allowlist)
    except OSError as exc:
        import errno as _errno
        if exc.errno == _errno.EMFILE:
            print("inotify instance limit reached (fs.inotify.max_user_instances); raise it with: sudo sysctl fs.inotify.max_user_instances=512", file=sys.stderr)
            return 1
        raise
    if getattr(watcher, "armed_count", 0) == 0:
        print("no watches armed", file=sys.stderr)
        watcher.close(); return 2
    print(f"watching {len(paths)} path(s) freeze={args.freeze}", flush=True)
    try:
        watcher.run(lambda a: _deliver(a, args))
    except KeyboardInterrupt:
        return 0
    finally:
        watcher.close()
    return 0


def cmd_self_test(args):
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="canary-watch-selftest-") as td:
        created = decoys.plant(td)
        if not created:
            print("self-test: failed to plant decoy", file=sys.stderr); return 1
        path = created[0]
        watcher = Watcher([path])
        child = None
        try:
            code = "import sys,time; f=open(sys.argv[1],'r'); time.sleep(2)"
            child = subprocess.Popen([sys.executable, "-c", code, path])
            deadline = time.time() + 3.5
            alert = None
            while time.time() < deadline and alert is None:
                for a in watcher.poll_once():
                    if a.get("path") == path:
                        alert = a; break
            if alert is None:
                print("self-test: no IN_OPEN detected", file=sys.stderr); return 1
            print(f"self-test OK in {time.time()-started:.2f}s")
            print(json.dumps(alert, indent=2, default=str))
            print("parent chain:")
            for e in alert.get("parent_chain", []):
                print(f"  pid={e['pid']} ppid={e['ppid']} name={e['name']} cmdline={e['cmdline']}")
            if not alert.get("parent_chain"):
                print("self-test: empty parent chain", file=sys.stderr); return 1
            return 0 if time.time() - started < 5 else 1
        finally:
            if child and child.poll() is None:
                try: child.send_signal(signal.SIGCONT)
                except OSError: pass
                child.terminate()
                try: child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill(); child.wait(timeout=3)
            watcher.close()


def cmd_status(args):
    cfg = _load_config_or_exit(args)
    if cfg is None:
        return 2
    paths = list(args.paths or []) or cfg.get("paths") or _default_paths(args.target or str(Path.home()))
    planted = {os.path.abspath(str(Path(p).expanduser())) for p in (cfg.get("created") or [])}
    has_cfg = bool(cfg)
    ok = True
    for p in paths:
        exp = os.path.abspath(str(Path(p).expanduser()))
        exists = Path(exp).is_file()
        if not exists:
            print(f"missing: {p}")
            ok = False
        elif has_cfg and exp not in planted:
            print(f"present (pre-existing, not planted by canary-watch): {p}")
        else:
            print(f"armed: {p}")
    return 0 if ok else 1


def _bare_watcher(paths=(), guard_paths=(), **kw):
    w = object.__new__(Watcher)
    w.paths = [os.path.abspath(str(p)) for p in paths]
    w.guard_paths = {os.path.abspath(str(p)) for p in guard_paths}
    w.allow_exe_sha256 = {str(h).lower() for h in kw.get("allow_exe_sha256", ())}
    w.allow_pid_identities = dict(kw.get("allow_pid_identities") or {})
    w.allowlist = set(kw.get("allowlist") or ())
    w.stamp_path = Path(kw["stamp_path"]) if kw.get("stamp_path") else None
    w.freeze = bool(kw.get("freeze", False))
    w.self_pid = kw.get("self_pid", os.getpid())
    w._protected = {1, w.self_pid}
    w._watches = {}; w._by_path = {}; w._gen = 1; w.armed_count = 0; w.failed_paths = []
    w.trips_total = 0; w.last_trip_epoch = None; w.last_event = None
    return w


def _open_child(path, extra=None):
    code = "import sys,time; f=open(sys.argv[1],'r'); time.sleep(5)"
    args = [sys.executable, "-c", code, path]
    if extra:
        args = extra
    return subprocess.Popen(args)


def _cleanup_child(child):
    if child and child.poll() is None:
        try: child.send_signal(signal.SIGCONT)
        except OSError: pass
        child.terminate()
        try: child.wait(timeout=3)
        except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=3)


def _wait_openers(path, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ids = proc_attrib.find_openers_with_identity(path)
        if ids:
            return ids
        time.sleep(0.05)
    return []


def _demo_simulate():
    import struct as _struct
    from .watcher import IN_CREATE, IN_OPEN
    results = []
    def record(name, ok, detail=""):
        results.append((name, bool(ok), detail))
    with tempfile.TemporaryDirectory(prefix="canary-demo-") as td:
        td = Path(td)
        created, _h = decoys.plant_with_hashes(td, realistic=True)
        decoy = created[0]
        stamp = td / "stamp.json"
        # 1 decoy open
        try:
            child = _open_child(decoy); ids = _wait_openers(decoy)
            w = _bare_watcher([decoy], stamp_path=stamp)
            w._watches = {7: ("file", decoy, 1)}; w._by_path = {decoy: (7, 1)}
            orig = proc_attrib.find_openers_with_identity
            proc_attrib.find_openers_with_identity = lambda p: ids
            try: alerts = w._decode_events(_struct.pack("iIII", 7, IN_OPEN, 0, 0))
            finally: proc_attrib.find_openers_with_identity = orig
            record("decoy open", bool(alerts and alerts[0].get("parent_chain")), "caught + parent chain" if alerts else "no alert")
            _cleanup_child(child)
        except Exception as exc: record("decoy open", False, str(exc))
        # 2 real-secret guard
        try:
            guard = td / "token.txt"; guard.write_text("guarded\n")
            auth = _open_child(guard); auth_ids = _wait_openers(guard); _cleanup_child(auth)
            unauth = _open_child(guard); unauth_ids = _wait_openers(guard)
            all_ids = auth_ids + [i for i in unauth_ids if i not in auth_ids]
            # allow by exe hash for auth (python) plus identity; unauth also python, so use allowlist identity for auth only
            w = _bare_watcher([], guard_paths=[str(guard)], allow_pid_identities={auth_ids[0][0]: auth_ids[0][1]})
            w._watches = {9: ("file", str(guard), 1)}; w._by_path = {str(guard): (9, 1)}
            orig = proc_attrib.find_openers_with_identity
            proc_attrib.find_openers_with_identity = lambda p: all_ids
            try: alerts = w._decode_events(_struct.pack("iIII", 9, IN_OPEN, 0, 0))
            finally: proc_attrib.find_openers_with_identity = orig
            ok = bool(alerts and alerts[0].get("event") == "guard_violation" and alerts[0].get("unauthorized_openers") and auth_ids[0][0] not in alerts[0]["unauthorized_openers"])
            # authorized alone -> None
            w2 = _bare_watcher([], guard_paths=[str(guard)], allow_pid_identities={auth_ids[0][0]: auth_ids[0][1]})
            orig = proc_attrib.find_openers_with_identity
            proc_attrib.find_openers_with_identity = lambda p: auth_ids
            try: alone = w2.build_alert(str(guard))
            finally: proc_attrib.find_openers_with_identity = orig
            record("real-secret guard", ok and alone is None, "authorized ignored; unauthorized guard_violation" if ok and alone is None else "filter failed")
            _cleanup_child(unauth)
        except Exception as exc: record("real-secret guard", False, str(exc))
        # 3 nested shell chain
        try:
            target = td / "nested.txt"; target.write_text("x\n")
            child = subprocess.Popen(["sh", "-c", f"python3 -c \"import sys,time; f=open({str(target)!r}); time.sleep(5)\""])
            ids = _wait_openers(target)
            chain = proc_attrib.parent_chain(ids[0][0]) if ids else []
            ok = len(chain) >= 2 and chain[0]["pid"] == ids[0][0]
            record("nested shell chain", ok, f"{len(chain)}-hop chain" if ok else "chain too short")
            _cleanup_child(child)
        except Exception as exc: record("nested shell chain", False, str(exc))
        # 4 delete-and-recreate
        try:
            parent = str(Path(decoy).parent)
            w = _bare_watcher([str(decoy)])
            added = []
            w._add_file = lambda p: added.append(p)
            w._watches = {3: ("dir", parent, 1)}; w._by_path = {parent: (3, 1)}
            orig = proc_attrib.find_openers_with_identity
            proc_attrib.find_openers_with_identity = lambda p: [(os.getpid(), proc_attrib.process_info(os.getpid()).get("starttime"))]
            try:
                name = (os.path.basename(decoy) + "\x00").encode()
                alerts = w._decode_events(_struct.pack("iIII", 3, IN_CREATE, 0, len(name)) + name)
            finally: proc_attrib.find_openers_with_identity = orig
            record("delete-and-recreate evasion", bool(added and alerts), "re-armed and caught" if added and alerts else "not re-armed")
        except Exception as exc: record("delete-and-recreate evasion", False, str(exc))
        # 5 starttime freeze + stamp
        try:
            child = subprocess.Popen(["sleep", "30"])
            info = proc_attrib.process_info(child.pid)
            ok = freeze_process(child.pid, expected_starttime=info["starttime"])
            for _ in range(50):
                if "T" in (proc_attrib.process_info(child.pid) or {}).get("state", ""):
                    break
                time.sleep(0.02)
            ok = ok and "T" in (proc_attrib.process_info(child.pid) or {}).get("state", "")
            try: child.send_signal(signal.SIGCONT)
            except OSError: pass
            write_stamp(stamp, armed_decoys=1, armed_guards=1, trips_total=1, last_trip_epoch=time.time(), last_event="guard_violation")
            ok = ok and stamp.stat().st_mode & 0o777 == 0o600 and json.loads(stamp.read_text())["trips_total"] == 1
            _cleanup_child(child)
            record("starttime-verified freeze", ok, "SIGSTOPd state=T, SIGCONTd")
        except Exception as exc: record("starttime-verified freeze", False, str(exc))
    return results


def cmd_demo_attack(args):
    import errno as _errno
    if getattr(args, "simulate", False):
        results = _demo_simulate()
    else:
        try:
            results = _demo_real()
        except OSError as exc:
            if exc.errno == _errno.EMFILE:
                print("demo-attack: inotify instance limit reached (fs.inotify.max_user_instances); raise it with: sudo sysctl fs.inotify.max_user_instances=512", file=sys.stderr)
                print("try: canary-watch demo-attack --simulate", file=sys.stderr)
                return 1
            raise
    all_ok = True
    for name, ok, detail in results:
        all_ok = all_ok and ok
        print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
    return 0 if all_ok else 1


def _demo_real():
    # Real-kernel path: reuse simulate logic for guard/freeze but verify a live Watcher arms.
    with tempfile.TemporaryDirectory(prefix="canary-demo-real-") as td:
        created = decoys.plant(td)
        w = Watcher([created[0]])
        try:
            child = _open_child(created[0]); alert = None; deadline = time.time() + 3
            while time.time() < deadline and alert is None:
                for a in w.poll_once():
                    if a.get("path") == created[0]: alert = a
            _cleanup_child(child)
        finally: w.close()
        live_ok = alert is not None and bool(alert.get("parent_chain"))
    sim = _demo_simulate()
    if not live_ok and sim and sim[0][0] == "decoy open":
        sim[0] = (sim[0][0], False, "live inotify decoy open missed")
    return sim


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canary-watch")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init"); p.add_argument("--target", default=str(Path.home())); p.add_argument("--realistic", action="store_true"); p.set_defaults(func=cmd_init)

    p = sub.add_parser("watch")
    p.add_argument("--paths", nargs="*", default=None); p.add_argument("--target", default=None)
    p.add_argument("--config", default=None); p.add_argument("--json", action="store_true")
    p.add_argument("--webhook", default=None); p.add_argument("--exec", dest="exec", default=None)
    p.add_argument("--freeze", action="store_true"); p.add_argument("--allowlist", default=None)
    p.add_argument("--guard", nargs="*", default=None); p.add_argument("--allow-exe-sha256", action="append", default=None); p.add_argument("--stamp", default=None)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("demo-attack"); p.add_argument("--simulate", action="store_true"); p.set_defaults(func=cmd_demo_attack)

    p = sub.add_parser("self-test"); p.set_defaults(func=cmd_self_test)

    p = sub.add_parser("status"); p.add_argument("--paths", nargs="*", default=None)
    p.add_argument("--target", default=None); p.add_argument("--config", default=None); p.set_defaults(func=cmd_status)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
