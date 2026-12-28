import json, os, signal, subprocess, sys, time
import pytest
from canary_watch import decoys, proc_attrib
from canary_watch.cli import main
from canary_watch.watcher import Watcher, freeze_process


def test_plant_non_overwrite(tmp_path):
    assert decoys.plant(tmp_path)
    (tmp_path / ".env").write_text("KEEP=1")
    created = decoys.plant(tmp_path)
    assert (tmp_path / ".env").read_text() == "KEEP=1"
    assert all(".env" not in p for p in created)
    assert created == []  # all exist now


def test_sanitize():
    assert "\x00" not in proc_attrib.sanitize("a\x00b\x07c")
    assert proc_attrib.sanitize("evil\x1b[31mname") == "evil [31mname"
    assert proc_attrib.sanitize(None) == ""


def test_parent_chain_self(tmp_path):
    chain = proc_attrib.parent_chain(os.getpid())
    assert chain and chain[0]["pid"] == os.getpid()
    assert chain[-1]["pid"] == 1, chain
    assert all(e["ppid"] == chain[i + 1]["pid"] for i, e in enumerate(chain[:-1]))


def test_process_info_unknown():
    assert proc_attrib.process_info(999999999) is None
    assert proc_attrib.process_info(0) is None


def test_inotify_open(tmp_path):
    created = decoys.plant(tmp_path)
    w = Watcher([created[0]]); child = None
    try:
        child = subprocess.Popen([sys.executable, "-c",
            "import sys,time; f=open(sys.argv[1]); time.sleep(2)", created[0]])
        alert = None
        deadline = time.time() + 2.5
        while time.time() < deadline and alert is None:
            for a in w.poll_once():
                if a["path"] == created[0]: alert = a
        assert alert is not None
        assert alert["parent_chain"]
        assert child.pid in alert["openers"] or alert["culprit_pid"] is not None
    finally:
        if child and child.poll() is None:
            child.send_signal(signal.SIGCONT); child.terminate()
            try: child.wait(timeout=3)
            except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=3)
        w.close()


def test_freeze_sigstop_sigcont(tmp_path):
    child = subprocess.Popen(["sleep", "30"])
    try:
        assert freeze_process(child.pid) is True
        time.sleep(0.2)
        state = proc_attrib.process_info(child.pid)["state"]
        assert "T" in state, state
        assert freeze_process(1) is False
        assert freeze_process(os.getpid(), self_pid=os.getpid()) is False
    finally:
        try: child.send_signal(signal.SIGCONT)
        except OSError: pass
        child.terminate()
        try: child.wait(timeout=3)
        except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=3)


def test_cli_init_status(tmp_path, capsys):
    assert main(["init", "--target", str(tmp_path)]) == 0
    assert (tmp_path / ".canary-watch.json").is_file()
    assert (tmp_path / ".ssh").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / ".canary-watch.json").stat().st_mode & 0o777 == 0o600
    assert main(["status", "--target", str(tmp_path)]) == 0
    assert "armed:" in capsys.readouterr().out
    os.unlink(tmp_path / ".env")
    assert main(["status", "--target", str(tmp_path)]) == 1


def test_status_marks_preexisting_not_planted(tmp_path, capsys):
    (tmp_path / ".env").write_text("REAL_SECRET=keep\n")
    assert main(["init", "--target", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["status", "--target", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "present (pre-existing, not planted by canary-watch):" in out
    assert (tmp_path / ".env").read_text() == "REAL_SECRET=keep\n"


def test_parse_deepest_cgroup_unit_multiline():
    sample = (
        "12:pids:/user.slice/user-1000.slice/session-2.scope\n"
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/agent-runner.service\n"
    )
    assert proc_attrib.parse_deepest_cgroup_unit(sample) == "agent-runner.service"


def test_webhook_rejects_file_scheme(tmp_path, capsys):
    rc = main(["watch", "--target", str(tmp_path), "--webhook", "file:///etc/passwd"])
    assert rc == 2
    assert "only http:// and https:// URLs are allowed" in capsys.readouterr().err


def test_protected_pids_includes_self_and_ancestors():
    from canary_watch.watcher import protected_pids
    prot = protected_pids(os.getpid())
    assert 1 in prot and os.getpid() in prot and os.getppid() in prot
    assert freeze_process(os.getppid(), protected=prot) is False


def test_decode_coalesced_open_delete_and_overflow():
    import struct
    from canary_watch.watcher import IN_DELETE_SELF, IN_OPEN, IN_Q_OVERFLOW, Watcher
    w = object.__new__(Watcher)
    w.paths = ["/tmp/decoy"]
    w.freeze = False
    w.allowlist = set()
    w.self_pid = os.getpid()
    w._protected = {1, os.getpid()}
    w._watches = {7: ("file", "/tmp/decoy")}
    w._by_path = {"/tmp/decoy": 7}
    w.build_alert = lambda p: {"event": "open", "path": p, "openers": [], "culprit_pid": None, "parent_chain": [], "cgroup_unit": ""}
    buf = struct.pack("iIII", 7, IN_OPEN | IN_DELETE_SELF, 0, 0) + struct.pack("iIII", -1, IN_Q_OVERFLOW, 0, 0)
    alerts = w._decode_events(buf)
    assert [a["event"] for a in alerts] == ["open", "queue_overflow"]
    assert 7 not in w._watches and "/tmp/decoy" not in w._by_path


def test_cli_self_test(capsys):
    t = time.time()
    assert main(["self-test"]) == 0
    assert time.time() - t < 3
    assert "self-test OK" in capsys.readouterr().out

def test_sanitize_strips_c1():
    assert "\x9b" not in proc_attrib.sanitize("a\x9b[31mb") and "\x85" not in proc_attrib.sanitize("a\x85b")
def test_parse_deepest_prefers_deeper_service():
    sample="0::/a/b.service/x\n0::/a/b.service/deeper/c.service/y\n0::/shallow.service\n"
    assert proc_attrib.parse_deepest_cgroup_unit(sample)=="c.service"
def test_freeze_refuses_starttime_mismatch():
    child=subprocess.Popen(["sleep","30"])
    try:
        info=proc_attrib.process_info(child.pid)
        assert freeze_process(child.pid, expected_starttime=info["starttime"]+999) is False
        assert proc_attrib.process_info(child.pid)["state"]!="T"
    finally:
        child.terminate(); child.wait(timeout=3)
def test_plant_refuses_symlinked_ssh(tmp_path):
    outside=tmp_path/"outside"; outside.mkdir(); (tmp_path/".ssh").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError): decoys.plant(tmp_path)
    assert list(outside.iterdir())==[]
def test_cmd_init_refuses_symlinked_config(tmp_path):
    victim=tmp_path/"victim.json"; victim.write_text("ORIGINAL"); (tmp_path/".canary-watch.json").symlink_to(victim)
    assert main(["init","--target",str(tmp_path)])==2
    assert victim.read_text()=="ORIGINAL"
def _bare_watcher():
    from canary_watch.watcher import Watcher
    w=object.__new__(Watcher); w.paths=["/tmp/decoy"]; w.freeze=False; w.allowlist=set(); w.self_pid=os.getpid(); w._protected={1,os.getpid()}; w._gen=1; w.armed_count=1; w.failed_paths=[]
    return w
def test_stale_in_ignored_preserves_rearmed():
    import struct; from canary_watch.watcher import IN_IGNORED
    w=_bare_watcher(); w._watches={7:("file","/tmp/decoy",1)}; w._by_path={"/tmp/decoy":(7,2)}
    w._decode_events(struct.pack("iIII",7,IN_IGNORED,0,0))
    assert w._by_path.get("/tmp/decoy")==(7,2)
def test_in_create_empty_openers_no_spurious_alert(monkeypatch):
    import struct; from canary_watch import proc_attrib
    from canary_watch.watcher import IN_CREATE
    monkeypatch.setattr(proc_attrib,"find_openers_with_identity",lambda p: [])
    w=_bare_watcher(); w._watches={3:("dir","/tmp",1)}; w._by_path={"/tmp":(3,1)}; w._add_file=lambda p: None; w.build_alert=lambda p: {"event":"open","path":p,"culprit_pid":None}
    name=b"decoy\x00"; buf=struct.pack("iIII",3,IN_CREATE,0,len(name))+name
    assert w._decode_events(buf)==[]
def test_allowlist_invalid_exit2(tmp_path,capsys):
    for v in ["123,abc","123,²","-1"]:
        assert main(["watch","--target",str(tmp_path),"--allowlist",v])==2
def test_corrupt_and_nondict_config_exit2(tmp_path):
    bad=tmp_path/"bad.json"; bad.write_text("{nope"); assert main(["watch","--target",str(tmp_path),"--config",str(bad)])==2
    arr=tmp_path/"arr.json"; arr.write_text("[]"); assert main(["status","--config",str(arr)])==2
def test_webhook_userinfo_and_redirect(tmp_path):
    from canary_watch.cli import _NoRedirectHandler,_validate_webhook_url
    assert not _validate_webhook_url("https://a@b.example/hook")
    assert _validate_webhook_url("https://b.example/hook")
    h=_NoRedirectHandler(); 
    with pytest.raises(Exception): h.http_error_302(None,None,302,"Found",{"Location":"file:///etc/passwd"}, "file:///etc/passwd")

import hashlib, json, struct
from pathlib import Path as _Path
from canary_watch.watcher import IN_OPEN, write_stamp

def test_exe_sha256_self():
    d = proc_attrib.exe_sha256(os.getpid())
    assert d and len(d)==64 and all(c in "0123456789abcdef" for c in d)
    with open(sys.executable,"rb") as fh: assert d == hashlib.sha256(fh.read()).hexdigest()

def test_init_realistic_no_canary_and_hashes(tmp_path, capsys):
    assert main(["init","--target",str(tmp_path),"--realistic"])==0
    for p in tmp_path.rglob("*"):
        if p.is_file() and p.name != ".canary-watch.json":
            assert "CANARY-" not in p.read_text()
    cfg=json.loads((tmp_path/".canary-watch.json").read_text())
    assert cfg["decoy_hashes"]
    for path, h in cfg["decoy_hashes"].items():
        with open(path,"rb") as fh: assert h==hashlib.sha256(fh.read()).hexdigest()

def _bare(paths=(), guard_paths=(), **kw):
    w=object.__new__(Watcher); w.paths=[os.path.abspath(str(p)) for p in paths]
    w.guard_paths={os.path.abspath(str(p)) for p in guard_paths}
    w.allow_exe_sha256={h.lower() for h in kw.get("allow_exe_sha256",())}
    w.allow_pid_identities=dict(kw.get("allow_pid_identities") or {})
    w.allowlist=set(kw.get("allowlist",())); w.stamp_path=kw.get("stamp_path")
    w.freeze=kw.get("freeze",False); w.self_pid=os.getpid(); w._protected={1,os.getpid()}
    w._watches={}; w._by_path={}; w._gen=1; w.armed_count=0; w.failed_paths=[]
    w.trips_total=0; w.last_trip_epoch=None; w.last_event=None
    return w

def test_guard_authorized_by_exe_hash_and_unauthorized(monkeypatch, tmp_path):
    guard=str(tmp_path/"tok"); _Path(guard).write_text("x")
    auth_pid=os.getpid(); auth_st=proc_attrib.process_info(auth_pid)["starttime"]
    unauth_pid=123456
    # authorized by exe hash: our exe hash for self; unauthorized pid fake -> exe_sha256 None
    w=_bare(guard_paths=[guard], allow_exe_sha256=[proc_attrib.exe_sha256(auth_pid)])
    assert w.build_alert(guard, identities=[(auth_pid, auth_st)]) is None
    a=w.build_alert(guard, identities=[(auth_pid, auth_st),(unauth_pid, 42)])
    assert a["event"]=="guard_violation" and a["unauthorized_openers"]==[unauth_pid] and a["culprit_pid"]==unauth_pid

def test_guard_allowlist_identity_and_freeze_targets_only_unauthorized(monkeypatch, tmp_path):
    guard=str(tmp_path/"tok"); _Path(guard).write_text("x")
    child=subprocess.Popen(["sleep","30"])
    try:
        info=proc_attrib.process_info(child.pid)
        w=_bare(guard_paths=[guard], allow_pid_identities={os.getpid(): proc_attrib.process_info(os.getpid())["starttime"]}, freeze=True)
        # authorized self + unauthorized child -> freeze child only
        a=w.build_alert(guard, identities=[(os.getpid(), proc_attrib.process_info(os.getpid())["starttime"]),(child.pid, info["starttime"])])
        assert a["event"]=="guard_violation" and a["frozen"]==[child.pid]
        for _ in range(50):
            if "T" in proc_attrib.process_info(child.pid)["state"]: break
            time.sleep(0.02)
        assert "T" in proc_attrib.process_info(child.pid)["state"]
    finally:
        try: child.send_signal(signal.SIGCONT)
        except OSError: pass
        child.terminate(); child.wait(timeout=3)

def test_write_stamp_0600_zero_pii_and_symlink_refusal(tmp_path):
    stamp=tmp_path/"stamp.json"
    write_stamp(stamp, armed_decoys=2, armed_guards=1, trips_total=3, last_trip_epoch=123.5, last_event="guard_violation")
    assert stamp.stat().st_mode & 0o777 == 0o600
    text=stamp.read_text(); data=json.loads(text)
    assert data["schema_version"]==1 and data["trips_total"]==3 and set(data)=={"schema_version","armed_decoys","armed_guards","trips_total","last_trip_epoch","last_event","updated_at"}
    assert str(tmp_path) not in text and "CANARY" not in text and "@" not in text
    link=tmp_path/"link.json"; link.symlink_to(stamp)
    with pytest.raises(ValueError): write_stamp(link, armed_decoys=0, armed_guards=0, trips_total=0, last_trip_epoch=None, last_event=None)

def test_allow_exe_sha256_rejects_bad(tmp_path, capsys):
    assert main(["watch","--target",str(tmp_path),"--allow-exe-sha256","nothex"])==2
    assert main(["watch","--target",str(tmp_path),"--allow-exe-sha256","a"*63])==2

def test_demo_attack_simulate(capsys):
    assert main(["demo-attack","--simulate"])==0
    out=capsys.readouterr().out
    assert out.count("PASS")==5, out
