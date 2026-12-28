# canary-watch

v0.2.0: zero-root, unprivileged Linux container/CVM (for example uid 10001) and workstation real-secret guard plus decoy-credential tripwire. It uses inotify, which needs no privileges, so it runs where fanotify, eBPF, and auditd cannot run because they require root, CAP_SYS_ADMIN, or CAP_BPF.

Plants realistic fake credentials (AWS, SSH Ed25519, `.env`), watches them with pure-stdlib inotify, and attributes the opener via `/proc` with full parent-process chain and systemd cgroup unit. Optional `--freeze` pauses the culprit with `SIGSTOP` (never freezing PID 1, itself, its own ancestor shell/sshd chain, or allowlisted PIDs).

Real-Secret Guard Mode watches real secret files with `--guard`, allows only openers authorized by `--allow-exe-sha256` (SHA-256 of `/proc/<pid>/exe`) or `(pid, starttime)` allowlist identities, and alerts with `guard_violation` for any other opener. `init --realistic` plants high-entropy, format-valid decoys with no CANARY marker and records their SHA-256 hashes. `--stamp` writes an atomic, symlink-refusing, mode 0600, numbers-only zero-PII telemetry stamp. `canary-watch demo-attack` runs a 5-scenario Attack Museum; `demo-attack --simulate` exercises the same logic without kernel inotify instances.

Zero third-party runtime dependencies. Python >= 3.10, stdlib only.

```bash
canary-watch init --realistic
canary-watch watch --guard ~/.aws/credentials ~/.config/app/token --allow-exe-sha256 <64-hex-exe-sha256> --stamp ~/.canary-watch-stamp.json
canary-watch demo-attack
canary-watch demo-attack --simulate
```

## 30-second quickstart

```bash
pip install git+https://github.com/lorenwohl/canary-watch.git
# or from a local checkout: pip install -e .

canary-watch init                    # plant decoys in $HOME (never overwrites existing files)
canary-watch self-test               # temp decoy, child opens it, prints attribution, exits 0 in <3s
canary-watch watch                   # watch armed paths; alert on stdout
canary-watch watch --freeze --json   # optional: SIGSTOP culprit (non-self, non-ancestor, non-PID-1)
canary-watch status
```

Hooks: `watch --json` (JSONL), `--webhook https://example.invalid/hook` (`http://` and `https://` only), `--exec 'cmd'` (alert JSON on stdin + `CANARY_ALERT_JSON` env).

## How it works

- `decoys.py`: deterministic `CANARY-*` markers, `O_EXCL` atomic creation, `0600` files, `0700` `.ssh`/`.aws` dirs when newly created.
- `watcher.py`: ctypes inotify (`IN_NONBLOCK | IN_CLOEXEC`) watching `IN_OPEN | IN_DELETE_SELF | IN_MOVE_SELF` on files and `IN_CREATE | IN_MOVED_TO` on parent dirs to re-arm after delete/move, plus `IN_Q_OVERFLOW` alerts.
- `proc_attrib.py`: open-fd holders, `PPid` chain to PID 1, deepest `.service` cgroup unit, C0+C1 control-char sanitization.
- Symlink refusal: `init`/decoy planting refuse symlinked target/config/parent directories, and config writes are atomic. `--webhook` is http/https only, rejects userinfo, and follows no redirects (a trusted endpoint only). `--freeze` verifies the process `starttime` immediately before `SIGSTOP`, preventing PID-reuse freezes.

## Comparison

Canarytokens tells you a decoy was used somewhere on the internet; hook-based tools (`canaryhook`, `snare`, `agent-canary`) monitor agent tool calls or poll workspaces; `canary-watch` operates **below the agent at the Linux filesystem layer**, telling you which local process and systemd service opened a decoy file, and can pause it, without root.

| | canary-watch | snare / canaryhook / agent-canary | Thinkst Canarytokens | OpenCanary | fanotify / eBPF (root) |
|---|---|---|---|---|---|
| Runs on Linux host/enclave, zero-root | Yes (Linux only) | Yes (agent hooks / polling) | Hosted default / Docker self-host | Python/Docker server daemon | No (requires root / `CAP_SYS_ADMIN` / `CAP_BPF`) |
| Catches opens outside agent hook runners | Yes (real-time `IN_OPEN`) | Hook/MCP-scoped or polling | No Linux `inotify` (network-use callbacks; Windows dir/cmd tokens exist) | No (network services) | Yes (synchronous `FAN_OPEN_PERM` / syscall) |
| Local parent-chain + cgroup attribution | Yes (`/proc` chain + `.service`) | Session/hook-level (no `/proc` tree) | No (IP/geo/UA on callback) | No (source IP + service) | Yes (kernel actor directly) |
| Optional freeze kill-switch | Yes (`starttime`-verified `SIGSTOP`) | Hook-level tool deny (no OS `SIGSTOP`) | No | No | Yes (can block open synchronously) |
| Dependencies | Python 3.10+ stdlib only | Go / Node / Python (+ deps) | Hosted or Docker + DB stack | `pip install opencanary` or Docker | Privileged kernel daemon |

## Threat model

Detects a local process (for example, a prompt-injected AI agent) opening decoy credentials, providing early evidence of credential harvesting before exfiltration. Not a sandbox and not general malware detection.

## Honest limitations

- Linux only; requires inotify. Needs permission to read `/proc/<pid>/fd` (same-user openers reliably; other users may be invisible).
- `inotify` fires after `open()` rather than blocking before it, so a very short-lived process can open, read, and close a decoy before `/proc` attribution completes. That is the explicit zero-root trade-off vs. privileged `fanotify` (`FAN_OPEN_PERM`) or eBPF (`Tetragon`/`Falco`).
- Decoy contents intentionally include `CANARY-*` markers so operators never confuse a decoy with a real secret. That makes them unmistakable for humans and safe in backups, not stealthy against a reasoning agent that filters out `CANARY-*` strings.
- On busy developer workstations with many IDE watchers, `fs.inotify.max_user_instances` (default `128` on many distros) can be exhausted (`OSError: [Errno 24]`). Raise it with `sudo sysctl fs.inotify.max_user_instances=512` if needed.
- `IN_OPEN` fires for any open, including benign editors or backups; triage by parent chain.
- `--freeze` only pauses (`SIGSTOP`), verifies process `starttime` before signaling, and skips PID 1, itself, its own ancestor chain, and `--allowlist` PIDs. Resume with `SIGCONT`. It is a kill-switch, not a cure.
- A file that already existed before `canary-watch init` is never overwritten; `canary-watch status` marks it as `present (pre-existing, not planted by canary-watch)`.

## Security

Run `python3 scripts/verify_claims.py` to re-derive every claim in this README (zero runtime dependencies, 5-scenario Attack Museum, and pytest suite).

See [SECURITY.md](SECURITY.md).

## License

MIT.
