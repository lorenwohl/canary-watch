# Security Policy

## Reporting a vulnerability

Email **write@loren.studio** with the subject line `canary-watch security`. Please include:

- the `canary-watch` version (or commit), Python version, and Linux kernel version,
- the command and flags used,
- what went wrong and how to reproduce it.

Please do not open a public issue for an unpatched vulnerability. I aim to acknowledge reports within 5 business days and ship a fix with a regression test before public disclosure.

## Supported versions

Only the latest commit on `main` receives security fixes.

## Guard mode and zero-PII stamp invariants

- A `--guard` file opened only by authorized openers (self, a `(pid, starttime)`-verified allowlist entry, or an exe whose SHA-256 is in `--allow-exe-sha256`) produces no alert and no freeze.
- A guard alert lists only unauthorized openers, uses `event="guard_violation"`, and `--freeze` targets only unauthorized openers after `starttime` verification.
- The `--stamp` file is atomic, mode 0600, refuses a symlink at the stamp path or its parent, and contains only schema/count/epoch/event-kind numbers and timestamps: no paths, PIDs, cmdlines, names, emails, or secrets.

## In scope

- Overwriting an existing credential file during `canary-watch init`.
- Freezing PID 1, `canary-watch` itself, an ancestor process (`sshd`, shell), or an allowlisted PID when `--freeze` is enabled.
- Non-`http`/`https` schemes accepted by `--webhook`.
- Control-character injection surviving `proc_attrib.sanitize()` into terminal output (C0 and C1 controls, including 8-bit CSI).
- Symlink-based redirection of decoy/config writes outside the target directory.
- `--webhook` redirects to `file://` or loopback/metadata addresses, or userinfo URLs; only trusted http/https endpoints with no redirects are allowed.
- `--freeze` stopping a reused PID whose `starttime` no longer matches the observed opener.

## Out of scope

- Processes running as a different UID whose `/proc/<pid>/fd` cannot be read by an unprivileged watcher.
- Short-lived processes that open and close a decoy faster than the `/proc` scan can observe the open fd (inherent limitation of unprivileged inotify + `/proc`; kernel fanotify/eBPF requires privileges).
- Arbitrary commands explicitly supplied by the operator to `--exec`.
