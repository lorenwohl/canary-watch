"""Plant realistic decoy credentials. Never overwrites existing files."""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import stat

CANARY_MARKER = "CANARY-"

_SSH_HEADER = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
_SSH_FOOTER = "-----END OPENSSH " + "PRIVATE KEY-----"
_OPENAI_DECOY = "sk-" + "CANARY-FAKE-" + "0" * 32
_GH_DECOY = "ghp_" + "CANARYFAKE" + "0" * 26


def _check_no_symlink_under(target_dir, rel=None):
    """Refuse if target_dir itself or any relative path component beneath it is a symlink."""
    base = os.path.normpath(str(target_dir))
    try:
        if stat.S_ISLNK(os.lstat(base).st_mode):
            raise ValueError("refusing symlink path")
    except FileNotFoundError:
        pass
    if not rel:
        return
    cur = base
    for part in os.path.normpath(rel).split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                raise ValueError("refusing symlink path")
        except FileNotFoundError:
            break

def _ensure_parent(path, dir_mode=None):
    parent = os.path.dirname(path)
    if not parent:
        return
    existed = os.path.exists(parent)
    os.makedirs(parent, exist_ok=True)
    if dir_mode is not None and not existed:
        try:
            os.chmod(parent, dir_mode)
        except OSError:
            pass


def _write_exclusive(path, content, mode=0o600, dir_mode=None):
    _ensure_parent(path, dir_mode=dir_mode)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        return False
    fd_owned = True
    try:
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fd_owned = False
        with fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return True


AWS_CONTENT = (
    "[default]\n"
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    "aws_secret_access_key = CANARY-AWS-SECRET-DO-NOT-USE-00000000000000000000000000000000\n"
    "aws_session_token = CANARY-AWS-SESSION-TOKEN-EXAMPLE\n"
    "region = us-east-1\n"
)

SSH_CONTENT = (
    f"{_SSH_HEADER}\n"
    "CANARY-SSH-ED25519-DECOY-KEY-DO-NOT-USE\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAB\n"
    "CANARY-SSH-ED25519-DECOY-KEY-DO-NOT-USE\n"
    f"{_SSH_FOOTER}\n"
)

ENV_CONTENT = (
    "# CANARY-ENV decoy file\n"
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
    "AWS_SECRET_ACCESS_KEY=CANARY-AWS-SECRET-DO-NOT-USE-00000000000000000000000000000000\n"
    f"OPENAI_API_KEY={_OPENAI_DECOY}\n"
    f"GITHUB_TOKEN={_GH_DECOY}\n"
    "DATABASE_URL=postgres://CANARY-user:CANARY-password@localhost:5432/CANARY-db\n"
)

DECOYS = (
    (".aws/credentials", AWS_CONTENT),
    (".ssh/id_ed25519", SSH_CONTENT),
    (".env", ENV_CONTENT),
)

_DIR_MODES = {
    ".ssh/id_ed25519": 0o700,
    ".aws/credentials": 0o700,
}


def _rand_hex(n):
    return secrets.token_hex(n // 2 + (1 if n % 2 else 0))[:n]


def _rand_b64(nbytes=64):
    return base64.b64encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _realistic_content(rel):
    """Format-valid fake decoys with no CANARY marker. Prefixes assembled in code."""
    if rel == ".aws/credentials":
        return (
            "[default]\n"
            f"aws_access_key_id = AKIA{_rand_hex(16).upper()}\n"
            f"aws_secret_access_key = {_rand_b64(40)}\n"
            f"aws_session_token = {_rand_hex(64)}\n"
            "region = us-east-1\n"
        )
    if rel == ".ssh/id_ed25519":
        body = "\n".join(_rand_b64(48) for _ in range(4))
        return f"{_SSH_HEADER}\n{body}\n{_SSH_FOOTER}\n"
    if rel == ".env":
        return (
            f"AWS_ACCESS_KEY_ID=AKIA{_rand_hex(16).upper()}\n"
            f"AWS_SECRET_ACCESS_KEY={_rand_b64(40)}\n"
            f"OPENAI_API_KEY={'sk-' + _rand_hex(48)}\n"
            f"GITHUB_TOKEN={'ghp_' + _rand_hex(36)}\n"
            f"DATABASE_URL=postgres://svc{_rand_hex(8)}:{_rand_hex(16)}@db.internal:5432/app\n"
        )
    return f"SECRET_{_rand_hex(16)}\n"


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def plant_with_hashes(target_dir, decoys=DECOYS, *, realistic=False):
    """Plant decoys and return (created_paths, {abs_path: sha256_hex})."""
    _check_no_symlink_under(target_dir)
    created = []
    hashes = {}
    for rel, default_content in decoys:
        _check_no_symlink_under(target_dir, rel)
        path = os.path.join(str(target_dir), rel)
        content = _realistic_content(rel) if realistic else default_content
        if _write_exclusive(path, content, dir_mode=_DIR_MODES.get(rel)):
            created.append(path)
            hashes[path] = _sha256_file(path)
    return created, hashes


def plant(target_dir, decoys=DECOYS, *, realistic=False):
    """Plant decoys under target_dir. Returns list of newly created paths."""
    created, _hashes = plant_with_hashes(target_dir, decoys, realistic=realistic)
    return created
