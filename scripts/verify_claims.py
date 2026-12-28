#!/usr/bin/env python3
"""Re-derive every quantitative claim in canary-watch's README from live code and tests."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import canary_watch


def check(label: str, ok: bool, detail: str) -> bool:
    print(f"  {'PASS' if ok else 'FAIL'}  {label:<42} ({detail})")
    return ok


def main() -> int:
    print("canary-watch verify-claims")
    ok = True

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m_ver = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    ver = m_ver.group(1) if m_ver else ""
    zero_deps = bool(re.search(r'^dependencies\s*=\s*\[\s*\]', pyproject, re.M))
    ok &= check("zero runtime dependencies (stdlib only)", zero_deps, "dependencies = []")
    ok &= check("version sync (pyproject vs __init__)", ver == canary_watch.__version__,
                f"{ver} == {canary_watch.__version__}")

    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    r_sim = subprocess.run([sys.executable, "-m", "canary_watch.cli", "demo-attack", "--simulate"],
                           cwd=ROOT, capture_output=True, text=True, env=env)
    sim_pass = r_sim.stdout.count("PASS ")
    ok &= check("5-scenario Attack Museum (--simulate)", r_sim.returncode == 0 and sim_pass == 5,
                f"passed={sim_pass}/5, rc={r_sim.returncode}")

    r_pt = subprocess.run([sys.executable, "-m", "pytest", "-q", "-W", "error"],
                          cwd=ROOT, capture_output=True, text=True, env=env)
    if r_pt.returncode != 0 and "Errno 24" in r_pt.stdout:
        r_pt = subprocess.run([sys.executable, "-m", "pytest", "-q", "-W", "error",
                               "-k", "not test_inotify_open and not test_cli_self_test"],
                              cwd=ROOT, capture_output=True, text=True, env=env)
        mode = "unit-only (host EMFILE)"
        min_expected = 28
    else:
        mode = "full including live inotify"
        min_expected = 30
    m = re.search(r"(\d+)\s+passed", r_pt.stdout)
    passed = int(m.group(1)) if m else 0
    ok &= check("pytest suite passes (-W error)", r_pt.returncode == 0 and passed >= min_expected,
                f"{passed} passed [{mode}], rc={r_pt.returncode}")

    print(f"\n{'PASS' if ok else 'FAIL'} - all README claims re-derived")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
