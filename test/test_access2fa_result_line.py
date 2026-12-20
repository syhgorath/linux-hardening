#!/usr/bin/env python3
"""access2fa_apply sonuç satırı: apply.yml'deki GERÇEK ifadeler (set_fact + debug msg) küçük bir oyun kitabında farklı durumlarla koşturulur.
Tam apply bu makinede koşamaz (systemd gerekir; konteyner denemesi ayrı), ama pending/remaining_seconds mantığı burada sınanır."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


tasks = yaml.safe_load((ROOT / "roles/hardening_access2fa/tasks/apply.yml").read_text(encoding="utf-8"))
fact = next(t for t in tasks if t.get("name") == "Work out whether this run changed anything")
show = next(t for t in tasks if t.get("name") == "Show the result line")
play = [{"hosts": "localhost", "gather_facts": False, "tasks": [fact, show]}]


def run(in_place, active, check_mode=False):
    with tempfile.TemporaryDirectory() as d:
        pb = Path(d) / "p.yml"
        pb.write_text(yaml.safe_dump(play, allow_unicode=True), encoding="utf-8")
        extra = {"hardening_access2fa_in_place": in_place, "hardening_access2fa_active": active, "hardening_access2fa_rollback_timeout": 600}
        r = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(pb), "-e", json.dumps(extra)] + (["--check"] if check_mode else []),
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg")})
    return r.returncode, r.stdout + r.stderr


rc, out = run(False, False)
check("yeni acilis: pending=yes + kalan sure", (0, True), (rc, "access2fa_apply totp=yes pending=yes remaining_seconds=600" in out))
rc, out = run(True, True)
check("zaten yerinde: pending=no, sure yok", (0, True, False), (rc, "access2fa_apply totp=yes pending=no" in out, "remaining_seconds" in out))
rc, out = run(False, False, check_mode=True)
check("--check: degisiklik yok, totp=no pending=no", (0, True), (rc, "access2fa_apply totp=no pending=no" in out))
sys.exit(1 if lib.fails else 0)
