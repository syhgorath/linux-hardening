#!/usr/bin/env python3
"""access2fa_apply sonuç satırı: apply.yml'deki GERÇEK ifadeler (set_fact + debug msg) küçük bir oyun kitabında farklı durumlarla koşturulur.
Tam apply bu makinede koşamaz (systemd gerekir; konteyner denemesi ayrı), ama pending/remaining_seconds mantığı burada sınanır."""
import json
import os
import re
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


def run(in_place, active, check_mode=False, more=None):
    with tempfile.TemporaryDirectory() as d:
        pb = Path(d) / "p.yml"
        pb.write_text(yaml.safe_dump(play, allow_unicode=True), encoding="utf-8")
        extra = {"hardening_access2fa_in_place": in_place, "hardening_access2fa_active": active, "hardening_access2fa_rollback_timeout": 600, **(more or {})}
        r = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(pb), "-e", json.dumps(extra)] + (["--check"] if check_mode else []),
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg")})
    return r.returncode, r.stdout + r.stderr


def fields(out):
    """KeyLab gibi okur: satırdaki her alan anahtar=değer, değerde yalnız izinli karakterler (ters bölü yok); JSON'un kapanış eki atılır."""
    line = next(ln for ln in out.splitlines() if "SSHPOCKET_RESULT linux-hardening.access2fa_apply" in ln)
    line = re.sub(r'(\\n)?",?\s*$', "", line[line.index("SSHPOCKET_RESULT"):])
    toks = line.split()[2:]
    return dict(t.split("=", 1) for t in toks) if all(re.fullmatch(r"[a-z_]+=[A-Za-z0-9_.:+-]{0,64}", t) for t in toks) else f"okunamaz: {line}"


rc, out = run(False, False)
check("yeni acilis: satir KeyLab'in okuyacagi bicimde", {"totp": "yes", "knock": "no", "pending": "yes", "remaining_seconds": "600"}, fields(out))
check("yeni acilis: pending=yes + kalan sure", (0, True), (rc, "access2fa_apply totp=yes knock=no pending=yes remaining_seconds=600" in out))
rc, out = run(True, True)
check("zaten yerinde: satir okunur", {"totp": "yes", "knock": "no", "pending": "no"}, fields(out))
check("zaten yerinde: pending=no, sure yok", (0, True, False), (rc, "access2fa_apply totp=yes knock=no pending=no" in out, "remaining_seconds" in out))
rc, out = run(False, False, check_mode=True)
check("--check: degisiklik yok, totp=no pending=no", (0, True), (rc, "access2fa_apply totp=no knock=no pending=no" in out))
for wanted, active, in_place, chk, knock, pending in ((True, False, False, False, "yes", "yes"), (True, False, False, True, "no", "no"), (True, True, True, False, "yes", "no"), (False, True, True, False, "yes", "no")):
    rc, out = run(in_place, True, chk, {"hardening_access2fa_knock": wanted, "hardening_access2fa_knock_active": active})
    f = fields(out)
    check(f"knock istenen={wanted} acik={active} yerinde={in_place} check={chk}", (knock, pending), (f["knock"], f["pending"]))
sys.exit(1 if lib.fails else 0)
