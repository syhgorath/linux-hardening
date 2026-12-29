#!/usr/bin/env python3
"""fail2ban sıkılık düzeyleri, servis jail'leri ve durum/engel kaldırma (sahte fail2ban-client; sunucuya bağlanmaz)."""
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "filter_plugins"))
from hardening_net import hardening_ignoreip_effective  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

ROLE = ROOT / "roles/hardening_fail2ban"
V = yaml.safe_load((ROLE / "vars/main.yml").read_text(encoding="utf-8"))
LEVELS, SERVICES = V["hardening_fail2ban_levels"], V["hardening_fail2ban_known_services"]
COMP = {v["name"]: v for v in json.loads((ROOT / "component.json").read_text(encoding="utf-8"))["vars"]}

# --- bildirim ile rol aynı değerleri tanır ---
check("duzeyler", COMP["hardening_fail2ban_level"]["values"], ["ozel", *LEVELS])
check("servisler", COMP["hardening_fail2ban_services"]["values"], list(SERVICES))

# --- şablonlar ---
env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
env.filters["hardening_ignoreip_effective"] = hardening_ignoreip_effective


def render(name, **kw):
    return env.from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(**kw)


own = render("sshd.local.j2", hardening_fail2ban_ignoreip="", hardening_fail2ban_chosen={"maxretry": 5, "bantime": "10m"})
check("ozel: yeni satir eklenmez", [False, False], ["findtime" in own, "increment" in own])
for name, lv in LEVELS.items():
    out = render("sshd.local.j2", hardening_fail2ban_ignoreip="", hardening_fail2ban_chosen=lv).splitlines()
    check(f"{name}: degerler", True, {f"maxretry = {lv['maxretry']}", f"findtime = {lv['findtime']}", f"bantime = {lv['bantime']}"} <= set(out))
    check(f"{name}: katlanma", lv["increment"], f"bantime.maxtime = {lv['maxtime']}" in out and "bantime.increment = true" in out)
for name, sv in SERVICES.items():
    out = render("servis.local.j2", servis=sv)
    check(f"{name}: jail adlari", sv["jails"], [x[1:-1] for x in out.splitlines() if x.startswith("[")])
    check(f"{name}: gunluklu jail'in hep duran ikinci dosyasi var", "log" in sv, "/etc/fail2ban/linux-hardening-bos.log" in out)
    check(f"{name}: var olma olcutu tek", 1, ("log" in sv) + ("bin" in sv))

# --- durum betiği ve rol görevleri ---
FAKE = '''#!/bin/sh
echo "$*" >> "$F2B/calls"
[ -f "$F2B/kapali" ] && exit 255
case "$*" in
  status) printf 'Status\\n|- Number of jail:\\t2\\n`- Jail list:\\tnginx-http-auth, sshd\\n' ;;
  "get sshd banip --with-time") printf '198.51.100.7 \\t2026-01-02 03:04:05 + 600 = 2026-01-02 03:14:05\\n2001:db8::1 \\t2026-01-02 03:04:06 + -1 = 9999-12-31 23:59:59\\nkotu;id \\t2026-01-02 03:04:05 + 600 = 2026-01-02 03:14:05\\n' ;;
  "get sshd maxretry") echo 5 ;;
  "get sshd findtime") echo 600 ;;
  "get sshd bantime") echo -1 ;;
  "unban 198.51.100.7") echo 1 ;;
  unban*) echo 0 ;;
esac
'''
with tempfile.TemporaryDirectory() as tmp:
    b = Path(tmp)
    (b / "bin").mkdir()
    (b / "bin/fail2ban-client").write_text(FAKE, encoding="utf-8")
    (b / "bin/fail2ban-client").chmod(0o755)
    envv = {**os.environ, "F2B": tmp, "PATH": f"{b / 'bin'}:{os.environ['PATH']}", "TZ": "UTC"}

    def script(*args, **kw):
        return subprocess.run([sys.executable, "-I", str(ROLE / "files/engeller.py"), *args], capture_output=True, text=True, env={**envv, **kw})
    r = script()
    rows = [x.split("\t") for x in r.stdout.splitlines()]
    check("baslik", ["tur", "ad", "deger", "s1", "s2", "s3"], rows[0])
    check("her satir 6 alan", {6}, {len(x) for x in rows})
    check("engeller: yeniden eskiye, suresiz 0, bozuk adres yok", [["engel", "sshd", "2001:db8::1", "1767323046", "0", "0"], ["engel", "sshd", "198.51.100.7", "1767323045", "1767323645", "0"]], [x for x in rows if x[0] == "engel"])
    check("jail", [["jail", "nginx-http-auth", "0", "0", "0", "0"], ["jail", "sshd", "2", "5", "600", "-1"]], [x for x in rows if x[0] == "jail"])
    check("okuma engel kaldirmaz", False, "unban" in (b / "calls").read_text(encoding="utf-8"))
    check("servis satirlari role uyar", list(SERVICES), [x[1] for x in rows if x[0] == "servis"])
    check("engel kaldirma", ["meta", "kaldirilan", "198.51.100.7", "1", "0", "0"], [x.split("\t") for x in script("198.51.100.7").stdout.splitlines() if "kaldirilan" in x][0])
    check("betik adres olmayani reddeder", False, script("198.51.100.7;id").returncode == 0)
    check("fail2ban kurulu degil", ("0", "0"), tuple(x.split("\t")[3] for x in script(PATH="/yok").stdout.splitlines() if x.split("\t")[1] in ("kurulu", "calisiyor")))
    (b / "kapali").write_text("", encoding="utf-8")
    check("calismiyor: okuma basarili, engel kaldirma hata", (0, True), (script().returncode, script("198.51.100.7").returncode != 0))
    (b / "kapali").unlink()

    p = b / "p.yml"
    p.write_text("- hosts: localhost\n  connection: local\n  gather_facts: false\n  become: false\n  tasks:\n    - ansible.builtin.include_role: {name: hardening_fail2ban, tasks_from: durum}\n", encoding="utf-8")

    def play(*extra):
        return subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(p), "-e", f"hardening_scan_dir={b / 'out'}", *extra], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env={**envv, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles"), "ANSIBLE_FILTER_PLUGINS": str(ROOT / "filter_plugins")})
    r = play()
    f = b / "out/localhost/fail2ban.tsv"
    check("rol: salt okunur", (0, True), (r.returncode, "changed=0" in r.stdout))
    check("rol: dosya 0600", 0o600, stat.S_IMODE(f.stat().st_mode))
    check("rol: sonuc satiri", True, "SSHPOCKET_RESULT linux-hardening.fail2ban_status calisiyor=true jail=2 engelli=2 kaldirilan=0" in r.stdout)
    NOW = json.dumps({"hardening_fail2ban_unban_now": True, "hardening_fail2ban_unban": "198.51.100.7"})
    r = play("-e", NOW)
    check("rol: engel kaldirma degisiklik sayilir", (0, True, True), (r.returncode, "changed=1" in r.stdout, "kaldirilan=1" in r.stdout))
    for bad in ("", "198.51.100.7 1.2.3.4", "--all", "x;id"):
        r = play("-e", json.dumps({"hardening_fail2ban_unban_now": True, "hardening_fail2ban_unban": bad}))
        check(f"rol: gecersiz adres {bad!r} durur", (True, True), (r.returncode != 0, "tek bir IPv4" in r.stdout))

# --- eylemler ---
acts = json.loads((ROOT / "component.json").read_text(encoding="utf-8"))["actions"]
check("status salt okunur", [], acts["fail2ban_status"]["effects"])
check("kart yalniz fail2ban'i uygular", {"fail2ban_apply"}, {a for s in json.loads((ROOT / "component.json").read_text(encoding="utf-8"))["settings"] if s["card"] == "saldiri" for a in s["apply_via"]})
for a, book in (("fail2ban_apply", "fail2ban-uygula.yml"), ("fail2ban_unban", "fail2ban-engel-kaldir.yml")):
    check(f"{a}: sonuc adi eylemle ayni", True, f"hardening_fail2ban_result_name: {a}\n" in (ROOT / "playbooks" / book).read_text(encoding="utf-8"))
tasks = (ROLE / "tasks/dogrula.yml").read_text(encoding="utf-8")
check("her secilen jail aranir", True, "hardening_fail2ban_present | map('extract', hardening_fail2ban_known_services, 'jails')" in tasks)

print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
