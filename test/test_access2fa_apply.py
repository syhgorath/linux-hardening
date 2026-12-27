#!/usr/bin/env python3
"""İki adımlı giriş, dilim 1.5 (apply, confirm, disable).

Onay kanıtı sahte /proc ve sahte journalctl ile; playbook'ların reddetme, "zaten yerinde" ve kapatma yolları gerçek Ansible + sahte dosya
ağacıyla. apply'ın gerçek açma yolu systemd ve sshd ister: burada yalnız görev SIRASI denetlenir (uçtan uca deneme: tasarım notu).
"""
import getpass
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles/hardening_access2fa"
ME = getpass.getuser()
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402


TMP = Path(tempfile.mkdtemp())
FS, BIN, PROC, LOG = TMP / "fs", TMP / "bin", TMP / "proc", TMP / "calls.log"


def write(f, text):
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    return f


def put(p, text):
    return write(FS / p.lstrip("/"), text)


def fake(name, body):
    f = write(BIN / name, "#!/bin/sh\n" + body + "\n")
    f.chmod(0o755)
    return f


print("-- onay kaniti")


def proc(chain, boot="BOOT-1"):
    """chain: [(pid, comm, ppid, starttime)]"""
    shutil.rmtree(PROC, ignore_errors=True)
    write(PROC / "sys/kernel/random/boot_id", boot + "\n")
    write(PROC / "uptime", "100.00 50.00\n")
    for pid, comm, ppid, start in chain:
        fields = ["S", str(ppid)] + ["0"] * 17 + [str(start)]
        write(PROC / str(pid) / "stat", f"{pid} ({comm}) " + " ".join(fields) + "\n")


HZ = os.sysconf("SC_CLK_TCK")
NEW, OLD = 100 * HZ + 500, 100 * HZ - 500
MARK = TMP / "mark"
CONFIRM = ROLE / "files/access2fa_confirm.py"
ACCEPT = f"Accepted keyboard-interactive/pam for {ME} from 10.0.0.9 port 5 ssh2"


def chain(start, comm="sshd-session"):
    return [(900, "python3", 800, NEW), (800, "sudo", 700, NEW), (700, "bash", 600, NEW), (600, comm, 500, start), (500, comm, 1, start)]


def journal(pid_with_line, line=ACCEPT, rc=0):
    fake("journalctl", f'echo "journalctl $*" >> "{LOG}"; for a; do [ "$a" = "_PID={pid_with_line}" ] && echo "{line}"; done; exit {rc}')


def run(*args):
    r = subprocess.run([sys.executable, "-I", str(CONFIRM), *args, "--proc", str(PROC)], capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{BIN}:{os.environ['PATH']}"})
    return r.returncode, r.stdout + r.stderr


def verify(user=ME):
    rc, out = run("--verify", "--path", str(MARK), "--user", user, "--pid", "900")
    return json.loads(out)


proc(chain(OLD))
rc, out = run("--mark", "--path", str(MARK))
check("isaret yazilir (yalniz sahibi okur)", rc == 0 and {**json.loads(MARK.read_text()), "mono_us": 0} == {"boot_id": "BOOT-1", "ticks": 100 * HZ, "mono_us": 0} and oct(MARK.stat().st_mode & 0o777) == "0o600", out)
proc(chain(NEW))
journal(500)
r = verify()
check("yeni oturum + kodlu giris kaydi: kabul", r["ok"], str(r))
proc(chain(OLD))
journal(500)
r = verify()
check("kurulumdan once acilmis oturum: RET", not r["ok"] and "ÖNCE" in r["reason"], str(r))
proc([(900, "python3", 800, NEW), (800, "sudo", 1, NEW)])
r = verify()
check("SSH disindan (konsol): RET", not r["ok"] and "SSH oturumundan" in r["reason"], str(r))
proc(chain(NEW))
for label, args in (("kayit yok", {"pid_with_line": 1}), ("yalniz anahtarla kabul", {"pid_with_line": 500, "line": ACCEPT.replace("keyboard-interactive/pam", "publickey")}),
                    ("baska kullanici", {"pid_with_line": 500, "line": ACCEPT.replace(ME, "other")}), ("journal okunamiyor", {"pid_with_line": 500, "rc": 1})):
    journal(**args)
    r = verify()
    check(f"{label}: RET", not r["ok"] and "kayıt yok" in r["reason"], str(r))
journal(500)
proc(chain(NEW), boot="BOOT-2")
r = verify()
check("yeniden baslatilmis sunucu: RET", not r["ok"] and "yeniden başlatılmış" in r["reason"], str(r))
proc(chain(NEW))
MARK.unlink()
r = verify()
check("isaret yok: RET", not r["ok"] and "okunamadı" in r["reason"], str(r))

print("-- playbook'lar")
STATE, ARMED = FS / "etc/linux-hardening/access2fa.state", FS / "armed"
PAM, DROPIN = FS / "etc/pam.d/sshd", FS / "etc/ssh/sshd_config.d/00-access-2fa.conf"
REC = TMP / "recovery"
CONF = (ROLE / "templates/access2fa.conf.j2").read_text()
ON_PAM = "auth required pam_google_authenticator.so # access2fa\n"


def server(pending="no"):
    for d in (FS, BIN):
        shutil.rmtree(d, ignore_errors=True)
    LOG.write_text("")
    REC.unlink(missing_ok=True)
    put("/etc/os-release", 'ID=ubuntu\nVERSION_ID="26.04"\n')
    put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    put("/etc/pam.d/sshd", "@include common-auth\n")
    DROPIN.parent.mkdir(parents=True, exist_ok=True)
    put("/home/me/.ssh/authorized_keys", "ssh-ed25519 AAAA test\n")
    put("/home/me/.google_authenticator", "SIR\n")
    fake("getent", f'echo "{ME}:x:1000:1000::/home/me:/bin/bash"')
    fake("passwd", f'echo "{ME} P 2026-01-01 0 99999 7 -1"')
    fake("sshd", "echo 'usepam yes'; echo 'permitrootlogin no'; echo 'authorizedkeyscommand none'")
    fake("timedatectl", "echo yes")
    fake("dpkg-query", "echo 'install ok installed'")
    fake("hardening-rollback", f'echo "$*" >> "{LOG}"; [ "$1" = pending ] && echo "pending={pending}"; exit 0')


def enabled():
    put("/etc/pam.d/sshd", ON_PAM)
    DROPIN.write_text(CONF)
    put("/etc/linux-hardening/access2fa.state", "totp=yes\n")


def play(name, extra=None, check_mode=False):
    args = {"ansible_become": False, "hardening_access2fa_root": str(FS), "hardening_access2fa_state_path": str(STATE),
            "hardening_access2fa_pam_path": str(PAM), "hardening_access2fa_dropin_path": str(DROPIN),
            "hardening_access2fa_recovery_path": str(REC), "hardening_access2fa_mark_path": str(MARK),
            "hardening_rollback_bin": str(BIN / "hardening-rollback"), "hardening_rollback_armed_path": str(ARMED),
            "hardening_access2fa_totp": True, **(extra or {})}
    p = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(ROOT / f"playbooks/access2fa-{name}.yml"), "-e", json.dumps(args)]
                       + (["--check"] if check_mode else []), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                       env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "PATH": f"{BIN}:{os.environ['PATH']}",
                            "HA_ROOT": str(FS), "HA_SSHD": str(BIN / "sshd"), "HA_SYSTEMCTL": "true", "HA_ROLLBACK": str(BIN / "hardening-rollback")})
    return p.returncode, p.stdout + p.stderr, LOG.read_text().split()


def lib_tasks(items):
    for t in items:
        yield t
        for k in ("block", "rescue", "always"):
            yield from lib_tasks(t.get(k) or [])


def untouched():
    return PAM.read_text() == "@include common-auth\n" and not DROPIN.exists() and not STATE.exists() and not REC.exists()


server()
rc, out, calls = play("apply", {"hardening_access2fa_totp": False})
check("apply: totp=false ile DURUR, dokunmaz", rc != 0 and "hardening_access2fa_totp=true" in out and untouched(), out[-800:])
for bad in (60, 7200):
    server()
    rc, out, calls = play("apply", {"hardening_access2fa_rollback_timeout": bad})
    check(f"apply: sure {bad} sn ile DURUR", rc != 0 and untouched(), out[-500:])
server()
(FS / "home/me/.google_authenticator").unlink()
rc, out, calls = play("apply")
check("apply: onizleme engeli varken DURUR, dokunmaz", rc != 0 and "TOTP kaydı yok" in out and untouched(), out[-900:])
server()
rc, out, calls = play("apply", {"hardening_rollback_enabled": False})
check("apply: guvenlik agi kapaliyken DURUR", rc != 0 and untouched(), out[-600:])
server(pending="yes")
enabled()
rc, out, calls = play("apply")
check("apply: onay beklerken DURUR (sayac yenilenmez)", rc != 0 and "Onay bekleyen" in out and "arm" not in calls, out[-800:])
server()
rc, out, calls = play("apply", check_mode=True)
check("apply --check: hicbir seyi degistirmez", rc == 0 and untouched() and "arm" not in calls, out[-800:])
server()
enabled()
rc, out, calls = play("apply")
check("apply: zaten yerindeyse sayac kurmaz, pending=no", rc == 0 and "access2fa_apply totp=yes knock=no pending=no" in out and "arm" not in calls, out[-900:])
check("apply: kurtarma komutu yine de sunucuya konur", REC.exists() and oct(REC.stat().st_mode & 0o777) == "0o755")

server()
rc, out, calls = play("confirm")
check("confirm: 2FA acik degilse DURUR", rc != 0 and "açık değil" in out and "disarm" not in calls, out[-700:])
server()
enabled()
rc, out, calls = play("confirm")
check("confirm: bekleyen yoksa pending=no, disarm yok", rc == 0 and "access2fa_confirm totp=yes knock=no pending=no" in out and "disarm" not in calls, out[-700:])
for want, state, ok in ((True, "totp=yes\n", False), (True, "totp=yes\nknock=no\n", False), (True, "totp=yes\nknock=yes\n", True), (False, "totp=yes\nknock=no\n", True)):
    server()
    enabled()
    STATE.write_text(state)
    rc, out, calls = play("confirm", {"hardening_access2fa_knock": want})
    check(f"confirm: knock istenen={want}, sunucuda {'knock=yes' in state}: {'gecer' if ok else 'DURUR (geri alinmis kurulum basari sayilmaz)'}",
          (rc == 0) == ok and ("Port knocking açık değil" in out) == (not ok) and ("access2fa_confirm totp" in out) == ok, out[-700:])
server(pending="yes")
enabled()
MARK.unlink(missing_ok=True)
rc, out, calls = play("confirm")
check("confirm: kanit yoksa RET, sayac durdurulmaz", rc != 0 and "Onaylanmadı" in out and "disarm" not in calls, f"{calls} {out[-700:]}")

server()
enabled()
ARMED.write_text("1")
rc, out, calls = play("disable")
check("disable: 2FA kapanir", rc == 0 and PAM.read_text() == "@include common-auth\n" and not DROPIN.exists() and STATE.read_text() == "totp=no\n"
      and "access2fa_disable totp=no pending=no" in out, out[-900:])
rc, out, calls = play("disable")
check("disable: ikinci kosu degisiklik bildirmez", rc == 0 and "changed=1 " not in out.split("PLAY RECAP")[1], out[-600:])

print("-- apply sirasi")
tasks = yaml.safe_load((ROLE / "tasks/apply.yml").read_text(encoding="utf-8"))
names = [t["name"] for t in tasks]
block = next(t for t in tasks if "block" in t)
inner = [t["name"] for t in block["block"]]
check("kurtarma komutu erisim degisikliginden once", names.index("Install the console recovery command") < names.index(block["name"]), str(names))
check("sayac ilk is olarak kurulur", inner[0] == "Arm the rollback safety net", str(inner))
check("sshd yenilenmeden once yapilandirma denetlenir", inner.index("Check that sshd really asks for both") < inner.index("Reload sshd"), str(inner))
check("isaret ayarlar yururluge girdikten sonra", inner.index("Mark the moment the settings took effect") > inner.index("Reload sshd"), str(inner))
check("hata olursa onceki hal geri yuklenir", "restore" in str(block["rescue"][0]), str(block["rescue"]))
check("apply ASLA disarm etmez", "disarm" not in (ROLE / "tasks/apply.yml").read_text(encoding="utf-8"))

print("-- geri alma suresi: KeyLab menudeki degiskenlerin hepsini -e ile yollar")
# Apply'in GERCEK arm gorevi, kurulum yerine sablonlari gecici klasore yazan bir rol kopyasiyla kosar.
kopya = TMP / "arm"
shutil.copytree(ROOT / "roles/hardening_rollback", kopya / "roles/hardening_rollback")
(kopya / "roles/hardening_rollback/tasks/main.yml").write_text(yaml.safe_dump([
    {"ansible.builtin.template": {"src": f"{n}.j2", "dest": f"{kopya}/{n}", "mode": "0600"}} for n in ("hardening-rollback.timer", "hardening-rollback.sh")]))
varsayilan = {v["name"]: v["default"] for v in yaml.safe_load((ROOT / "component.yml").read_text(encoding="utf-8"))["vars"] if "default" in v}
check("menude genel sure var (ezen deger)", varsayilan["hardening_rollback_timeout"] == 300)
rol_varsayilan = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
for ad, gorevler, ek, want in (("varsayilan", [block["block"][0]], {}, 600), ("kullanici degeri", [block["block"][0]], {"hardening_access2fa_rollback_timeout": 900}, 900),
                               ("siradan apply genel sureyi kullanir", [{"ansible.builtin.include_role": {"name": "hardening_rollback"}}], {"hardening_rollback_timeout": 240}, 240)):
    pb = write(kopya / "p.yml", yaml.safe_dump([{"hosts": "localhost", "connection": "local", "gather_facts": False, "vars": rol_varsayilan, "tasks": gorevler}]))
    p = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(pb), "-e", json.dumps({**varsayilan, "hardening_ssh_service": "ssh", **ek})],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg")})
    timer, betik = ((kopya / f"hardening-rollback.{n}").read_text() if p.returncode == 0 else "" for n in ("timer", "sh"))
    check(f"{ad}: sayac {want} sn", f"OnActiveSec={want}s" in timer and f"TIMEOUT_SECONDS={want}\n" in betik, timer + p.stdout[-500:])
ezilen = [f"{f.relative_to(ROOT)}: {k}" for f in sorted(ROOT.glob("roles/*/tasks/*.yml")) for t in lib_tasks(yaml.safe_load(f.read_text(encoding="utf-8")) or [])
          if any(m in t for m in ("ansible.builtin.include_role", "ansible.builtin.import_role")) for k in (t.get("vars") or {}) if k in varsayilan]
check("role verilen hicbir deger -e ile ezilmez (menudeki degisken adi kullanilmaz)", not ezilen, str(ezilen))

shutil.rmtree(TMP, ignore_errors=True)
print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
