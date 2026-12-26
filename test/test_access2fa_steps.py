#!/usr/bin/env python3
"""İki adımlı giriş, dilim 1.3 (status, prepare, preview): gerçek Ansible + yerel makine + sahte dosya ağacı ve sahte komutlar.

Hiçbir adımın sunucuda bir şey değiştirmediği (prepare'in yalnız paket kurduğu), her engelin önizlemeyi durdurduğu ve denetlenemeyenin
"sorun yok" sayılmadığı sınanır.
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
FS, BIN = TMP / "fs", TMP / "bin"


def put(p, text):
    f = FS / p.lstrip("/")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    return f


def fake(name, body):
    BIN.mkdir(exist_ok=True)
    f = BIN / name
    f.write_text("#!/bin/sh\n" + body + "\n")
    f.chmod(0o755)


def healthy():
    shutil.rmtree(FS, ignore_errors=True)
    shutil.rmtree(BIN, ignore_errors=True)
    put("/etc/os-release", 'ID=ubuntu\nVERSION_ID="26.04"\n')
    put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    put("/home/me/.ssh/authorized_keys", "ssh-ed25519 AAAA test\n")
    put("/home/me/.google_authenticator", "KANARYA-SIR\n")
    put("/root/.ssh/authorized_keys", "# yalniz yorum\n")
    put("/etc/pam.d/sshd", "@include common-auth\n")
    fake("getent", f'echo "root:x:0:0::/root:/bin/bash"; echo "{ME}:x:1000:1000::/home/me:/bin/bash"; echo "other:x:1001:1001::/home/other:/bin/bash"')
    fake("passwd", f'echo "{ME} P 2026-01-01 0 99999 7 -1"')
    fake("sshd", "echo 'usepam yes'; echo 'permitrootlogin no'; echo 'authorizedkeyscommand none'; echo 'authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2'")
    fake("timedatectl", "echo yes")
    fake("dpkg-query", "echo 'install ok installed'")


def play(name, extra=None, check_mode=False):
    args = {"ansible_become": False, "hardening_access2fa_root": str(FS), **(extra or {})}
    p = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(ROOT / f"playbooks/access2fa-{name}.yml"), "-e", json.dumps(args)]
                       + (["--check"] if check_mode else []), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                       env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "PATH": f"{BIN}:{os.environ['PATH']}"})
    return p.returncode, p.stdout + p.stderr


def snapshot():
    return {str(f): f.read_bytes() for f in FS.rglob("*") if f.is_file()}


print("-- preview")
healthy()
before = snapshot()
rc, out = play("preview")
check("saglikli sunucu: gecer, ready=yes", rc == 0 and "access2fa_preview ready=yes problems=0" in out, out[-900:])
check("ne degisecegini yazar", "00-access-2fa.conf" in out, out[-600:])
check("hicbir dosya degismez, TOTP sirri ciktida yok", snapshot() == before and "KANARYA" not in out)
rc, out = play("preview", check_mode=True)
check("--check'te de denetim kosar", rc == 0 and "ready=yes" in out, out[-600:])


def blocked(label, needle, mutate, extra=None):
    healthy()
    mutate()
    rc, out = play("preview", extra)
    check(f"{label}: DURUR ve nedeni soyler", rc != 0 and needle in out and "ready=no" in out, out[-900:])


def rm(p):
    (FS / p.lstrip("/")).unlink()


blocked("desteklenmeyen sistem", "Desteklenmeyen sistem", lambda: put("/etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\n'))
blocked("Proxmox", "Proxmox VE", lambda: put("/etc/pve/x", ""))
blocked("Raspberry Pi", "Raspberry Pi", lambda: put("/proc/device-tree/model", "Raspberry Pi 5"))
blocked("anahtarsiz giris kullanicisi", "authorized_keys yok ya da", lambda: put("/home/me/.ssh/authorized_keys", "# yok\n"))
blocked("TOTP kaydi yok", "TOTP kaydı yok", lambda: rm("/home/me/.google_authenticator"))
blocked("parola kilitli", "kullanılabilir bir parolası yok", lambda: fake("passwd", f'echo "{ME} L"'))
blocked("parola denetlenemiyor", "kullanılabilir bir parolası yok", lambda: fake("passwd", "exit 1"))
blocked("Include yok", "Include yok", lambda: put("/etc/ssh/sshd_config", "# Include /etc/ssh/sshd_config.d/*.conf\n"))
blocked("sshd -T okunamiyor", "sshd -T", lambda: fake("sshd", "exit 1"))
blocked("kayitsiz baska hesap", "dışarıda bırakırdı: other", lambda: put("/home/other/.ssh/authorized_keys", "ssh-ed25519 BBBB o\n"))
blocked("root anahtari + root girisi acik", "dışarıda bırakırdı: root",
        lambda: (put("/root/.ssh/authorized_keys", "ssh-ed25519 CCCC r\n"), fake("sshd", "echo 'usepam yes'; echo 'permitrootlogin prohibit-password'")))
blocked("UsePAM kapali", "UsePAM yes değil", lambda: fake("sshd", "echo 'usepam no'; echo 'permitrootlogin no'"))
blocked("elle degistirilmis PAM", "beklenen biçimde değil", lambda: put("/etc/pam.d/sshd", "auth required pam_unix.so\n"))
blocked("saat eszamansiz", "Saat eşzamanlı değil", lambda: fake("timedatectl", "echo no"))
blocked("paket eksik", "Eksik paket", lambda: fake("dpkg-query", "exit 1"))
blocked("guvenlik agi kapali", "geri alma güvenlik ağı olmadan", lambda: None, {"hardening_rollback_enabled": False})

healthy()
put("/root/.ssh/authorized_keys", "ssh-ed25519 CCCC r\n")
rc, out = play("preview")
check("root anahtari var ama PermitRootLogin no: engel degil", rc == 0, out[-900:])
healthy()
fake("sshd", "echo 'usepam yes'; echo 'permitrootlogin no'; echo 'authorizedkeyscommand /usr/bin/x'")
rc, out = play("preview")
check("AuthorizedKeysCommand: uyarir, durdurmaz", rc == 0 and "AuthorizedKeysCommand" in out, out[-900:])

print("-- prepare")
healthy()
put("/etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\n')
rc, out = play("prepare")
check("desteklenmeyen sistemde paket kurmadan DURUR", rc != 0 and "Desteklenmeyen sistem" in out and "Install the two-step login packages" not in out, out[-900:])
tasks = yaml.safe_load((ROLE / "tasks/prepare.yml").read_text(encoding="utf-8"))
modules = [k for t in tasks for k in t if k.startswith("ansible.")]
check("prepare yalniz paket kurar (baska degistiren gorev yok)", modules == ["ansible.builtin.include_tasks", "ansible.builtin.apt"], str(modules))

print("-- status")
state, rollback = TMP / "access2fa.state", TMP / "rollback"
fake("systemctl", 'echo inactive; exit 3')
v = {"hardening_access2fa_state_path": str(state), "hardening_access2fa_rollback_dir": str(rollback)}
rc, out = play("status", v)
check("durum dosyasi yok: totp=no pending=no", rc == 0 and "access2fa_status totp=no knock=no gate=inactive knockd=inactive pending=no" in out, out[-600:])
state.write_text("totp=yes\n")
rc, out = play("status", v)
check("totp=yes okunur", "access2fa_status totp=yes knock=no gate=inactive knockd=inactive pending=no" in out, out[-600:])
state.write_text("totp=yes\nknock=yes\n")
fake("systemctl", 'case "$2" in *gate*) echo active ;; *) echo "bozuk cikti"; exit 1 ;; esac')
rc, out = play("status", v)
check("knock=yes ve birim durumlari okunur; anlasilmayan durum unknown", "totp=yes knock=yes gate=active knockd=unknown pending=no" in out, out[-600:])
rollback.mkdir(mode=0o700)
rc, out = play("status", v)
check("geri alma klasoru varken pending=unknown (root olmadan 'no' denmez)", "pending=unknown" in out, out[-600:])
check("status sudo istemez", yaml.safe_load((ROOT / "playbooks/access2fa-status.yml").read_text(encoding="utf-8"))[0]["become"] is False)

shutil.rmtree(TMP, ignore_errors=True)
print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
