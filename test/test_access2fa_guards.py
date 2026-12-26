#!/usr/bin/env python3
"""Sıradan apply korumaları, iki adımlı giriş açık sunucuda (docs/design/2fa-knock.md §4.4).

Gerçek Ansible, yerel makine, sahte geri alma betiği ve geçici durum dosyası: preflight reddi, verify_access'in yeni bağlantı açmadan
karşılaştırması, disarm/restore kararı ve eski (sil/kapat) geri alma yolunun çalışmaması.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402


TMP = Path(tempfile.mkdtemp())
STATE, BIN, LOG = TMP / "access2fa.state", TMP / "hardening-rollback", TMP / "calls.log"
ARMED = TMP / "armed"
BIN.write_text("""#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$1" in
  pending) [ -n "${FAKE_OLD:-}" ] && exit 2; echo "pending=${FAKE_PENDING:-no}"; exit "${FAKE_PENDING_RC:-0}" ;;
  changed) printf '%b\\n' "${FAKE_CHANGED:-changed=no}" ;;
  disarm) echo disarmed ;;
  restore) echo "geri alma tamamlandi" ;;
esac
""")
BIN.chmod(0o755)


def play(tasks, extra, check_mode=False, env=None):
    pb = TMP / "play.yml"
    pb.write_text(yaml.safe_dump([{"hosts": "localhost", "gather_facts": False, "become": False, "tasks": tasks}], allow_unicode=True))
    LOG.write_text("")
    args = {"hardening_access2fa_state_path": str(STATE), "hardening_rollback_bin": str(BIN), "hardening_rollback_armed_path": str(ARMED), **extra}
    import json
    p = subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(pb), "-e", json.dumps(args)] + (["--check"] if check_mode else []),
                       capture_output=True, text=True, stdin=subprocess.DEVNULL,
                       env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
                            "ANSIBLE_BECOME": "False", "FAKE_LOG": str(LOG), **(env or {})})
    return p.returncode, p.stdout + p.stderr, LOG.read_text().split("\n")[:-1]


def state(text):
    if text is None:
        STATE.unlink(missing_ok=True)
    else:
        STATE.write_text(text)


PRE = [{"ansible.builtin.include_role": {"name": "hardening_preflight", "tasks_from": "access2fa"}}]
ON, OFF = "totp=yes\n", "totp=no\n"

print("-- preflight")
state(None)
rc, out, calls = play(PRE, {"hardening_rollback_enabled": False})
check("durum dosyasi yok: guvenlik agi kapali olsa da DURMAZ (davranis ayni)", rc == 0, out[-600:])
rc, out, calls = play(PRE, {"hardening_rollback_bin": str(TMP / "yok")})
check("betik de yok: gecer, betik cagrilmaz", rc == 0 and calls == [], out[-600:])
state(None)
rc, out, calls = play(PRE, {}, env={"FAKE_OLD": "1"})
check("eski betik (pending komutu yok) + 2FA yok: DURMAZ", rc == 0, out[-600:])
state(OFF)
rc, out, calls = play(PRE, {"hardening_rollback_enabled": False})
check("totp=no: guvenlik agi kapali olsa da gecer", rc == 0, out[-600:])
state(ON)
rc, out, calls = play(PRE, {"hardening_rollback_enabled": False})
check("2FA acik + guvenlik agi kapali: DURUR", rc != 0 and "hardening_rollback_enabled=false ile devam edilmez" in out, out[-600:])
rc, out, calls = play(PRE, {"hardening_rollback_enabled": False, "hardening_run_rollback_window": False})
check("2FA acik + ag kapali ama erisim degismiyor (pencere yok): gecer", rc == 0, out[-600:])
rc, out, calls = play(PRE, {})
check("2FA acik, bekleyen yok: gecer ve pending soruldu", rc == 0 and calls == ["pending"], f"{calls} {out[-400:]}")
rc, out, calls = play(PRE, {}, env={"FAKE_PENDING": "yes"})
check("onay bekleyen degisiklik: DURUR", rc != 0 and "onay bekleyen bir değişiklik var" in out, out[-600:])
rc, out, calls = play(PRE, {"hardening_run_rollback_window": False}, env={"FAKE_PENDING": "yes"})
check("bekleyen varken erisimi degistirmeyen kosu da DURUR (sayac yenilenmesin)", rc != 0, out[-400:])
state(None)
rc, out, calls = play(PRE, {}, env={"FAKE_PENDING": "yes"})
check("durum dosyasi silinmis (kapatma bekliyor): betik 'bekliyor' derse DURUR", rc != 0, out[-400:])
state(ON)
ARMED.write_text("1")
rc, out, calls = play(PRE, {}, env={"FAKE_PENDING_RC": "5"})
check("2FA acik + sayac kurulu, pending komutu basarisiz: bekliyor sayilir, DURUR", rc != 0, out[-400:])
rc, out, calls = play(PRE, {}, env={"FAKE_OLD": "1"})
check("2FA acik + eski betik + sayac kurulu: DURUR", rc != 0, out[-400:])
ARMED.unlink()
rc, out, calls = play(PRE, {}, env={"FAKE_OLD": "1"})
check("2FA acik + eski betik + sayac YOK: DURMAZ (betik arm'da guncellenir; reddetmek kilitlerdi)", rc == 0, out[-600:])
rc, out, calls = play(PRE, {"hardening_rollback_enabled": False}, check_mode=True, env={"FAKE_PENDING": "yes"})
check("--check (onizleme) hicbir zaman durdurulmaz", rc == 0, out[-600:])

print("-- port knocking: siradan apply")
KNOCK = "totp=yes\nknock=yes\n"
ACCESS = [*PRE, {"ansible.builtin.include_role": {"name": "hardening_preflight", "tasks_from": "access"}}]
DIS_AG = {"hardening_ssh_allow_from": ["10.0.0.0/8"], "ansible_python_interpreter": sys.executable}
for metin, gecer in ((KNOCK, True), ("totp=yes\nknock=no\n", False), (ON, False), (None, False)):
    state(metin)
    rc, out, _ = play(ACCESS, DIS_AG, env={"SSH_CONNECTION": "203.0.113.9 5555 10.9.9.9 22"})
    check(f"listede olmayan adres, durum {metin!r}: {'gecer' if gecer else 'DURUR'}", (rc == 0) == gecer and (gecer or "203.0.113.9" in out), out[-500:])
state(KNOCK)
rc, out, _ = play(ACCESS, {"hardening_ssh_allow_from": []}, env={"SSH_CONNECTION": "203.0.113.9 5555 10.9.9.9 22"})
check("knock acikken de bos allow_from reddedilir", rc != 0 and "boş veya tanımsız" in out, out[-500:])

# hardening_ufw'nin knock gorevleri, sahte ufw ile (rolun tamami apt ister)
UFWBIN = TMP / "ufwbin"
UFWBIN.mkdir()
(UFWBIN / "ufw").write_text('#!/bin/sh\n[ "$1 $2" = "show added" ] && { printf "%b" "$FAKE_ADDED"; exit 0; }\necho "ufw $*" >> "$FAKE_LOG"\n')
(UFWBIN / "ufw").chmod(0o755)
ufw_tasks = yaml.safe_load((ROOT / "roles/hardening_ufw/tasks/main.yml").read_text(encoding="utf-8"))
names = [t["name"] for t in ufw_tasks]
KN = ["Read ufw rules before keeping SSH open for the knock gate", "Keep SSH open in ufw while the knock gate restricts it"]
check("ufw: knock izni ufw etkinlesmeden ONCE yazilir", all(n in names for n in KN) and names.index(KN[1]) < names.index("Enable ufw"))
KN_TASKS = [t for t in ufw_tasks if t["name"] in KN]
for ad, acik, added, beklenen in [
        ("knock acik, izin yok", True, "ufw allow from 10.0.0.0/8 to any port 22 proto tcp\\n", ["ufw allow 22/tcp comment access2fa"]),
        ("knock acik, 2222 izni 22 sayilmaz", True, "ufw allow 2222/tcp\\n", ["ufw allow 22/tcp comment access2fa"]),
        ("knock acik, kart kurali zaten var", True, "ufw allow 22/tcp comment 'access2fa'\\n", []),
        ("knock acik, kullanicinin kendi kurali var", True, "ufw allow 22/tcp\\n", []),
        ("knock kapali", False, "", [])]:
    rc, out, calls = play(KN_TASKS, {"hardening_access2fa_knock_active": acik, "hardening_ufw_ssh_ports": ["22"]},
                          env={"FAKE_ADDED": added, "PATH": f"{UFWBIN}:{os.environ['PATH']}"})
    check(f"ufw, {ad}: {beklenen or 'yazilmaz'}", rc == 0 and calls == beklenen, f"{calls} {out[-500:]}")
state(None)

print("-- verify_access")


def banner_server():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(20)

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.sendall(b"SSH-2.0-sahte\r\n")
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    return s, s.getsockname()[1]


sock, port = banner_server()
closed = socket.socket()
closed.bind(("127.0.0.1", 0))
closed_port = closed.getsockname()[1]
closed.close()
VERIFY = [{"ansible.builtin.include_role": {"name": "hardening_verify_access"}}]
BASE = {"ansible_host": "127.0.0.1", "ansible_connection": "local"}

state(None)
rc, out, calls = play(VERIFY, {**BASE, "ansible_port": port, "hardening_ssh_kbdinteractive": True})
check("2FA yok: eski davranis (banner dogrulamasi + disarm), changed CAGRILMAZ", rc == 0 and "disarm" in calls and "changed" not in calls and "Verify a NEW TCP" in out, f"{calls} {out[-500:]}")
state(ON)
rc, out, calls = play(VERIFY, {**BASE, "ansible_port": closed_port, "hardening_ssh_kbdinteractive": True})
check("2FA acik: banner denenmez (port kapali olsa da basarili)", rc == 0 and "restore" not in calls, f"{calls} {out[-500:]}")
rc, out, calls = play(VERIFY, {**BASE, "ansible_port": closed_port})
check("2FA acik: yeni ssh baglantisi denenmez; degismediyse disarm", rc == 0 and calls[-2:] == ["changed", "disarm"], f"{calls} {out[-500:]}")
rc, out, calls = play(VERIFY, BASE, env={"FAKE_CHANGED": "fark: /etc/ufw/user.rules\\nchanged=yes"})
check("2FA acik + degisti: disarm EDILMEZ, kosu basarili", rc == 0 and "changed" in calls and "disarm" not in calls and "restore" not in calls, f"{calls} {out[-500:]}")
check("  uyari: fark ve sayac soylenir", "/etc/ufw/user.rules" in out and "Geri alma sayacı ÇALIŞIYOR" in out, out[-600:])
rc, out, calls = play(VERIFY, BASE, env={"FAKE_CHANGED": "changed=unknown"})
check("2FA acik + bilinmiyor: disarm EDILMEZ", rc == 0 and "disarm" not in calls and "Geri alma sayacı ÇALIŞIYOR" in out, f"{calls}")
rc, out, calls = play(VERIFY, {**BASE, "hardening_verify_access_tcp_ports": [closed_port]})
check("2FA acik + ek port basarisiz: restore, disarm yok, durur", rc != 0 and "restore" in calls and "disarm" not in calls, f"{calls} {out[-500:]}")
rc, out, calls = play(VERIFY, {**BASE, "hardening_rollback_enabled": False, "hardening_verify_access_tcp_ports": [closed_port]})
check("2FA acik + ag kapali + hata: eski sil/kapat yolu CALISMAZ", rc != 0 and "ÇALIŞTIRILMADI" in out and "eski davranış: sshd" not in out, out[-900:])
sock.close()

print("-- playbook baglantisi")
pb = yaml.safe_load((ROOT / "playbooks/harden.yml").read_text(encoding="utf-8"))[0]
pre = pb["pre_tasks"]
idx = next((i for i, t in enumerate(pre) if (t.get("ansible.builtin.include_role") or {}).get("tasks_from") == "access2fa"), -1)
first = next(i for i, t in enumerate(pre) if (t.get("ansible.builtin.include_role") or {}).get("name") == "hardening_preflight")
check("harden.yml: 2FA korumalari pre_tasks'ta, preflight'tan sonra", idx > first >= 0)
t = pre[idx] if idx >= 0 else {}
check("  her etiketle calisir (always)", "always" in t.get("tags", []) and "always" in str(t.get("ansible.builtin.include_role", {}).get("apply")))
v = yaml.safe_load((ROOT / "roles/hardening_verify_access/tasks/main.yml").read_text(encoding="utf-8"))[0]
destructive = [t for t in v["rescue"] if str(t.get("name", "")).startswith("ROLLBACK (eski davranış)")]
check("eski geri alma yolunun UC gorevi de 2FA acikken atlanir",
      len(destructive) == 3 and all("not (hardening_access2fa_active | default(false) | bool)" in t["when"] for t in destructive))

print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
