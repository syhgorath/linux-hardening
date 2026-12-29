#!/usr/bin/env python3
"""Sunucu logları özeti: files/topla.py (sahte journalctl/systemctl) ve hardening_logs rolünün yazdığı dosya."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

SCRIPT = ROOT / "roles/hardening_logs/files/topla.py"
spec = importlib.util.spec_from_file_location("topla", SCRIPT)
topla = importlib.util.module_from_spec(spec)
spec.loader.exec_module(topla)
NOW = int(time.time())
FP = "SHA256:abcDEF0123456789"


def e(ago, ident, msg, pid="1", unit=""):
    return {"__REALTIME_TIMESTAMP": str((NOW - ago) * 1000000), "SYSLOG_IDENTIFIER": ident, "MESSAGE": msg, "_PID": pid, "_SYSTEMD_UNIT": unit}


AUTH = [  # en yeniden eskiye
    e(10, "sshd-session", f"Accepted publickey for ali from 192.0.2.10 port 5000 ssh2: ED25519 {FP}", "10"),
    e(20, "sshd", f"Accepted publickey for ali from 192.0.2.10 port 5001 ssh2: ED25519 {FP}", "11"),
    e(21, "sshd", "Connection closed by authenticating user ali 192.0.2.10 port 5001 [preauth]", "11"),
    e(30, "sshd", "Connection closed by invalid user admin 198.51.100.7 port 41 [preauth]", "12"),
    e(31, "sshd", "Invalid user admin from 198.51.100.7 port 41", "12"),
    e(32, "sshd", "Failed password for invalid user admin from 198.51.100.7 port 41 ssh2", "12"),
    e(33, "sshd", "Invalid user Gizli!Parola 9 from 198.51.100.7 port 42", "13"),
    e(34, "sshd", "Connection closed by authenticating user root 198.51.100.7 port 43 [preauth]", "14"),
    e(35, "sshd", "Failed password for root from 203.0.113.9 port 44 ssh2", "15"),
    e(36, "sshd", "Connection closed by authenticating user root 203.0.113.9 port 44 [preauth]", "15"),
    e(40, "sudo", "     ali : TTY=pts/0 ; PWD=/home/ali ; USER=root ; COMMAND=/usr/bin/mysql -pCOKGIZLI db"),
    e(41, "sudo", "     ali :  PWD=/home/ali ; USER=root ; COMMAND=/usr/bin/mysql -pBASKA"),
    e(42, "sudo", "     ali : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c 'echo BECOME-SUCCESS-abc ; /usr/bin/python3'"),
    e(43, "sudo", "     veli : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"),
    e(44, "sudo", "     veli : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"),
    e(50, "useradd", "new user: name=veli, UID=1001, GID=1001, home=/home/veli, shell=/bin/sh, from=/dev/pts/1"),
    e(51, "passwd", "pam_unix(passwd:chauthtok): password changed for veli"),
]
KERNEL = [
    e(60, "kernel", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=203.0.113.5 DST=192.0.2.1 LEN=40 TTL=1 PROTO=TCP SPT=1 DPT=23 WINDOW=1"),
    e(61, "kernel", "[UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=203.0.113.5 DST=192.0.2.1 LEN=40 TTL=1 PROTO=UDP SPT=1 DPT=53 LEN=1"),
    e(62, "kernel", "usb 1-1: new device"),
]
ERRORS = [
    e(70, "nginx", "worker 12 exited\ton\x1b[31m signal 9", unit="nginx.service"),
    e(71, "nginx", "worker 13 exited\ton\x1b[31m signal 9", unit="nginx.service"),
    e(72, "sshd", "error: kex_exchange_identification: banner line", unit="ssh.service"),
    e(73, "app", list("bayt ç".encode())),
]


def bin_dir(base):
    d = Path(base) / "bin"
    d.mkdir()
    for name, rows in (("auth", AUTH), ("kernel", KERNEL), ("errors", ERRORS)):
        (d / name).write_text("".join(json.dumps(r) + "\n" for r in rows) + "bozuk satır\n", encoding="utf-8")
    (d / "journalctl").write_text(f'''#!/bin/sh
echo "$*" >> "{d}/calls"
case "$*" in *_TRANSPORT=kernel*) cat "{d}/kernel";; *"-p 3"*) cat "{d}/errors";; *SYSLOG_IDENTIFIER=sshd*) cat "{d}/auth";;
  *) echo '{{"__REALTIME_TIMESTAMP":"1700000000000000"}}';; esac
''', encoding="utf-8")
    (d / "systemctl").write_text("#!/bin/sh\necho 'backup.service loaded failed failed Gece yedeği'\n", encoding="utf-8")
    for n in ("journalctl", "systemctl"):
        (d / n).chmod(0o755)
    return d


with tempfile.TemporaryDirectory() as tmp:
    b = bin_dir(tmp)
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}"}
    r = subprocess.run([sys.executable, "-I", "-", "7"], input=SCRIPT.read_text(encoding="utf-8"), capture_output=True, text=True, env=env)
    check("betik calisti", (0, ""), (r.returncode, r.stderr))
    lines = [x.split("\t") for x in r.stdout.splitlines()]
    check("baslik", list(topla.COLS), lines[0])
    check("her satir 7 alan", {7}, {len(x) for x in lines})
    rows = [dict(zip(topla.COLS, x)) for x in lines[1:]]

    def of(kind):
        return [(x["ozne"], x["kaynak"], x["sayi"], x["ayrinti"]) for x in rows if x["tur"] == kind]
    check("giris toplanir, parmak izi kalir", [("ali", "192.0.2.10", "2", f"publickey ED25519 {FP}")], of("giris"))
    check("ilk/son zaman", (str(NOW - 10), str(NOW - 20)), next((x["son"], x["ilk"]) for x in rows if x["tur"] == "giris"))
    check("red: adres basina; cift sayilmaz, ada benzemeyen deger yazilmaz", [("admin, ?, root", "198.51.100.7", "3", ""), ("root", "203.0.113.9", "1", "")], of("red"))
    check("sudo: arguman alinmaz, ansible ayri", [("ali", "", "2", "/usr/bin/mysql"), ("ali", "", "1", "ansible")], of("sudo"))
    check("sudo red", [("veli", "", "1", "wrong password"), ("veli", "", "1", "user NOT in sudoers")], of("sudo_red"))
    check("hesap", [("useradd", "", "1", "new user: name=veli"), ("passwd", "", "1", "password changed for veli")], of("hesap"))
    check("duvar", [("23/tcp, 53/udp", "203.0.113.5", "2", "")], of("duvar"))
    check("hata: benzerleri tek satir, denetim karakteri yok, sshd haric", [("nginx", "", "2", "worker 12 exited on [31m signal 9"), ("app", "", "1", "bayt ç")], of("hata"))
    check("birim", [("backup.service", "", "1", "Gece yedeği")], of("birim"))
    meta = {x["ozne"]: x["ayrinti"] for x in rows if x["tur"] == "meta"}
    check("meta", ("7", "1700000000", "0"), (meta["gun"], meta["eski"], meta["kesildi"]))
    for secret in ("COKGIZLI", "BASKA", "Gizli!Parola", "\x1b"):
        check(f"cikti {secret!r} icermez", False, secret in r.stdout)
    calls = (b / "calls").read_text(encoding="utf-8")
    check("journalctl yalniz okur", False, any(x in calls for x in ("--vacuum", "--rotate", "--flush", "--sync")))
    for bad in ([], ["0"], ["91"], ["-1"], ["7;id"], ["7", "8"]):
        check(f"gecersiz gun {bad}", False, subprocess.run([sys.executable, "-I", str(SCRIPT), *bad], capture_output=True, env=env).returncode == 0)

    # fail2ban.log: döndürülmüş ve sıkıştırılmış dosyalar; son olay belirler
    log = Path(tmp) / "fail2ban.log"

    def line(ago, text):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(NOW - ago)) + ",123 fail2ban.actions [1]: NOTICE  " + text + "\n"
    log.write_text(line(50, "[sshd] Unban 203.0.113.9") + line(40, "[web] Ban 2001:db8::1") + line(99999999, "[sshd] Ban 192.0.2.99") + line(30, "[sshd] Found 192.0.2.98"), encoding="utf-8")
    import gzip
    with gzip.open(f"{log}.2.gz", "wt", encoding="utf-8") as f:
        f.write(line(80, "[sshd] Ban 203.0.113.9") + line(70, "[sshd] Ban kotu;deger"))
    t = topla.Table()
    for when, text in topla.fail2ban_files(NOW - 86400, str(log) + "*"):
        t.ban(when, text)
    check("engel", [("web", "2001:db8::1", 1, "active"), ("sshd", "203.0.113.9", 1, "ended")], [(x[4], x[5], x[3], x[6]) for x in t.finish()[0]])

    # tür başına sınır: en çok deneyenler kalır
    t = topla.Table()
    for i in range(300):
        for _ in range(2 if i == 299 else 1):
            t.add("red", str(i), NOW - i, "x", f"192.0.2.{i % 250}")
    out, cut = t.finish()
    check("sinir", (200, 100, 2), (len(out), cut, out[0][3]))
    topla.MAX_LINES = 2
    old = os.environ["PATH"]
    os.environ["PATH"] = env["PATH"]
    check("satir siniri bildirilir", [None], [x for x in topla.journal(0, "SYSLOG_IDENTIFIER=sshd") if x is None])
    os.environ["PATH"] = old

    # rol: dosya yalnız kontrolcüde, 0600; sonuç satırı
    out_dir = Path(tmp) / "out"
    p = Path(tmp) / "p.yml"
    p.write_text("- hosts: localhost\n  connection: local\n  gather_facts: false\n  become: false\n  tasks:\n    - ansible.builtin.include_role: {name: hardening_logs}\n", encoding="utf-8")

    def play(*extra):
        return subprocess.run(["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(p), "-e", f"hardening_scan_dir={out_dir}", *extra], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, env={**env, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "ANSIBLE_ROLES_PATH": str(ROOT / "roles")})
    r = play()
    if r.returncode:
        print(r.stdout + r.stderr)
    f = out_dir / "localhost" / "sunucu-loglari.tsv"
    check("rol: basarili ve degisiklik yok", (0, True), (r.returncode, "changed=0" in r.stdout))
    check("rol: dosya 0600, klasor 0700", (0o600, 0o700), (stat.S_IMODE(f.stat().st_mode), stat.S_IMODE(f.parent.stat().st_mode)))
    check("rol: icerik", ["\t".join(topla.COLS), len(lines)], [f.read_text(encoding="utf-8").splitlines()[0], len(f.read_text(encoding="utf-8").splitlines())])
    check("rol: sonuc satiri", True, "SSHPOCKET_RESULT linux-hardening.logs giris=2 red=4 engel=0 hata=3 birim=1 gun=7" in r.stdout)
    check("rol: log icerigi ekrana basilmaz", False, "192.0.2.10" in r.stdout)
    for bad in ("0", "91", "7 --rotate"):
        check(f"rol: gun={bad} durur", False, play("-e", json.dumps({"hardening_logs_days": bad})).returncode == 0)

print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
