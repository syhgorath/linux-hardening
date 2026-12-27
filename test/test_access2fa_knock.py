#!/usr/bin/env python3
"""Port knocking, dilim 2.3: kapı, knockd ayarı, önizleme, "zaten yerinde", onay kanıtı ve kapatma.

Sunucu betiği sahte komutlarla, playbook'lar gerçek Ansible + sahte dosya ağacıyla koşar. Kapıyı gerçekten açan yol systemd ve nft ister:
burada yalnız görev SIRASI ve kuralların biçimi denetlenir (gerçek VM denemesi: docs/design/2fa-knock.md §10.2). Hiçbir çıktıda dizi geçmemeli.
"""
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import jinja2

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles/hardening_access2fa"
ME = getpass.getuser()
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402

TMP = Path(tempfile.mkdtemp())
FS, BIN = TMP / "fs", TMP / "bin"
ETC, UNITS = FS / "etc/linux-hardening", FS / "etc/systemd/system"
SEQ = "41873,52964,63751"
CON = "10.0.0.9 5000 192.0.2.5 22"
outputs = []   # dizi hiçbirinde geçmemeli


def write(f, text, mode=0o644):
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    f.chmod(mode)
    return f


def fake(name, body):
    write(BIN / name, "#!/bin/sh\n" + body + "\n", 0o755)


def rule(chain, *expr):
    return {"rule": {"chain": chain, "expr": list(expr)}}


def match(kind, left, right):
    return {"match": {"op": "==", "left": {kind: left}, "right": right}}


def gate(dport=22, extra=(), elem=None, saddr="@knocked", last=None, field="dport", after=()):
    """`nft -j list table` çıktısı (gerçek VM çıktısının biçimi)."""
    objs = [{"metainfo": {}}, {"table": {"name": "access2fa"}}, {"chain": {"name": "input", "hook": "input"}}, {"chain": {"name": "gate"}},
            {"set": {"name": "knocked", **({"elem": elem} if elem else {})}},
            rule("input", match("payload", {"protocol": "tcp", "field": field}, dport), {"match": {"op": "==", "left": {}, "right": "syn"}}, {"jump": {"target": "gate"}}),
            rule("gate", match("meta", {"key": "iif"}, "lo"), {"accept": None}),
            rule("gate", match("payload", {"protocol": "ip", "field": "saddr"}, saddr), {"accept": None}), *extra,
            rule("gate", *(last or [{"counter": {"packets": 0}}, {"drop": None}])), *after]
    return json.dumps({"nftables": objs})


def nft(out, rc=0):
    write(TMP / "nft.json", out)
    fake("nft", f'cat "{TMP}/nft.json"; exit {rc}')


def systemctl(nftables="disabled", pids=("77", "77"), enabled="enabled", active="active", listen="Listen=[::]:22 (Stream)"):
    (TMP / "n").unlink(missing_ok=True)
    fake("systemctl", f'''case "$*" in
  *"is-enabled nftables"*) echo {nftables} ;; *"is-active nftables"*) [ {nftables} = enabled ] && echo active || echo inactive ;;
  *ssh.socket*) echo "{listen}" ;; *is-enabled*) echo {enabled} ;; *is-active*) echo {active} ;;
  *MainPID*) if [ -e "{TMP}/n" ]; then echo "{pids[1]}"; else : > "{TMP}/n"; echo "{pids[0]}"; fi ;; esac''')


def sequence(ports=SEQ, proto="tcp", delay="300", mode=0o600):
    write(ETC / "knock.seq", f"KNOCK_PORTS={ports}\nKNOCK_PROTO={proto}\nKNOCK_DELAY_MS={delay}\n", mode)


def healthy():
    for d in (FS, BIN):
        shutil.rmtree(d, ignore_errors=True)
    sequence()
    write(TMP / "nftables.conf", "flush ruleset\n")
    fake("sshd", "echo 'port 22'; echo 'usepam yes'; echo 'permitrootlogin no'; echo 'authorizedkeyscommand none'")
    fake("ip", """echo '[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},{"ifname":"ens3","addr_info":[{"local":"192.0.2.5"}]},{"ifname":"wg0","addr_info":[{"local":"10.8.0.1"}]}]'""")
    fake("ufw", "echo 'Status: inactive'")
    systemctl()
    nft(gate())


def tool(*args):
    p = subprocess.run([sys.executable, "-I", str(ROLE / "files/access2fa_knock.py"), *args], capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{BIN}:{os.environ['PATH']}"})
    outputs.append(p.stdout + p.stderr)
    return p.returncode, p.stdout.strip(), p.stderr


def report(con=CON, iface=""):
    rc, out, err = tool("check", "--etc", str(ETC), "--connection", con, "--interface", iface, "--nftables-conf", str(TMP / "nftables.conf"))
    return json.loads(out) if rc == 0 else {"problems": [err], "warnings": [], "ports": [], "interface": ""}


print("-- check")
healthy()
r = report()
check("saglikli: engel yok, arayuz ve port bulunur", r == {"problems": [], "warnings": [], "ports": [22], "interface": "ens3"}, str(r))
fake("sshd", "echo 'port 22'; echo 'listenaddress 0.0.0.0:2022'; echo 'listenaddress [::]:2022'")
systemctl(listen="Listen=[::]:2222 (Stream)")
check("soketin ve ListenAddress'in portlari da kapsanir", report()["ports"] == [22, 2022, 2222], str(report()))


def blocked(label, needle, mutate=lambda: None, **kw):
    healthy()
    mutate()
    r = report(**kw)
    check(f"{label}: engel", any(needle in p for p in r["problems"]), str(r))


blocked("dizi yok", "dizisi sunucuda yok", lambda: (ETC / "knock.seq").unlink())
blocked("dizi baskalarina acik", "yalnız root'a açık", lambda: sequence(mode=0o640))
for bad in ({"ports": "1000,2000"}, {"ports": "1000,2000,2000"}, {"ports": "1000,2000,70000"}, {"ports": "1000,2000,3000x"}, {"proto": "icmp"}, {"delay": "-1"}):
    blocked(f"dizi gecersiz {bad}", "dosyası geçersiz", lambda bad=bad: sequence(**bad))
blocked("dizide SSH portu", "dizisinde SSH portu", lambda: sequence("22,2000,3000"))
blocked("sshd -T okunamiyor", "SSH portu okunamadı", lambda: fake("sshd", "exit 1"))
blocked("IPv6 istemci", "IPv6", con="2001:db8::9 5000 2001:db8::1 22")
blocked("SSH_CONNECTION yok", "okunamadı (SSH_CONNECTION)", con="")
blocked("adres arayuzde yok", "hiçbir arayüzde bulunamadı", con="10.0.0.9 5000 198.51.100.7 22")
blocked("loopback", "loopback", con="127.0.0.1 5000 127.0.0.1 22")
blocked("yazilan arayuz yok", "bu adla IPv4", iface="eth9")
blocked("nftables.service + flush ruleset", "flush ruleset", lambda: systemctl(nftables="enabled"))
blocked("flush ruleset include icinde", "flush ruleset", lambda: (systemctl(nftables="enabled"), write(TMP / "nftables.conf", 'include "alt/*.nft"\n'),
                                                                write(TMP / "alt/a.nft", "flush ruleset\n")))
blocked("nftables ayari okunamiyor", "flush ruleset", lambda: (systemctl(nftables="enabled"), (TMP / "nftables.conf").unlink()))
healthy()
systemctl(nftables="enabled")
write(TMP / "nftables.conf", "# flush ruleset\ntable inet x {}\n")
r = report()
check("nftables.service acik ama flush yok: yalniz uyari", r["problems"] == [] and "nftables.service açık" in str(r["warnings"]), str(r))
healthy()
fake("ufw", "echo 'Status: active'")
r = report()
check("ufw etkin: vuruslarin gunluge dustugunu soyler, durdurmaz", r["problems"] == [] and "ufw.log" in str(r["warnings"]), str(r))
healthy()
r = report(iface="wg0")
check("baska arayuz: uyarir, durdurmaz", r["problems"] == [] and r["interface"] == "wg0" and "onaylanamaz" in str(r["warnings"]), str(r))
healthy()
fake("ip", "echo KANARYA-bozuk")
rc, out, err = tool("check", "--etc", str(ETC), "--connection", CON)
check("beklenmeyen hata: yalniz turu yazilir, iz yok", rc != 0 and "JSONDecodeError" in err and "KANARYA" not in err and "Traceback" not in err, err)

print("-- conf")


def conf(*more, iface="ens3", secs="30"):
    return tool("conf", "--etc", str(ETC), "--interface", iface, "--open-seconds", secs, *more)


CONF = ETC / "access2fa-knockd.conf"
healthy()
check("--compare: yokken changed, yazmaz", conf("--compare")[:2] == (0, "changed") and not CONF.exists())
os.umask(0)
check("yazar: changed, 0600", conf()[:2] == (0, "changed") and oct(CONF.stat().st_mode & 0o777) == "0o600")
os.umask(0o022)
text = CONF.read_text()
check("dizi, protokol, arayuz, bekleme", all(s in text for s in ("sequence = 41873:tcp,52964:tcp,63751:tcp\n", "Interface = ens3\n", "seq_timeout = 13\n", "tcpflags = syn\n")), text)
E1 = "element inet access2fa knocked { %IP%"
check("sure her vurusta bastan baslar (ekle-sil-ekle), kural eklemez", f'start_command = /usr/sbin/nft "add {E1} timeout 30s }}; delete {E1} }}; add {E1} timeout 30s }}"\n' in text, text)
check("ikinci kosu: same", conf()[:2] == (0, "same") and conf("--compare")[1] == "same")
check("sure degisince --compare changed der", conf("--compare", secs="60")[1] == "changed" and CONF.read_text() == text)
CONF.chmod(0o644)
check("izin gevsemisse duzeltir", conf()[1] == "changed" and oct(CONF.stat().st_mode & 0o777) == "0o600")
sequence("1000,2000,3000,4000", "udp", "2000")
conf()
check("udp ve uzun gecikme: tcpflags yok, bekleme uzar", "sequence = 1000:udp,2000:udp" in CONF.read_text() and "tcpflags" not in CONF.read_text() and "seq_timeout = 20\n" in CONF.read_text(), CONF.read_text())
check("yan dosya kalmaz", sorted(p.name for p in ETC.iterdir()) == ["access2fa-knockd.conf", "knock.seq"])
check("gecersiz arayuz adi reddedilir", conf(iface="a b")[0] != 0)

print("-- live")


def live(ports="22"):
    rc, out, err = tool("live", "--settle", "0", "--ports", ports)
    return json.loads(out) if rc == 0 else {"ok": False, "reason": err}


healthy()
check("saglikli kapi: ok", live() == {"ok": True, "reason": ""}, str(live()))
check("port verilmezse sshd'den okunur", live("")["ok"])
nft(gate(dport={"set": [22, 2222]}))
check("birden cok port", live("2222,22")["ok"] and not live("22")["ok"])
nft(gate(elem=[{"elem": {"val": "10.0.0.9", "timeout": 30, "expires": 12}}]))
check("sureli adres sorun degil", live()["ok"])
OPEN = rule("gate", match("payload", {"protocol": "ip", "field": "saddr"}, "10.0.0.0/8"), {"accept": None})
for label, table, needle in (("kapi yok", None, "yüklü değil"), ("baska port", gate(dport=2222), "SSH portlarıyla"), ("ek izin kurali", gate(extra=[OPEN]), "başka bir kural"), ("sona eklenen kural", gate(after=[OPEN]), "başka bir kural"),
                             ("kaynak porta bakan kural", gate(field="sport"), "SSH portlarıyla"),
                             ("suresiz adres", gate(elem=["10.0.0.9"]), "süresiz"), ("baska kume", gate(saddr="@herkes"), "başka bir kural"),
                             ("son kural kabul", gate(last=[{"counter": {}}, {"accept": None}]), "başka bir kural"),
                             ("son kural kosullu", gate(last=[match("meta", {"key": "iif"}, "x"), {"drop": None}]), "başka bir kural")):
    healthy()
    nft(table or "", 0 if table else 1)
    check(f"{label}: ok degil", not live()["ok"] and needle in live()["reason"], str(live()))
for label, kw, needle in (("knockd cokup yeniden basliyor", {"pids": ("77", "78")}, "ayakta kalmıyor"), ("knockd hic yok", {"pids": ("0", "0")}, "ayakta kalmıyor"),
                          ("acilista etkin degil", {"enabled": "disabled"}, "açılışta"), ("kapi birimi calismiyor", {"active": "failed"}, "çalışmıyor")):
    healthy()
    systemctl(**kw)
    r = live()
    check(f"{label}: ok degil", not r["ok"] and needle in r["reason"], str(r))

print("-- onay kaniti")
PROC, MARK = TMP / "proc", TMP / "mark"
write(PROC / "sys/kernel/random/boot_id", "B\n")
write(PROC / "900/stat", "900 (sshd-session) S 1 " + "0 " * 17 + "5000\n")
write(MARK, json.dumps({"boot_id": "B", "ticks": 100, "mono_us": 5000}))


def verify(*more, msg="10.0.0.9: ssh: OPEN SESAME", at=6000):
    entry = json.dumps({"MESSAGE": msg, "__MONOTONIC_TIMESTAMP": str(at)})
    write(TMP / "j", entry + "\n")
    fake("journalctl", f'case "$*" in *_PID=900*) echo "Accepted keyboard-interactive/pam for {ME} from 10.0.0.9 port 5 ssh2" ;; *access2fa-knockd*) cat "{TMP}/j" ;; esac')
    p = subprocess.run([sys.executable, "-I", str(ROLE / "files/access2fa_confirm.py"), "--verify", "--path", str(MARK), "--user", ME, "--proc", str(PROC), "--pid", "900", *more],
                       capture_output=True, text=True, env={**os.environ, "PATH": f"{BIN}:{os.environ['PATH']}"})
    return json.loads(p.stdout)


check("vurus kaydi var: kabul", verify("--knock")["ok"], str(verify("--knock")))
for label, kw in (("baska adres", {"msg": "10.0.0.90: ssh: OPEN SESAME"}), ("yarim dizi", {"msg": "10.0.0.9: ssh: Stage 2"}), ("isaretten once", {"at": 4000})):
    r = verify("--knock", **kw)
    check(f"{label}: RET", not r["ok"] and "vuruş gelmemiş" in r["reason"], str(r))
check("knock kapaliyken vurus aranmaz", verify(msg="yok")["ok"])

print("-- kapi kurallari ve sira")
FILES = {"access2fa-gate.nft.j2": ETC / "access2fa-gate.nft", "access2fa-gate.service.j2": UNITS / "access2fa-gate.service", "access2fa-knockd.service.j2": UNITS / "access2fa-knockd.service",
         "access2fa-ssh-unit.conf.j2": UNITS / "ssh.service.d/access2fa.conf"}
(TMP / "r").mkdir()
for src in FILES:
    text = (ROLE / "templates" / src).read_text(encoding="utf-8")
    (TMP / "r" / src).write_text(jinja2.Environment(keep_trailing_newline=True).from_string(text).render(hardening_access2fa_ssh_ports=[22]))
rules = (TMP / "r/access2fa-gate.nft.j2").read_text()
body = [ln.strip() for ln in rules.splitlines() if ln.strip() and not ln.startswith("#")]
check("tablo tek islemde yenilenir (once var et, sonra sil)", body[:3] == ["table inet access2fa", "delete table inet access2fa", "table inet access2fa {"], str(body[:3]))
check("yalniz baglanti acan paket suzulur", "tcp dport { 22 } tcp flags & (fin | syn | rst | ack) == syn jump gate" in rules, rules)
check("kabul yalniz lo ve sureli kume, sonra dusurme", body[-5:-2] == ['iif "lo" accept', "ip saddr @knocked accept", "counter drop"], str(body[-5:]))
unit = (TMP / "r/access2fa-gate.service.j2").read_text()
check("kapi birimi sshd'den once, ExecStop yok", "Before=ssh.socket ssh.service" in unit and "DefaultDependencies=no" in unit and "ExecStop" not in unit, unit)
drop = (TMP / "r/access2fa-ssh-unit.conf.j2").read_text()
check("sshd kapisiz baslamaz (Requires + After)", "Requires=access2fa-gate.service" in drop and "After=access2fa-gate.service" in drop, drop)
knockd = (TMP / "r/access2fa-knockd.service.j2").read_text()
check("dinleyici cokerse geri gelir", "Restart=always" in knockd and "StartLimitIntervalSec=0" in knockd, knockd)
names = [t["name"] for t in lib.load("roles/hardening_access2fa/tasks/knock_apply.yml")]
order = ["Write the gate and its services", "Check the gate rules before loading them", "Start the gate", "Load the current gate rules", "Start the listener",
         "Check that the gate and the listener really work", "Keep SSH open in ufw while the knock gate restricts it", "Keep sshd from starting without the gate"]
check("sira: denetle, kapi, dinleyici, calisiyor mu, ufw, sshd birim ekleri", [n for n in names if n in order] == order, str(names))
block = next(t for t in lib.load("roles/hardening_access2fa/tasks/apply.yml") if "block" in t)
inner = [t["name"] for t in block["block"]]
check("kapi sayac kurulduktan sonra, isaretten once", inner[0] == "Arm the rollback safety net" and inner.index("Set up the knock gate") + 1 == inner.index("Mark the moment the settings took effect"), str(inner))
mods = [str(t.get("ansible.builtin.systemd", {})) for t in lib.load("roles/hardening_access2fa/tasks/knock_apply.yml")]
check("kapi birimi asla yeniden baslatilmaz (sshd'yi durdururdu)", not any("access2fa-gate" in m and "restarted" in m for m in mods))

if sys.argv[1:] == ["hizli"]:   # yalniz playbook'suz bolum (gelistirirken)
    sys.exit(1 if lib.fails else 0)

print("-- playbook'lar")
STATE, REC = ETC / "access2fa.state", TMP / "recovery"
CALLS = TMP / "calls"
ARM = "TASK [hardening_rollback : "


def server(state="totp=yes\n", pending="no"):
    healthy()
    CALLS.write_text("")
    REC.unlink(missing_ok=True)
    write(FS / "etc/os-release", 'ID=ubuntu\nVERSION_ID="26.04"\n')
    write(FS / "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    write(FS / "etc/pam.d/sshd", "auth required pam_google_authenticator.so # access2fa\n")
    write(FS / "etc/ssh/sshd_config.d/00-access-2fa.conf", (ROLE / "templates/access2fa.conf.j2").read_text())
    write(FS / "home/me/.ssh/authorized_keys", "ssh-ed25519 AAAA test\n")
    write(FS / "home/me/.google_authenticator", "SIR\n")
    write(STATE, state)
    fake("getent", f'echo "{ME}:x:1000:1000::/home/me:/bin/bash"')
    fake("passwd", f'echo "{ME} P 2026-01-01 0 99999 7 -1"')
    fake("timedatectl", "echo yes")
    fake("dpkg-query", 'for p; do :; done; echo "$p" >> "%s"; echo "install ok installed"' % CALLS)
    fake("hardening-rollback", f'echo "rollback $*" >> "{CALLS}"; [ "$1" = pending ] && echo "pending={pending}"; exit 0')


def play(name, extra=None, con=CON):
    args = {"ansible_become": False, "hardening_access2fa_root": str(FS), "hardening_access2fa_state_path": str(STATE), "hardening_access2fa_pam_path": str(FS / "etc/pam.d/sshd"),
            "hardening_access2fa_dropin_path": str(FS / "etc/ssh/sshd_config.d/00-access-2fa.conf"), "hardening_access2fa_recovery_path": str(REC), "hardening_access2fa_mark_path": str(MARK),
            "hardening_access2fa_unit_dir": str(UNITS), "hardening_access2fa_nftables_conf": str(TMP / "nftables.conf"), "hardening_rollback_bin": str(BIN / "hardening-rollback"),
            "hardening_rollback_armed_path": str(TMP / "armed"), "hardening_access2fa_totp": True, "hardening_access2fa_knock": True, **(extra or {})}
    p = subprocess.run(["ansible-playbook", "-vvv", "--diff", "-i", str(ROOT / "test/inventory-local.yml"), str(ROOT / f"playbooks/access2fa-{name}.yml"), "-e", json.dumps(args)],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL,
                       env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg"), "PATH": f"{BIN}:{os.environ['PATH']}", "SSH_CONNECTION": con,
                            "HA_ROOT": str(FS), "HA_SSHD": str(BIN / "sshd"), "HA_SYSTEMCTL": "true", "HA_NFT": "false", "HA_ROLLBACK": str(BIN / "hardening-rollback")})
    outputs.append(p.stdout + p.stderr)
    return p.returncode, p.stdout + p.stderr


server()
rc, out = play("preview")
check("onizleme: onayli 2FA + dizi ile gecer, ne degisecegini yazar", rc == 0 and "ready=yes problems=0" in out and "ens3 arayüzünde" in out and "off knock" in out, out[-900:])
check("onizleme: knockd ve nftables paketleri de denetlenir", {"knockd", "nftables"} <= set(CALLS.read_text().split()), CALLS.read_text())
for label, kw, needle in (("2FA kurulmamis", {"state": "totp=no\n"}, "ONAYLANMIŞ"), ("2FA onay bekliyor", {"pending": "yes"}, "ONAYLANMIŞ")):
    server(**kw)
    rc, out = play("preview")
    check(f"onizleme: {label}: DURUR", rc != 0 and needle in out and "ready=no" in out, out[-900:])
server()
rc, out = play("preview", con="2001:db8::9 1 2001:db8::1 22")
check("onizleme: IPv6 istemci: DURUR", rc != 0 and "IPv6" in out, out[-900:])
rc, out = play("preview", {"hardening_access2fa_knock": False}, con="2001:db8::9 1 2001:db8::1 22")
check("onizleme: knock istenmiyorsa knock denetimi yok", rc == 0 and "ready=yes" in out, out[-900:])
for bad in (5, 900):
    rc, out = play("apply", {"hardening_access2fa_knock_open_seconds": bad})
    check(f"apply: acik kalma suresi {bad} ile DURUR, dokunmaz", rc != 0 and "10-300" in out and not REC.exists(), out[-500:])


def installed():
    server("totp=yes\nknock=yes\n")
    for src, dest in FILES.items():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(TMP / "r" / src, dest)
    conf()


def both_dropins():
    installed()
    (UNITS / "ssh.socket.d").mkdir()
    shutil.copy(UNITS / "ssh.service.d/access2fa.conf", UNITS / "ssh.socket.d/access2fa.conf")


both_dropins()
rc, out = play("apply")
check("apply: her sey yerindeyse sayac kurmaz, pending=no", rc == 0 and "access2fa_apply totp=yes knock=yes pending=no" in out and ARM not in out, out[-900:])
# Sayac kurma rolu bu makinede (systemd yok) hata verir: kosu orada durur, yani "yerinde degil" karari kanitlanir ve erisim dosyalarina dokunulmaz
for label, mutate in (("soket birim eki yok", lambda: (UNITS / "ssh.socket.d/access2fa.conf").unlink()), ("kapi dosyasi degismis", lambda: write(FILES["access2fa-gate.nft.j2"], "table inet access2fa {}\n")),
                      ("yeni dizi yazilmis", lambda: sequence("1000,2000,3000")), ("kapi yuklu degil", lambda: nft("", 1)), ("durum knock=no", lambda: write(STATE, "totp=yes\nknock=no\n"))):
    both_dropins()
    mutate()
    before = {p: p.read_bytes() for p in FS.rglob("*") if p.is_file()}
    rc, out = play("apply")
    check(f"apply: {label}: once geri alma sayacini kurar", rc != 0 and ARM in out and before == {p: p.read_bytes() for p in FS.rglob("*") if p.is_file()}, out[-600:])

both_dropins()
rc, out = play("knock-disable")
check("knock-disable: 2FA kalir, knock kapanir", rc == 0 and "access2fa_knock_disable totp=yes knock=no" in out and STATE.read_text() == "totp=yes\nknock=no\n"
      and "pam_google" in (FS / "etc/pam.d/sshd").read_text(), out[-900:])
rc, out = play("knock-disable")
check("knock-disable: ikinci kosu degisiklik bildirmez", rc == 0 and "changed=0 " in out.split("PLAY RECAP")[1], out[-600:])

print("-- sir hijyeni")
# Ansible'ın geçici klasör adı (saat, süreç no, rastgele sayı) ve ondalık kesirler rastlantıyla port içerir: düz alt dizi araması
# koşu başına ~%13 yanlış alarm veriyordu. Port yalnız tam sayı olarak aranır.
NOISE = re.compile(r"ansible-(?:tmp-[\d.]+-\d+-\d+|local-\d+\w*)")
PORT = re.compile(r"(?<!\d)(?<!\d\.)(?:" + SEQ.replace(",", "|") + r")(?!\d)")


def leak(text):
    text = NOISE.sub("ansible-gecici", text)
    m = PORT.search(text)
    return text[max(0, m.start() - 200):m.end() + 100] if m else ""


a, b, c = SEQ.split(",")
missed = [t for t in (SEQ, f"sequence = {a}:tcp,{b}:tcp", f"KNOCK_PORTS={SEQ}\\n", f'"{b}"', f"port {c}.", f"+{a}", f"ansible-tmp-1.2-3-4/{c}") if not leak(t)]
check("sizinti aramasi gercek sizintiyi yakalar", not missed, missed)
false = [t for t in (f"ansible-tmp-1798.{a}2-{b}-9{c}1", f"ansible-local-{a}x_y", f'"mtime": 1798290.{b}', f"1{a}", f"{c}7") if leak(t)]
check("sizinti aramasi rastlanti sayilara takilmaz", not false, false)
leaks = [x for x in map(leak, outputs) if x]
check(f"dizi hicbir ciktida yok ({len(outputs)} kosu, --diff -vvv)", not leaks, leaks[:1])

shutil.rmtree(TMP, ignore_errors=True)
print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
