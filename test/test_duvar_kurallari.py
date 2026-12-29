#!/usr/bin/env python3
"""Güvenlik duvarı kuralları: okuma, tek kural değiştirme ve kendi SSH erişimini kesmeyi reddetme (sahte ufw; sunucuya bağlanmaz)."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

SCRIPT = ROOT / "roles/hardening_ufw/files/kurallar.py"
UFW = '''#!/usr/bin/env python3
import os, shlex, sys
from pathlib import Path
b = Path(os.environ["B"]); f = b / "added"; a = sys.argv[1:]
lines = f.read_text(encoding="utf-8").splitlines()
if a == ["status", "verbose"]:
    print((b / "status").read_text(encoding="utf-8")); sys.exit()
if a == ["show", "added"]:
    print("Added user rules (see 'ufw status' for running firewall):"); print("\\n".join(lines)); sys.exit()
with open(b / "calls", "a", encoding="utf-8") as c: c.write(shlex.join(a) + "\\n")
if (b / "bozuk").exists(): sys.exit(1)
if (b / "sessiz").exists(): sys.exit(0)
if a[0] == "--force":
    a = a[1:]; w = ["route"] + a[2:] if a[0] == "route" else a[1:]
    lines = [x for x in lines if shlex.split(x.split(" comment ")[0])[1:] != w]
else:
    first = a[0] == "prepend"; a = a[1:] if first else a
    note = " comment '%s'" % a[-1] if a[-2] == "comment" else ""; w = a[:-2] if note else a
    port = w[w.index("port") + 1] if "port" in w else ""; proto = w[w.index("proto") + 1] if "proto" in w else ""
    line = "ufw %s %s%s" % (w[0], port, "/" + proto if proto else "") if w[1:6] == ["in", "from", "any", "to", "any"] else "ufw " + " ".join(w).replace(" in from", " from").replace(" to any", " to any" if port else "")
    lines = [x for x in lines if x.split(" comment ")[0] != line]
    lines = [line + note] + lines if first else lines + [line + note]
f.write_text("\\n".join(lines) + "\\n", encoding="utf-8")
'''
SS = "#!/bin/sh\necho 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))'\necho 'udp UNCONN 0 0 [::1]:53 [::]:* users:((\"dns\",pid=2,fd=3))'\n"
IP = "#!/bin/sh\necho '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0'\necho '2: eth0    inet6 2001:db8:1::10/64 scope global'\n"
STATUS = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
ME, ME6 = "198.51.100.7 5000 192.0.2.10 22", "2001:db8:9::7 5000 2001:db8:1::10 22"
SSH_RULE, SSH_T = "ufw allow from 198.51.100.0/24 to any port 22 proto tcp", "allow tcp 22 0.0.0.0/0 any 198.51.100.0/24 in"
WEB, WEB_T = "ufw allow 443/tcp comment 'web'", "allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=776562"

with tempfile.TemporaryDirectory() as tmp:
    b = Path(tmp)
    (b / "bin").mkdir()
    for n, text in (("ufw", UFW.replace("/usr/bin/env python3", sys.executable)), ("ss", SS), ("ip", IP)):
        (b / "bin" / n).write_text(text, encoding="utf-8")
        (b / "bin" / n).chmod(0o755)
    env = {**os.environ, "B": tmp, "KURALLAR_ETC": tmp, "PATH": f"{b / 'bin'}:/usr/bin:/bin"}

    def setup(rules, tuples4, tuples6=(), status=STATUS):
        (b / "added").write_text("\n".join(rules) + "\n", encoding="utf-8")
        for n, t in (("user.rules", tuples4), ("user6.rules", tuples6)):
            (b / n).write_text("".join(f"### tuple ### {x}\n" for x in t), encoding="utf-8")
        (b / "status").write_text(status, encoding="utf-8")
        for n in ("calls", "bozuk", "sessiz"):
            (b / n).unlink(missing_ok=True)

    def run(mode, ssh=ME, **kw):
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), json.dumps({"is": mode, "ssh": ssh, **kw})], capture_output=True, text=True, env=env)
        return r.returncode, r.stdout, r.stderr.strip()

    def calls():
        return (b / "calls").read_text(encoding="utf-8").splitlines() if (b / "calls").exists() else []

    def rows(tur, **kw):
        return [x.split("\t") for x in run("oku", **kw)[1].splitlines() if x.startswith(tur + "\t")]

    def ids(**kw):
        return {x[10]: x[1] for x in rows("kural", **kw)}

    def denied(name, reason, ssh=ME, **kw):
        rc, _, err = run("denetle", ssh=ssh, **kw)
        rc2, _, _ = run("uygula", ssh=ssh, **kw)
        check(name, (True, True, True, []), (rc != 0, rc2 != 0, reason in err or err, calls()))

    # --- okuma ---
    APP = "ufw allow 'Nginx Full'"
    setup([SSH_RULE, WEB, "ufw allow in on eth0 to any port 9000 proto udp", "ufw route allow in on eth0 out on eth1", APP, "ufw allow 80,8080/tcp", "ufw deny from 2001:db8::/32", "ufw log-tuhaf"],
          [SSH_T, WEB_T])
    out = run("oku", ayar=["allow 443/tcp"])[1].splitlines()
    check("baslik", "tur id eylem yon kaynak hedef port proto aciklama isaret metin".split(), out[0].split("\t"))
    check("her satir 11 alan", {11}, {len(x.split("\t")) for x in out})
    k = rows("kural", ayar=["allow 443/tcp"])
    check("ssh kurali korumali", ["allow", "in", "198.51.100.0/24", "any", "22", "tcp", "", "korumali"], k[0][2:10])
    check("ayardan gelen isaretli", ["allow", "in", "any", "any", "443", "tcp", "web", "ayar", "allow 443/tcp"], k[1][2:])
    check("ozel bicimler", ["ozel"] * 3, [x[9] for x in k[2:5]])
    check("coklu port ve v6 ag", [["any", "80,8080"], ["2001:db8::/32", "any"]], [[x[4], x[6]] for x in k[5:7]])
    check("kimlik benzersiz, aciklamadan bagimsiz", True, len({x[1] for x in k}) == 7 and all(len(x[1]) == 12 for x in k))
    check("dinleyenler", [["0.0.0.0", "22", "tcp", "sshd"], ["::1", "53", "udp", "dns"]], [[x[4], *x[6:9]] for x in rows("dinleyen")])
    check("meta", {"kurulu": "1", "acik": "1", "gelen": "deny", "giden": "allow", "ssh": "22", "kesildi": "0"}, {x[1]: x[2] for x in rows("meta") if x[1] != "okundu"})
    check("okuma hicbir komut vermez", [], calls())

    # --- yazma ---
    I = ids()
    check("ekle", 0, run("uygula", ekle="allow in from any to any port 8443 proto tcp", aciklama="yönetim paneli")[0])
    check("ekle komutu", ["allow in from any to any port 8443 proto tcp comment 'yönetim paneli'"], calls())
    (b / "calls").unlink()
    check("engel basa eklenir", (0, ["prepend deny in from 203.0.113.0/24 to any"]), (run("uygula", ekle="deny in from 203.0.113.9/24 to any port any proto any")[0], calls()))
    (b / "calls").unlink()
    check("yonlendirme silinir", (0, ["--force route delete allow in on eth0 out on eth1"]), (run("uygula", sil=I["route allow in on eth0 out on eth1"])[0], calls()))
    (b / "calls").unlink()
    check("uygulama profili silinir", (0, ["--force delete allow 'Nginx Full'"]), (run("uygula", sil=I["allow 'Nginx Full'"])[0], calls()))
    (b / "calls").unlink()
    check("yalniz aciklama: silinmez, yerinde", (0, ["allow in from any to any port 443 proto tcp comment yeni"]), (run("uygula", sil=I["allow 443/tcp"], ekle="allow in from any to any port 443 proto tcp", aciklama="yeni")[0], calls()))
    (b / "calls").unlink()
    check("duzenleme: once sil sonra ekle", (0, ["--force delete allow 443/tcp", "allow in from any to any port 444 proto tcp"]), (run("uygula", sil=I["allow 443/tcp"], ekle="allow in from any to any port 444 proto tcp")[0], calls()))
    for flag, why in (("bozuk", "ufw komutu başarısız"), ("sessiz", "kural eklenemedi")):
        setup([SSH_RULE], [SSH_T])
        (b / flag).write_text("")
        rc, _, err = run("uygula", ekle="allow in from any to any port 1 proto tcp")
        check(f"{flag}: hata soylenir", (True, True), (rc != 0, why in err or err))
    setup([SSH_RULE, WEB], [SSH_T, WEB_T])
    (b / "sessiz").write_text("")
    check("silinmeyen kural fark edilir", True, "kural silinemedi" in run("uygula", sil=ids()["allow 443/tcp"])[2])

    # --- kendi erişimini kesme ---
    CUT = "SSH erişiminizi keserdi"
    setup([SSH_RULE, WEB], [SSH_T, WEB_T])
    ssh_id = ids()[SSH_RULE[4:]]
    denied("ssh izni silinemez", CUT, sil=ssh_id)
    denied("ssh izni baska porta cevrilemez", CUT, sil=ssh_id, ekle="allow in from 198.51.100.0/24 to any port 23 proto tcp")
    denied("ssh izni beni disarida birakacak aga cevrilemez", CUT, sil=ssh_id, ekle="allow in from 203.0.113.0/24 to any port 22 proto tcp")
    denied("ssh izni engele cevrilemez", CUT, sil=ssh_id, ekle="deny in from 198.51.100.0/24 to any port 22 proto tcp")
    for rule in ("deny in from any to any port 22 proto tcp", "reject in from any to any port 20:30 proto tcp", "deny in from 198.51.100.7 to any port any proto any", "deny in from any to 192.0.2.10 port any proto any",
                 "deny in from any to any port 22 proto any"):
        denied(f"kesen kural: {rule}", CUT, ekle=rule)
    for rule in ("deny in from any to any port 22 proto udp", "deny in from 203.0.113.0/24 to any port 22 proto tcp", "deny in from any to 192.0.2.99 port 22 proto tcp", "deny in from 2001:db8::/32 to any port 22 proto tcp",
                 "deny out from any to any port 22 proto tcp"):
        check(f"kesmeyen kural gecer: {rule}", 0, run("denetle", ekle=rule)[0])
    check("ssh izni genisletilebilir", 0, run("denetle", sil=ssh_id, ekle="allow in from any to any port 22 proto tcp")[0])
    setup([SSH_RULE, "ufw allow 22/tcp"], [SSH_T, "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in"])
    check("iki izin varken biri silinebilir", (0, ["", ""]), (run("denetle", sil=ssh_id)[0], [x[9] for x in rows("kural")]))
    setup(["ufw allow OpenSSH"], ["allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in"])
    denied("uygulama profiliyle verilen ssh izni de korunur", CUT, sil=ids()["allow OpenSSH"])
    check("profil korumali gorunur", "korumali,ozel", rows("kural")[0][9])
    setup(["ufw allow in on eth0 to any port 22 proto tcp"], ["allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0"])
    denied("arayuzlu ssh izni de korunur", CUT, sil=ids()["allow in on eth0 to any port 22 proto tcp"])
    setup(["ufw allow 22/tcp", "ufw deny from 2001:db8:9::/48"], ["allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in"], ["allow tcp 22 ::/0 any ::/0 in", "deny any any ::/0 any 2001:db8:9::/48 in"])
    denied("ipv6 oturumu kendi kurallariyla denetlenir", CUT, ssh=ME6, ekle="deny in from 2001:db8:9::/48 to any port 22 proto tcp")
    setup(["ufw allow from 2001:db8:9::/48 to any port 22 proto tcp"], [], ["allow tcp 22 ::/0 any 2001:db8:9::/48 in"])
    denied("ipv6 ssh izni ipv6 dosyasindan bulunur", CUT, ssh=ME6, sil=ids()["allow from 2001:db8:9::/48 to any port 22 proto tcp"])
    setup([], [], status=STATUS.replace("deny (incoming)", "allow (incoming)"))
    denied("varsayilan izinliyken de engel kesemez", CUT, ekle="deny in from any to any port 22 proto tcp")

    # --- reddedilen girdiler ---
    setup([SSH_RULE, WEB, "ufw allow 22/tcp comment 'access2fa'"], [SSH_T, WEB_T, "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=616363657373326661"])
    I = ids()
    denied("knock kurali silinemez", "port knocking", sil=I["allow 22/tcp"])
    denied("knock kuralinin ustune yazilamaz", "port knocking", ekle="allow in from any to any port 22 proto tcp")
    denied("ayni kural", "zaten bir kural var", ekle="limit in from any to any port 443 proto tcp")
    denied("degisiklik yok", "zaten böyle", sil=I["allow 443/tcp"], ekle="allow in from any to any port 443 proto tcp", aciklama="web")
    denied("olmayan kimlik", "bulunamadı", sil="000000000000")
    denied("bos istek", "ne eklenecek", sil="", ekle="")
    for rule, why in (("allow in from any to any port any proto any", "hem adres hem port"), ("allow in from any to any port any proto tcp", "hem adres hem port"), ("allow in from 0.0.0.0/0 to any port any proto any", "hem adres hem port"),
                      ("allow in from any to any port 0 proto tcp", "1-65535"), ("allow in from any to any port 70000 proto tcp", "1-65535"), ("allow in from any to any port 9:8 proto tcp", "1-65535"), ("allow in from any to any port 8:9 proto any", "tcp ya da udp"),
                      ("allow in from kotu to any port 1 proto tcp", "adres geçersiz"), ("allow in from 192.0.2.1 to ::1 port 1 proto tcp", "aynı türden"), ("limit out from any to any port 1 proto tcp", "yalnız gelen"),
                      ("allow 443/tcp; reboot", "anlaşılamadı"), ("allow in from any to any port 1 proto tcp comment x", "anlaşılamadı"), ("--force reset", "anlaşılamadı")):
        denied(f"gecersiz: {rule}", why, ekle=rule)
    for note in ("tırnak'lı", 'a"b', "$(id)", "{{ x }}", "a" * 61, "access2fa", "a\nb"):
        denied(f"gecersiz aciklama {note[:12]!r}", "açıklama", ekle="allow in from any to any port 1 proto tcp", aciklama=note)
    denied("oturum adresi bilinmiyorsa", "SSH_CONNECTION", ssh="", ekle="allow in from any to any port 1 proto tcp")
    setup([SSH_RULE], [SSH_T], status="Status: inactive\n")
    denied("ufw kapaliyken", "açık değil", ekle="allow in from any to any port 1 proto tcp")
    check("ufw kapaliyken okunur", 1, len(rows("kural")))

# --- yeni bağlantı denemesi KeyLab'ın known_hosts dosyasını kullanır (USB kipi) ---
sys.path.insert(0, str(ROOT / "filter_plugins"))
from hardening_net import hardening_known_hosts_args as kh  # noqa: E402
check("known_hosts secenegi alinir, digerleri alinmaz", ["-o", "UserKnownHostsFile=/usb/known"], kh("-o ServerAliveInterval=15 -o ProxyCommand=x -o UserKnownHostsFile=/usb/known"))
check("bosluklu yol tirnaklanir", ["-o", 'UserKnownHostsFile="/Volumes/USB DISK/known"'], kh("-o UserKnownHostsFile='/Volumes/USB DISK/known'"))
check("tirnakli gelen bosluklu yol", ["-o", 'UserKnownHostsFile="/Volumes/USB DISK/known"'], kh("""-o 'UserKnownHostsFile="/Volumes/USB DISK/known"'"""))
check("bitisik yazim", ["-o", "UserKnownHostsFile=/k"], kh("-oUserKnownHostsFile=/k"))
check("bos ve bozuk deger", [[], [], []], [kh(""), kh(None), kh("-o 'x")])
check("dogrulama gorevi bunu kullanir", True, "'ANSIBLE_SSH_EXTRA_ARGS') | hardening_known_hosts_args" in (ROOT / "roles/hardening_verify_access/tasks/main.yml").read_text(encoding="utf-8"))

# --- playbook sırası ve bildirim ---
text = (ROOT / "playbooks/duvar-kural.yml").read_text(encoding="utf-8")
order = ["tasks_from: access2fa", "not hardening_access2fa_armed.stat.exists", "hardening_ufw_rules_mode: denetle", "name: Arm the rollback", "hardening_ufw_rules_mode: uygula", "tasks_from: restore", "name: hardening_verify_access"]
check("denetim, sayac, yazma, geri alma, dogrulama sirasi", sorted(text.index(x) for x in order), [text.index(x) for x in order])
check("durum playbook'u yazma kipini vermez", False, "rules_mode" in (ROOT / "playbooks/duvar-durum.yml").read_text(encoding="utf-8"))
m = json.loads((ROOT / "component.json").read_text(encoding="utf-8"))
check("durum salt okunur; ikisi de Proxmox'ta yok", ([], ["generic", "raspberry-pi"], ["generic", "raspberry-pi"]), (m["actions"]["firewall_status"]["effects"], *(m["actions"][a]["platforms"] for a in ("firewall_status", "firewall_change"))))
d = yaml.safe_load((ROOT / "roles/hardening_ufw/defaults/main.yml").read_text(encoding="utf-8"))
check("degisiklik degiskenleri bos gelir", ["", "", ""], [d["hardening_ufw_rule_" + x] for x in ("add", "comment", "delete")])
check("apply bu degiskenlere bakmaz", False, "hardening_ufw_rule_" in (ROOT / "roles/hardening_ufw/tasks/main.yml").read_text(encoding="utf-8"))

print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
