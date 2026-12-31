#!/usr/bin/env python3
"""Hesaplar: okuma, tek hesap değişikliği ve korumalar (sahte useradd/usermod/sudo; sunucuya bağlanmaz, gerçek hesaplara dokunmaz)."""
import base64
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

SCRIPT = ROOT / "roles/hardening_users/files/kullanicilar.py"
# pwd ve grp sahte durum dosyasından okunur; gerisi betiğin kendisidir
RUNNER = '''
import collections, grp, json, os, pwd, sys
P = collections.namedtuple("P", "pw_name pw_passwd pw_uid pw_gid pw_gecos pw_dir pw_shell"); G = collections.namedtuple("G", "gr_name gr_passwd gr_gid gr_mem")
st = lambda: json.load(open(os.environ["B"] + "/durum"))
pwd.getpwall = lambda: [P(n, "x", u["uid"], u["uid"], "", u["ev"], u["kabuk"]) for n, u in st()["hesap"].items()]
grp.getgrall = lambda: [G(n, "x", g["gid"], g["uye"]) for n, g in st()["grup"].items()]
def bul(liste, ad):
    for x in liste:
        if x[0] == ad: return x
    raise KeyError(ad)
pwd.getpwnam = lambda n: bul(pwd.getpwall(), n); grp.getgrnam = lambda n: bul(grp.getgrall(), n)
exec(compile(open(os.environ["BETIK"], encoding="utf-8").read(), "kullanicilar.py", "exec"))
'''
FAKE = '''#!/usr/bin/env python3
import json, os, shlex, shutil, sys
b, me, a = os.environ["B"], os.path.basename(sys.argv[0]), sys.argv[1:]
s = json.load(open(b + "/durum")); H, G = s["hesap"], s["grup"]
if me == "sudo":
    n = a[-1]
    if n in G["sudo"]["uye"] or n in s["kural"]: print("User %s may run the following commands on x:\\n    (ALL : ALL) %s" % (n, s["kural"].get(n, "ALL")))
    else: print("User %s is not allowed to run sudo on x." % n)
    sys.exit()
if me == "sshd": print(s["sshd"]); sys.exit()
if me == "journalctl": print(s["gunluk"]); sys.exit()
open(b + "/cagri", "a").write(me + " " + shlex.join(a) + "\\n")
if me in s["bozuk"]: sys.exit("olmadı")
if me in s["sessiz"]: sys.exit()
if me == "pkill": sys.exit(1)
if me == "useradd":
    H[a[-1]] = {"uid": 1500, "ev": "/home/" + a[-1], "kabuk": "/bin/bash", "sure": ""}; os.mkdir(b + "/home/" + a[-1])
if me == "userdel":
    h = H.pop(a[-1])
    if a[0] == "-r": shutil.rmtree(b + h["ev"])
if me == "usermod" and a[0] == "-aG": G[a[1]]["uye"].append(a[2])
if me == "usermod" and a[0] == "-e": H[a[2]]["sure"] = "1" if a[1] else ""
if me == "gpasswd": G[a[2]]["uye"].remove(a[1])
json.dump(s, open(b + "/durum", "w"))
open(b + "/etc/shadow", "w").write("".join("%s:%s:1:0:9:7::%s:\\n" % (n, h.get("parola", "!"), h["sure"]) for n, h in H.items()))
'''


def pub(seed, kind=b"ssh-ed25519", body=None):
    blob = struct.pack(">I", len(kind)) + kind + (body or struct.pack(">I", 32) + bytes([seed]) * 32)
    return "%s %s" % (kind.decode(), base64.b64encode(blob).decode())


def rsa(bits):
    n = b"\xff" * (bits // 8)
    return pub(0, b"ssh-rsa", struct.pack(">I", 3) + b"\1\0\1" + struct.pack(">I", len(n)) + n)


BEN, AYSE, YENI = pub(1), pub(2), pub(3)
fp = lambda line: "SHA256:" + base64.b64encode(__import__("hashlib").sha256(base64.b64decode(line.split()[1])).digest()).decode().rstrip("=")  # noqa: E731

with tempfile.TemporaryDirectory() as tmp:
    b = Path(tmp).resolve()
    for d in ("bin", "etc", "home", "var/log"):
        (b / d).mkdir(parents=True)
    for n in ("useradd", "userdel", "usermod", "gpasswd", "sudo", "sshd", "journalctl", "pkill", "loginctl"):
        (b / "bin" / n).write_text(FAKE.replace("/usr/bin/env python3", sys.executable), encoding="utf-8")
        (b / "bin" / n).chmod(0o755)
    (b / "kos.py").write_text(RUNNER, encoding="utf-8")
    env = {**{k: v for k, v in os.environ.items() if k != "SUDO_USER"}, "B": str(b), "BETIK": str(SCRIPT), "KULLANICILAR_ROOT": str(b), "PATH": f"{b / 'bin'}:/usr/bin:/bin"}

    def setup(**kw):
        subprocess.run(["rm", "-rf", str(b / "home")], check=True)
        H = lambda uid, ev, **x: {"uid": uid, "ev": ev, "kabuk": "/bin/bash", "sure": "", **x}  # noqa: E731
        s = {"hesap": {"root": H(0, "/root"), "ben": H(1000, "/home/ben"), "ayse": H(1001, "/home/ayse", parola="$6$x"), "servis": H(200, "/srv/s"), "gizli": H(201, "/", kabuk="/usr/sbin/nologin"), "nobody": H(65534, "/", kabuk="/usr/sbin/nologin")},
             "grup": {"sudo": {"gid": 27, "uye": ["ben", "ayse"]}, "eskigrup": {"gid": 50, "uye": []}}, "kural": {}, "sshd": "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2", "gunluk": "", "bozuk": [], "sessiz": []}
        for k, v in kw.items():
            s[k] = {**s[k], **v} if isinstance(v, dict) else v
        (b / "durum").write_text(json.dumps(s))
        (b / "etc/shadow").write_text("".join("%s:%s:1:0:9:7::%s:\n" % (n, h.get("parola", "!"), h["sure"]) for n, h in s["hesap"].items()))
        for n, k in (("ben", BEN + " ben@mac"), ("ayse", AYSE + " ayse\n# not\ncommand=\"x\" " + YENI)):
            (b / "home" / n / ".ssh").mkdir(parents=True)
            keys(n).write_text(k + "\n")
        (b / "cagri").unlink(missing_ok=True)

    def keys(n):
        return b / "home" / n / ".ssh/authorized_keys"

    def run(mode, sudo_user=None, **kw):
        cfg = {"is": mode, "ben": "ben", "benim_anahtar": fp(BEN), **kw}
        r = subprocess.run([sys.executable, "-I", str(b / "kos.py"), json.dumps(cfg)], capture_output=True, text=True, env={**env, **({"SUDO_USER": sudo_user} if sudo_user else {})})
        return r.returncode, r.stdout, r.stderr.strip()

    def calls():
        return [x for x in (b / "cagri").read_text().splitlines() if not x.startswith(("pkill", "loginctl"))] if (b / "cagri").exists() else []

    def snap():
        return {str(p): (p.lstat().st_mode, p.read_bytes() if p.is_file() else b"") for p in sorted((b / "home").rglob("*"))}, (b / "durum").read_text()

    def denied(name, reason, **kw):
        (b / "cagri").unlink(missing_ok=True)
        was = snap()
        a, c = run("denetle", **kw), run("uygula", **kw)
        check(name, (True, True, True, [], True), (a[0] != 0, c[0] != 0, reason in a[2] or a[2], calls(), snap() == was))

    def done(name, want, **kw):
        (b / "cagri").unlink(missing_ok=True)
        before = snap()
        a = run("denetle", **kw)
        check(f"{name}: denetim yazmaz", (0, True), (a[0], snap() == before))
        r = run("uygula", **kw)
        check(name, (0, want, ""), (r[0], calls(), r[2]))

    # --- okuma ---
    setup(gunluk="1700000000.5 h sshd-session[1]: Accepted publickey for ayse from 192.0.2.1 port 1\n1600000000.0 h sshd[1]: Accepted publickey for ayse from x\n1.0 h sshd[1]: Accepted publickey for yok from x",
          sshd="authorizedkeysfile .ssh/authorized_keys\nallowusers ben\nauthenticationmethods publickey,keyboard-interactive", kural={"servis": "/bin/ls"})
    (b / "var/log/lastlog").write_bytes(b"\0" * (292 * 1000) + struct.pack("=I", 1650000000) + b"\0" * 288 + struct.pack("=I", 5) + b"\0" * 288)
    code, out, _ = run("oku")
    rows = [x.split("\t") for x in out.splitlines()]
    check("baslik", "tur ad deger sinif sudo kaynak parola kilitli son isaret metin".split(), rows[0])
    check("her satir 11 alan", {11}, {len(x) for x in rows})
    check("meta", {"ben": "ben", "kesildi": "0", "sudo_kurulu": "1", "ssh_sinirli": "1", "iki_adim": "1"}, {x[1]: x[2] for x in rows if x[0] == "meta" and x[1] != "okundu"})
    check("hesaplar: kabuksuz sistem hesabi yok", [["ayse", "1001", "kisi", "tam", "grup", "var", "0", "1700000000", "", "/home/ayse"], ["ben", "1000", "kisi", "tam", "grup", "kapali", "0", "1650000000", "ben", "/home/ben"],
          ["root", "0", "root", "tam", "root", "kapali", "0", "", "", "/root"], ["servis", "200", "sistem", "sinirli", "kural", "kapali", "0", "", "", "/srv/s"]], [x[1:] for x in rows if x[0] == "hesap"])
    check("anahtarlar: parmak izi, isaretler", [["ayse", fp(AYSE), "ssh-ed25519", "", "ayse"], ["ayse", fp(YENI), "ssh-ed25519", "secenekli", ""], ["ben", fp(BEN), "ssh-ed25519", "korumali", "ben@mac"]], [[x[1], x[2], x[3], x[9], x[10]] for x in rows if x[0] == "anahtar"])
    check("anahtarin kendisi ve parola ozeti yazilmaz", (False, False), (BEN.split()[1] in out, "$6$" in out))
    check("okuma hicbir sey degistirmez", (0, []), (code, calls()))
    check("anahtar bilinmiyorsa bagli hesabinkilerin hepsi korunur", ["korumali"], [x[9] for x in (y.split("\t") for y in run("oku", benim_anahtar="")[1].splitlines()) if x[0] == "anahtar" and x[1] == "ben"])

    # --- ekleme ---
    setup()
    done("ekle", ["useradd -m -d /home/ali -s /bin/bash ali"], islem="ekle", ad="ali", anahtar=YENI + " ali@pc $(id) {{ x }}")
    check("ekle: sade satir, 0600", (YENI + " ali@pc id  x\n", 0o600, 0o700), (keys("ali").read_text(), keys("ali").stat().st_mode & 0o777, keys("ali").parent.stat().st_mode & 0o777))
    setup()
    done("ekle yonetici", ["useradd -m -d /home/ali -s /bin/bash ali", "usermod -aG sudo ali"], islem="ekle", ad="ali", anahtar=YENI, sudo=True)
    setup(bozuk=["usermod"])
    rc, _, err = run("uygula", islem="ekle", ad="ali", anahtar=YENI, sudo=True)
    check("ekle yarida kalirsa hesap geri alinir", (True, True, False, "userdel -r ali"), (rc != 0, "komut başarısız: usermod" in err or err, (b / "home/ali").exists(), calls()[-1]))
    setup()
    (b / "home/kalan").mkdir()
    for name, why in (("Ali", "küçük harfle"), ("1ali", "küçük harfle"), ("a;id", "küçük harfle"), ("-r", "küçük harfle"), ("../x", "küçük harfle"), ("a" * 33, "küçük harfle"), ("ali\n", "küçük harfle"), ("", "küçük harfle"), ("ayse", "zaten var"), ("eskigrup", "zaten var"), ("kalan", "/home/kalan zaten var")):
        denied(f"ekle: ad {name!r}", why, islem="ekle", ad=name, anahtar=YENI)
    for key, why in (("", "anlaşılamadı"), ("ssh-ed25519 AAAA", "anlaşılamadı"), ("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nx", "özel anahtar"), (YENI + "\n" + AYSE, "tek bir"), ('command="x" ' + YENI, "anlaşılamadı"), (rsa(1024), "RSA"), ("ssh-rsa " + YENI.split()[1], "anlaşılamadı"), ("ssh-dss " + YENI.split()[1], "anlaşılamadı")):
        denied(f"ekle: anahtar {key[:20]!r}", why, islem="ekle", ad="ali", anahtar=key)
    check("RSA 3072 kabul", 0, run("denetle", islem="ekle", ad="ali", anahtar=rsa(3072))[0])
    setup(sshd="authorizedkeysfile /etc/ssh/keys/%u")
    denied("anahtar baska yerden okunuyorsa", "AuthorizedKeysFile", islem="ekle", ad="ali", anahtar=YENI)

    # --- anahtarlar ---
    setup()
    done("anahtar ekle", [], islem="anahtar_ekle", ad="ben", anahtar=YENI + " yeni")
    check("eklenen sonda, eskisi yerinde", [BEN + " ben@mac", YENI + " yeni"], keys("ben").read_text().splitlines())
    denied("ayni anahtar", "zaten var", islem="anahtar_ekle", ad="ben", anahtar=YENI)
    denied("KeyLab'in anahtari silinemez", "bu anahtarla bağlanıyor", islem="anahtar_sil", ad="ben", parmakizi=fp(BEN))
    denied("anahtar bilinmiyorsa hicbiri silinemez", "bilinmiyor", islem="anahtar_sil", ad="ben", parmakizi=fp(YENI), benim_anahtar="")
    done("kendi obur anahtari silinir", [], islem="anahtar_sil", ad="ben", parmakizi=fp(YENI))
    done("baskasinin anahtari silinir", [], islem="anahtar_sil", ad="ayse", parmakizi=fp(AYSE))
    check("yalniz o satir gider", ["# not", 'command="x" ' + YENI], keys("ayse").read_text().splitlines())
    denied("olmayan parmak izi", "bulunamadı", islem="anahtar_sil", ad="ayse", parmakizi=fp(AYSE))
    denied("bozuk parmak izi", "bulunamadı", islem="anahtar_sil", ad="ayse", parmakizi="")
    setup(hesap={"yon": {"uid": 1002, "ev": "/home/yon", "kabuk": "/bin/bash", "sure": ""}}, grup={"sudo": {"gid": 27, "uye": ["yon"]}})
    (b / "home/yon/.ssh").mkdir(parents=True)
    keys("yon").write_text(AYSE + "\n")
    denied("son yoneticinin tek anahtari silinemez", "tek giriş yolu", islem="anahtar_sil", ad="yon", parmakizi=fp(AYSE))
    setup()
    secret = b / "etc/gizli"
    secret.write_text("root'un dosyası\n")
    keys("ayse").unlink()
    keys("ayse").symlink_to(secret)
    denied("bag olan authorized_keys'e yazilmaz", "", islem="anahtar_sil", ad="ayse", parmakizi=fp(AYSE))
    check("bag uzerinden ekleme de yazmaz", (True, "root'un dosyası\n"), (run("uygula", islem="anahtar_ekle", ad="ayse", anahtar=YENI)[0] != 0, secret.read_text()))
    text = SCRIPT.read_text(encoding="utf-8")
    check("ev klasoru yalniz hesabin kendi yetkisiyle acilir", (True, 0), (all(x in text for x in ("os.setgroups([])", "os.setgid(u.pw_gid)", "os.setuid(u.pw_uid)")), len(re.findall(r"(?<!def )(?:read|write)_keys\(", text))))

    # --- sudo ---
    setup()
    done("yetki al", ["gpasswd -d ayse sudo"], islem="sudo_al", ad="ayse")
    denied("yetkisi olmayandan alinmaz", "zaten yok", islem="sudo_al", ad="ayse")
    done("yetki ver", ["usermod -aG sudo ayse"], islem="sudo_ver", ad="ayse")
    setup()
    denied("zaten yonetici", "zaten var", islem="sudo_ver", ad="ayse")
    setup(grup={"sudo": {"gid": 27, "uye": ["ben"]}}, kural={"ayse": "ALL"})
    denied("sudoers kurali elle", "sudoers dosyasındaki", islem="sudo_al", ad="ayse")
    setup(kural={"ayse": "ALL"})
    check("gruptan cikinca yetki suruyorsa soylenir", True, "yetkisi sürüyor" in run("uygula", islem="sudo_al", ad="ayse")[2])

    # --- kilitleme ve silme ---
    setup()
    denied("kilitsiz hesap silinmez", "önce kilitleyin", islem="sil", ad="ayse")
    denied("acik hesap acilmaz", "zaten açık", islem="ac", ad="ayse")
    done("kilitle: sure doldurulur, parolaya dokunulmaz", ["usermod -e 1970-01-02 ayse"], islem="kilitle", ad="ayse")
    check("acik oturumlar kapatilir", True, "pkill -TERM -U 1001" in (b / "cagri").read_text() and "loginctl terminate-user ayse" in (b / "cagri").read_text())
    check("kilitli gorunur", "1", [x.split("\t")[7] for x in run("oku")[1].splitlines() if x.startswith("hesap\tayse\t")][0])
    denied("iki kez kilitlenmez", "zaten kilitli", islem="kilitle", ad="ayse")
    done("ac", ["usermod -e '' ayse"], islem="ac", ad="ayse")
    run("uygula", islem="kilitle", ad="ayse")
    done("sil", ["userdel ayse"], islem="sil", ad="ayse")
    check("ev klasoru kalir", True, keys("ayse").exists())
    denied("eski klasor dururken ayni adla acilmaz", "zaten var", islem="ekle", ad="ayse", anahtar=YENI)
    if os.getuid():  # klasörün sahibi gerçekten silinen hesap olsun diye testin kendi uid'i kullanılır
        me = {"ben": {"uid": os.getuid() + 1, "ev": "/home/ben", "kabuk": "/bin/bash", "sure": ""}, "ayse": {"uid": os.getuid(), "ev": "/home/ayse", "kabuk": "/bin/bash", "sure": "1"}}
        (b / "etc/login.defs").write_text(f"UID_MIN {min(os.getuid(), 1000)}\nUID_MAX 60000\n")
        setup(hesap=me)
        check("silinen hesabin klasoru yalniz root'a acilir", (0, 0o700), (run("uygula", islem="sil", ad="ayse")[0], (b / "home/ayse").stat().st_mode & 0o777))
        setup(hesap={**me, "ortak": {"uid": 1700, "ev": "/home/ayse", "kabuk": "/bin/bash", "sure": ""}})
        mode = (b / "home/ayse").stat().st_mode
        check("baska hesabin da kullandigi klasore dokunulmaz", (0, mode), (run("uygula", islem="sil", ad="ayse")[0], (b / "home/ayse").stat().st_mode))
        (b / "etc/login.defs").unlink()
    for cmd, op in (("usermod", "kilitle"), ("gpasswd", "sudo_al")):
        setup(sessiz=[cmd])
        check(f"{cmd} sessizce is yapmazsa fark edilir", True, any(x in run("uygula", islem=op, ad="ayse")[2] for x in ("doğrulanamadı", "yetkisi sürüyor")))

    # --- korumalar ---
    setup(hesap={"ikiz": {"uid": 1000, "ev": "/home/ikiz", "kabuk": "/bin/bash", "sure": "1"}})
    for op in ("sudo_al", "kilitle", "sil"):
        denied(f"bagli hesap: {op}", "KeyLab'ın bağlandığı hesap", islem=op, ad="ben")
        denied(f"bagli hesapla ayni uid: {op}", "KeyLab'ın bağlandığı hesap", islem=op, ad="ikiz")
    denied("ben yanlislikla root gelse de SUDO_USER korunur", "KeyLab'ın bağlandığı hesap", sudo_user="ben", ben="root", islem="kilitle", ad="ben")
    for name, why in (("root", "root ve sistem"), ("servis", "root ve sistem"), ("gizli", "yok ya da sistem"), ("yok", "yok ya da sistem")):
        for op in ("kilitle", "sudo_ver", "anahtar_ekle"):
            denied(f"{name}: {op}", why, islem=op, ad=name, anahtar=YENI)
    setup(grup={"sudo": {"gid": 27, "uye": ["ayse"]}})
    for op in ("sudo_al", "kilitle"):
        denied(f"root ile bagliyken son yonetici: {op}", "son yönetici", ben="root", islem=op, ad="ayse")
    setup()
    denied("bilinmeyen islem", "anlaşılamadı", islem="format", ad="ayse")
    denied("bos islem", "anlaşılamadı", islem="", ad="ayse")
    denied("bagli hesap bilinmiyorsa", "belirlenemedi", ben="", islem="kilitle", ad="ayse")

# --- playbook sırası ve bildirim ---
text = (ROOT / "playbooks/hesap-degistir.yml").read_text(encoding="utf-8")
order = ["hardening_users_mode: denetle", "hardening_users_mode: uygula", "hardening_users_result_name: users_change"]
check("once denetim, sonra yazma, sonra okuma", sorted(text.index(x) for x in order), [text.index(x) for x in order])
check("durum playbook'u yazma kipini vermez", False, "users_mode" in (ROOT / "playbooks/hesap-durum.yml").read_text(encoding="utf-8"))
m = json.loads((ROOT / "component.json").read_text(encoding="utf-8"))["actions"]
check("durum salt okunur; degisiklik onay ister", ([], "yes-no", ["hardening_user_op", "hardening_user_name"]), (m["users_status"]["effects"], m["users_change"]["confirm"], m["users_change"]["requires_vars"]))
d = yaml.safe_load((ROOT / "roles/hardening_users/defaults/main.yml").read_text(encoding="utf-8"))
check("degisiklik degiskenleri bos gelir", ["", "", "", "", False], [d["hardening_user_" + x] for x in ("op", "name", "key", "key_id", "sudo")])
check("apply hesaplara dokunmaz", False, "hardening_users" in (ROOT / "playbooks/harden.yml").read_text(encoding="utf-8"))

print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
