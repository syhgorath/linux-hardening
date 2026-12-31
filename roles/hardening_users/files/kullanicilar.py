"""Hesapları okuma ve tek hesap değişikliği. Sunucuda root olarak `python3 -I - '<json>'` ile koşar. Şema ve kurallar: docs/kullanicilar-sema.md
Girdi: is (oku|denetle|uygula), ben (bağlanan hesap; SUDO_USER varsa o geçerlidir), benim_anahtar (KeyLab'ın kullandığı anahtarın parmak izi ya da boş),
islem (ekle|anahtar_ekle|anahtar_sil|sudo_ver|sudo_al|kilitle|ac|sil), ad, anahtar (açık anahtar satırı), parmakizi, sudo (yalnız ekle).
oku: TSV yazar. denetle: hiçbir şeye dokunmaz, yapılacağı anlatır ya da nedenini söyleyip durur. uygula: aynı denetimden sonra yazar.
Kilit hesabın SÜRESİNİ doldurur: parola kilidi (usermod -L) anahtarla girişi durdurmaz; süre ise SSH anahtarını, su'yu ve sudo'yu da keser, parolaya dokunmaz.
Ev klasöründeki dosyalar hesabın kendi yetkisiyle açılır: sahibi oraya bağ koyup root'a başka dosyayı okutamaz ya da yazdıramaz."""
import base64
import binascii
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import struct
import subprocess
import sys
import time

ROOT = os.environ.get("KULLANICILAR_ROOT", "")  # yalnız testler değiştirir
MAX_USERS, MAX_KEYS, MAX_FILE = 300, 100, 262144
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
PRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa")
KEY_LINE = re.compile(r"(?:^|\s)(%s)\s+([A-Za-z0-9+/]+={0,2})(?:\s+(.*))?$" % "|".join(re.escape(x) for x in KEY_TYPES))
ADMIN = "sudo"
FULL = re.compile(r"^\s*\(\s*(?:ALL|root)\b[^)]*\)\s*(?:[A-Z_]+:\s*)*ALL\s*$", re.M)


def run(*argv, env=None):
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60, env={**os.environ, "LC_ALL": "C.UTF-8", **(env or {})})
    except FileNotFoundError:
        return 127, "%s yok" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "zaman aşımı"
    return r.returncode, r.stdout + r.stderr


def must(*argv):
    rc, out = run(*argv)
    if rc != 0:
        sys.exit("komut başarısız: %s: %s" % (" ".join(argv), " ".join(out.split())[:300]))


# ---- açık anahtarlar ----
def key_parts(line):
    """authorized_keys satırı → (tür, parmak izi, açıklama, seçenek var mı) ya da None."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = KEY_LINE.search(line)
    if not m:
        return None
    try:
        blob = base64.b64decode(m[2], validate=True)
        n = struct.unpack(">I", blob[:4])[0]
    except (binascii.Error, ValueError, struct.error):
        return None
    if blob[4:4 + n] != m[1].encode():
        return None
    return m[1], "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="), (m[3] or "").strip(), m.start(1) > 0, blob


def new_key(text):
    """Eklenecek satır: yalnız tür + anahtar + sade açıklama; seçenek (command=, from=) kabul edilmez."""
    text = text.strip()
    if "PRIVATE KEY" in text:
        sys.exit("bu bir özel anahtar; yalnız açık anahtar (.pub) verin")
    if "\n" in text or "\r" in text:
        sys.exit("tek bir açık anahtar satırı verin")
    k = key_parts(text)
    if not k or k[3]:
        sys.exit("açık anahtar anlaşılamadı: 'ssh-ed25519 AAAA… açıklama' biçiminde tek satır olmalı")
    if k[0] == "ssh-rsa":
        e = struct.unpack(">I", k[4][11:15])[0]
        bits = struct.unpack(">I", k[4][15 + e:19 + e])[0] * 8
        if bits < 2048:
            sys.exit("RSA anahtarı çok kısa (en az 2048 bit)")
    note = re.sub(r"[^\w.@:+ -]", "", k[2])[:80].strip()
    return k[1], " ".join(x for x in (k[0], text.split()[1], note) if x)


def as_user(u, fn, *args):
    """fn'i hesabın kendi uid/gid'i ile ayrı süreçte koşar; sonuç JSON'dur. Hata metni {'hata': …} olarak döner."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(r)
            if os.geteuid() == 0 and u.pw_uid != 0:
                os.setgroups([])
                os.setgid(u.pw_gid)
                os.setuid(u.pw_uid)
            os.umask(0o077)
            try:
                out = fn(ROOT + u.pw_dir, *args)
            except OSError as e:
                out = {"hata": e.strerror or str(e)}
            with os.fdopen(w, "w", encoding="utf-8") as f:
                json.dump(out, f)
            code = 0
        finally:
            os._exit(code)
    os.close(w)
    with os.fdopen(r, encoding="utf-8") as f:
        text = f.read()
    os.waitpid(pid, 0)
    return json.loads(text) if text else {"hata": "okunamadı"}


def read_keys(home):
    try:
        fd = os.open(home + "/.ssh/authorized_keys", os.O_RDONLY | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return {"satirlar": []}
    with os.fdopen(fd, encoding="utf-8", errors="surrogateescape") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return {"hata": "authorized_keys düz dosya değil"}
        text = f.read(MAX_FILE + 1)
    if len(text) > MAX_FILE:
        return {"hata": "authorized_keys çok büyük"}
    return {"satirlar": text.splitlines()}


def write_keys(home, lines):
    d, path = home + "/.ssh", home + "/.ssh/authorized_keys"
    if not os.path.isdir(d):
        os.mkdir(d, 0o700)
    if os.path.islink(path):
        return {"hata": "authorized_keys bir bağ; elle düzenleyin"}
    mode = stat.S_IMODE(os.stat(path).st_mode) if os.path.exists(path) else 0o600
    tmp = "%s.keylab-%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("".join(x + "\n" for x in lines))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode & 0o755)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return {}


# ---- hesapların durumu ----
def limits():
    lo, hi = 1000, 60000
    try:
        with open(ROOT + "/etc/login.defs", encoding="utf-8", errors="replace") as f:
            for x in f:
                w = x.split()
                if len(w) > 1 and w[0] in ("UID_MIN", "UID_MAX") and w[1].isdigit():
                    lo, hi = (int(w[1]), hi) if w[0] == "UID_MIN" else (lo, int(w[1]))
    except OSError:
        pass
    return lo, hi


def shadow():
    out = {}
    with open(ROOT + "/etc/shadow", encoding="utf-8", errors="replace") as f:
        for x in f:
            w = x.rstrip("\n").split(":")
            if len(w) >= 8:
                out[w[0]] = (w[1], w[7])
    return out


def login_shell(shell):
    return os.path.basename(shell or "sh") not in ("nologin", "false", "sync", "shutdown", "halt")


def last_logins(names):
    """Son başarılı giriş (epoch): lastlog2 veritabanı, eski lastlog dosyası ve sshd günlüğü; hangisi yeniyse."""
    out = {}

    def seen(name, when):
        if name in names and when > out.get(name, 0):
            out[name] = int(when)

    db = ROOT + "/var/lib/lastlog/lastlog2.db"
    if os.path.exists(db):
        try:
            import sqlite3
            c = sqlite3.connect("file:%s?mode=ro" % db, uri=True, timeout=5)
            for name, when in c.execute("SELECT Name, Time FROM Lastlog2"):
                seen(name, int(when or 0))
            c.close()
        except Exception:  # noqa: BLE001 - yalnız bilgi; öbür kaynaklar kalır
            pass
    try:
        with open(ROOT + "/var/log/lastlog", "rb") as f:
            for name, uid in names.items():
                f.seek(uid * 292)
                b = f.read(4)
                if len(b) == 4:
                    seen(name, struct.unpack("=I", b)[0])
    except OSError:
        pass
    rc, text = run("journalctl", "-q", "--no-pager", "-o", "short-unix", "-t", "sshd", "-t", "sshd-session", "-g", "^Accepted ", "-n", "3000")
    if rc == 0:
        for x in text.splitlines():
            m = re.match(r"(\d+)\.\d+ .*?: Accepted \S+ for (\S+) from ", x)
            if m:
                seen(m[2], int(m[1]))
    return out


def sudo_right(name, groups):
    """(tam|sinirli|bilinmiyor|'', grup|kural|''). Yetkiyi sudo'nun kendisi söyler; grup yalnız nereden geldiğini gösterir."""
    in_group = ADMIN in groups
    rc, out = run("sudo", "-n", "-l", "-U", name)
    if rc == 127:
        return "", ""
    if FULL.search(out):
        return "tam", "grup" if in_group else "kural"
    if "may run the following" in out:
        return "sinirli", "kural"
    if "not allowed" in out or "may not run" in out:
        return "", ""
    return ("tam", "grup") if in_group else ("bilinmiyor", "")


class Accounts:
    def __init__(self, cfg):
        # sudo bağlanan hesabı kendisi söyler; envanterdeki ansible_become görevin `become: false` ayarını ezip "ben"i root gösterebilir
        self.me, self.my_key = os.environ.get("SUDO_USER") or cfg.get("ben") or "", cfg.get("benim_anahtar") or ""
        self.lo, self.hi = limits()
        self.shadow = shadow()
        self.users = {}
        today = time.time() / 86400
        for u in pwd.getpwall():
            kind = "root" if u.pw_uid == 0 else "kisi" if self.lo <= u.pw_uid <= self.hi else "sistem"
            if kind == "sistem" and not login_shell(u.pw_shell) or u.pw_name in self.users:
                continue
            pw, expire = self.shadow.get(u.pw_name, ("*", ""))
            groups = {g.gr_name for g in grp.getgrall() if u.pw_name in g.gr_mem or g.gr_gid == u.pw_gid}
            self.users[u.pw_name] = {"pw": u, "sinif": kind, "parola": "yok" if pw == "" else "kapali" if pw[0] in "!*" else "var",
                                     "kilitli": expire.lstrip("-").isdigit() and 0 <= int(expire) <= today, "grup": groups}

    def sudo(self, name):
        u = self.users[name]
        if "sudo" not in u:
            u["sudo"] = ("tam", "root") if u["pw"].pw_uid == 0 else sudo_right(name, u["grup"])
        return u["sudo"]

    def keys(self, name):
        """(anahtarlar, hata). Anahtar: (tür, parmak izi, açıklama, seçenekli)."""
        got = as_user(self.users[name]["pw"], read_keys)
        if "hata" in got:
            return [], got["hata"]
        seen, out = set(), []
        for x in got["satirlar"]:
            k = key_parts(x)
            if k and k[1] not in seen:
                seen.add(k[1])
                out.append(k[:4])
        return out, ""

    def key_locked(self, name, fp):
        """Bağlanan hesabın KeyLab anahtarı; hangisi olduğu bilinmiyorsa hepsi korunur."""
        return name == self.me and self.my_key in ("", fp)

    def admins(self):
        """Kilitsiz, tam yetkili ve giriş yolu olan hesaplar (root hariç: SSH ile girişi genelde kapalıdır)."""
        return {n for n, u in self.users.items() if u["sinif"] == "kisi" and not u["kilitli"] and self.sudo(n)[0] == "tam" and (u["parola"] == "var" or self.keys(n)[0])}


def sshd():
    rc, out = run("sshd", "-T", env={"PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"})
    conf = {}
    for x in out.splitlines() if rc == 0 else []:
        k, _, v = x.partition(" ")
        conf[k.lower()] = conf[k.lower()] + " " + v if k.lower() in conf else v
    return conf


# ---- değişiklik ----
def check_target(acc, cfg):
    name, op = cfg.get("ad") or "", cfg.get("islem") or ""
    u = acc.users.get(name)
    if not u:
        sys.exit("hesap bu sunucuda yok ya da sistem hesabı; listeyi yeniden okuyun")
    if u["sinif"] != "kisi" or u["pw"].pw_uid == 0:
        sys.exit("root ve sistem hesapları buradan değiştirilmez")
    if (name == acc.me or u["pw"].pw_uid == acc.users[acc.me]["pw"].pw_uid) and op in ("sudo_al", "kilitle", "sil"):
        sys.exit("bu, KeyLab'ın bağlandığı hesap: kilitlenemez, silinemez, yönetici yetkisi alınamaz")
    if op in ("sudo_al", "kilitle") and name in acc.admins() and acc.admins() == {name}:
        sys.exit("bu, sunucudaki son yönetici hesap; önce başka bir hesaba yönetici yetkisi verin")
    return u


def plan(acc, cfg):
    """[anlatım], uygulayacak işlev. Uygun değilse nedeni yazıp çıkar."""
    op, name = cfg.get("islem") or "", cfg.get("ad") or ""
    if not NAME.fullmatch(name):
        sys.exit("hesap adı küçük harfle başlamalı; en çok 32 küçük harf, rakam, '-' ya da '_' olabilir")
    if op in ("ekle", "anahtar_ekle", "anahtar_sil"):
        files = (sshd().get("authorizedkeysfile") or ".ssh/authorized_keys").split()
        if not {".ssh/authorized_keys", "%h/.ssh/authorized_keys"} & set(files):
            sys.exit("bu sunucu SSH anahtarlarını ~/.ssh/authorized_keys dosyasından okumuyor (AuthorizedKeysFile); elle yönetin")
    if op == "ekle":
        return plan_add(acc, cfg, name)
    u = check_target(acc, cfg)
    if op in ("anahtar_ekle", "anahtar_sil"):
        return plan_key(acc, cfg, name, u, op)
    if op in ("sudo_ver", "sudo_al"):
        return plan_sudo(acc, name, u, op)
    if op == "kilitle":
        if u["kilitli"]:
            sys.exit("hesap zaten kilitli")
        return ["Kilitlenecek: %s (açık oturumları da kapanır; dosyaları kalır)" % name], lambda: lock(name, u["pw"].pw_uid)
    if op == "ac":
        if not u["kilitli"]:
            sys.exit("hesap zaten açık")
        return ["Kilidi açılacak: %s" % name], lambda: must("usermod", "-e", "", name)
    if op == "sil":
        if not u["kilitli"]:
            sys.exit("yalnız kilitli hesap silinir; önce kilitleyin")
        return ["Silinecek: %s (ev klasörü %s kalır ve yalnız root'a açılır)" % (name, u["pw"].pw_dir)], lambda: remove(acc, name, u["pw"])
    sys.exit("işlem anlaşılamadı")


def plan_add(acc, cfg, name):
    home = "/home/" + name
    for find in (pwd.getpwnam, grp.getgrnam):
        try:
            find(name)
            sys.exit("bu adda bir hesap ya da grup zaten var")
        except KeyError:
            pass
    if os.path.lexists(ROOT + home):
        sys.exit("%s zaten var (silinmiş bir hesaptan kalmış olabilir); başka ad seçin ya da klasörü sunucuda taşıyın" % home)
    _, line = new_key(cfg.get("anahtar") or "")
    admin = bool(cfg.get("sudo"))
    if admin:
        need_sudo()

    def do():
        must("useradd", "-m", "-d", home, "-s", "/bin/bash", name)
        try:
            got = as_user(pwd.getpwnam(name), write_keys, [line])
            if "hata" in got:
                sys.exit("SSH anahtarı yazılamadı: %s" % got["hata"])
            if admin:
                must("usermod", "-aG", ADMIN, name)
        except SystemExit:
            run("userdel", "-r", name)  # az önce burada açıldı, içinde kullanıcı dosyası yok
            raise
    return ["Eklenecek: %s (%s; parolasız, yalnız SSH anahtarıyla girer)" % (name, "yönetici" if admin else "normal hesap")], do


def need_sudo():
    try:
        grp.getgrnam(ADMIN)
    except KeyError:
        sys.exit("bu sunucuda 'sudo' grubu yok; önce sudo paketini kurun")
    if not shutil.which("sudo"):
        sys.exit("bu sunucuda sudo kurulu değil")


def plan_key(acc, cfg, name, u, op):
    got = as_user(u["pw"], read_keys)
    if "hata" in got:
        sys.exit("SSH anahtarları okunamadı: %s" % got["hata"])
    lines = got["satirlar"]
    prints = [(key_parts(x) or (None, None))[1] for x in lines]
    if op == "anahtar_ekle":
        fp, line = new_key(cfg.get("anahtar") or "")
        if fp in prints:
            sys.exit("bu anahtar hesapta zaten var")
        after, text = lines + [line], "Eklenecek anahtar: %s → %s" % (fp, name)
    else:
        fp = cfg.get("parmakizi") or ""
        if not PRINT.fullmatch(fp) or fp not in prints:
            sys.exit("anahtar hesapta bulunamadı; listeyi yeniden okuyun")
        if acc.key_locked(name, fp):
            sys.exit("KeyLab bu hesaba bu anahtarla bağlanıyor; silinemez" if acc.my_key else "KeyLab'ın hangi anahtarla bağlandığı bilinmiyor; bu hesabın anahtarları silinemez")
        if len(set(filter(None, prints))) == 1 and u["parola"] != "var" and acc.admins() == {name}:
            sys.exit("bu, son yönetici hesabın tek giriş yolu; önce başka bir anahtar ekleyin")
        after, text = [x for x, p in zip(lines, prints) if p != fp], "Silinecek anahtar: %s (%s)" % (fp, name)

    def do():
        res = as_user(u["pw"], write_keys, after)
        if "hata" in res:
            sys.exit("SSH anahtarı yazılamadı: %s" % res["hata"])
    return [text], do


def plan_sudo(acc, name, u, op):
    right, source = acc.sudo(name)
    if op == "sudo_ver":
        need_sudo()
        if right == "tam":
            sys.exit("hesabın yönetici yetkisi zaten var")
        return ["Yönetici yetkisi verilecek: %s" % name], lambda: must("usermod", "-aG", ADMIN, name)
    if ADMIN not in u["grup"]:
        sys.exit("yetki sudo grubundan değil, sudoers dosyasındaki bir kuraldan geliyor; elle düzenleyin" if right else "hesabın yönetici yetkisi zaten yok")
    if u["pw"].pw_gid == grp.getgrnam(ADMIN).gr_gid:
        sys.exit("hesabın birincil grubu sudo; elle düzenleyin")

    def do():
        must("gpasswd", "-d", name, ADMIN)
        left = sudo_right(name, set())[0]
        if left in ("tam", "sinirli"):
            sys.exit("hesap sudo grubundan çıktı ama yetkisi sürüyor: sudoers dosyasında ayrı bir kural var; elle düzenleyin")
    return ["Yönetici yetkisi alınacak: %s" % name], do


def end_sessions(name, uid):
    run("loginctl", "terminate-user", name)
    for sig in ("-TERM", "-KILL"):
        if run("pkill", sig, "-U", str(uid))[0] != 0:
            return
        time.sleep(1)


def lock(name, uid):
    must("usermod", "-e", "1970-01-02", name)
    end_sessions(name, uid)


def remove(acc, name, u):
    end_sessions(name, u.pw_uid)
    must("userdel", name)
    # uid yeniden kullanılabilir: klasör yeni bir hesaba geçmesin
    home = ROOT + u.pw_dir
    try:
        st = os.lstat(home)
        shared = any(o["pw"].pw_dir == u.pw_dir for n, o in acc.users.items() if n != name)
        if stat.S_ISDIR(st.st_mode) and st.st_uid == u.pw_uid and not shared and os.stat(os.path.dirname(home)).st_uid == os.geteuid():
            os.chown(home, os.geteuid(), os.getegid(), follow_symlinks=False)
            os.chmod(home, 0o700)
    except OSError as e:
        print("Uyarı: ev klasörü root'a alınamadı: %s" % e.strerror)


def verify(cfg):
    """Sonuç komutların çıkış kodundan değil, sunucunun yeni durumundan doğrulanır."""
    acc, op, name = Accounts(cfg), cfg["islem"], cfg["ad"]
    u = acc.users.get(name)
    if op == "sil":
        ok = u is None
    elif not u:
        ok = False
    elif op in ("kilitle", "ac"):
        ok = u["kilitli"] == (op == "kilitle")
    elif op in ("sudo_ver", "sudo_al"):
        ok = (acc.sudo(name)[0] == "tam") == (op == "sudo_ver")
    else:
        prints = [k[1] for k in acc.keys(name)[0]]
        ok = cfg["parmakizi"] not in prints if op == "anahtar_sil" else new_key(cfg["anahtar"])[0] in prints
        ok = ok and (op != "ekle" or (acc.sudo(name)[0] == "tam") == bool(cfg.get("sudo")))
    if not ok:
        sys.exit("değişiklik sunucuda doğrulanamadı; listeyi yeniden okuyun")


def row(tur, *cells):
    print("\t".join(re.sub(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", " ", str(x)) for x in (tur, *cells, *[""] * (10 - len(cells)))))


def read(cfg):
    acc, conf = Accounts(cfg), sshd()
    names = sorted(acc.users, key=lambda n: ({"kisi": 0, "root": 1, "sistem": 2}[acc.users[n]["sinif"]], n))
    print("tur\tad\tdeger\tsinif\tsudo\tkaynak\tparola\tkilitli\tson\tisaret\tmetin")
    row("meta", "okundu", int(time.time()))
    row("meta", "ben", acc.me)
    row("meta", "kesildi", int(len(names) > MAX_USERS))
    row("meta", "sudo_kurulu", int(bool(shutil.which("sudo"))))
    row("meta", "ssh_sinirli", int(bool(conf.get("allowusers") or conf.get("allowgroups"))))
    row("meta", "iki_adim", int("keyboard-interactive" in conf.get("authenticationmethods", "")))
    last = last_logins({n: u["pw"].pw_uid for n, u in acc.users.items()})
    admins = acc.admins()
    for n in names[:MAX_USERS]:
        u = acc.users[n]
        keys, err = acc.keys(n)
        marks = [m for m, on in (("ben", n == acc.me), ("son_yonetici", admins == {n}), ("anahtar_okunamadi", err)) if on]
        row("hesap", n, u["pw"].pw_uid, u["sinif"], *acc.sudo(n), u["parola"], int(u["kilitli"]), last.get(n, ""), ",".join(marks), u["pw"].pw_dir)
        for kind, fp, note, opts in keys[:MAX_KEYS]:
            row("anahtar", n, fp, kind, "", "", "", "", "", ",".join(m for m, on in (("korumali", acc.key_locked(n, fp)), ("secenekli", opts)) if on), note)


def main():
    cfg = json.loads(sys.argv[1])
    if cfg["is"] == "oku":
        return read(cfg)
    acc = Accounts(cfg)
    if acc.me not in acc.users:
        sys.exit("bağlanan hesap belirlenemedi; kendi erişiminiz korunamaz")
    lines, do = plan(acc, cfg)
    if cfg["is"] == "uygula":
        do()
        verify(cfg)
    else:
        print("\n".join(lines))


main()
