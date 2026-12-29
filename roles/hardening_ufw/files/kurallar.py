"""ufw kurallarını okuma ve tek kural ekleme/silme/değiştirme. Sunucuda root olarak `python3 -I - '<json>'` ile koşar.
Girdi: is (oku|denetle|uygula), ssh (SSH_CONNECTION), sil (kural kimliği), ekle (kural), aciklama, ayar (ayarlardan gelen ufw kuralları).
oku: TSV yazar (docs/duvar-kurallari-sema.md). denetle: hiçbir şeye dokunmaz, değişikliği anlatır ya da nedenini söyleyip durur. uygula: aynı denetimden sonra yazar.
Erişim koruması: bağlı olan adresten SSH portuna giden yol, ufw'nin kendi sırasıyla (ilk eşleşen kural) değişiklikten SONRAKİ kurallarla yürütülür;
şimdi açık olup sonra kapanacaksa durulur. Gerçek yeni bağlantı denemesi ve geri alma sayacı bunun üstüne playbook'tadır."""
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

ETC = os.environ.get("KURALLAR_ETC", "/etc/ufw")  # yalnız testler değiştirir
MAX = 400
ACTIONS = ("allow", "deny", "reject", "limit")
ADD = re.compile(r"(allow|deny|reject|limit) (in|out) from (\S+) to (\S+) port (any|\d{1,5}(?::\d{1,5})?) proto (any|tcp|udp)")
NOTE = re.compile(r"[\w .,:/()+-]{0,60}")
KNOCK_NOTE = "access2fa"  # iki adımlı giriş/knock kapısının kuralı: burada değiştirilmez


def run(*argv):
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env={**os.environ, "LC_ALL": "C.UTF-8"})
    except FileNotFoundError:
        return None, ""
    except subprocess.TimeoutExpired:
        return 1, "zaman aşımı"
    return r.returncode, r.stdout + r.stderr


def network(text):
    """'any' ve bütün adresler None olur."""
    if text in ("any", "Anywhere"):
        return None
    n = ipaddress.ip_network(text, strict=False)
    return n if n.prefixlen else None


def has(net, addr):
    return net is None or (net.version == addr.version and addr in net)


def has_port(ports, port):
    if ports == "any":
        return True
    for part in ports.split(","):
        lo, _, hi = part.partition(":")
        if lo.isdigit() and int(lo) <= port <= int(hi or lo):
            return True
    return False


def parse_added(line):
    """`ufw show added` satırı → kural. Tanınmayan biçim 'ozel' kalır: gösterilir ve silinebilir, düzenlenemez."""
    try:
        w = shlex.split(line)[1:]
    except ValueError:
        return None
    note = ""
    if len(w) > 2 and w[-2] == "comment":
        note, w = w[-1], w[:-2]
    text = " ".join(shlex.quote(x) for x in w)
    r = {"id": hashlib.sha256(text.encode()).hexdigest()[:12], "metin": text, "argv": w, "aciklama": note, "yon": "in", "from": "any", "to": "any",
         "port": "any", "proto": "any", "ozel": False}
    route = w[:1] == ["route"]
    w = w[1:] if route else w[:]
    if not w or w[0] not in ACTIONS:
        return None
    r["eylem"], w = w[0], w[1:]
    r["ozel"] = route
    if w and w[0] in ("in", "out"):
        r["yon"], w = w[0], w[1:]
    if len(w) == 1:
        m = re.fullmatch(r"([\d:,]+)(?:/(tcp|udp))?", w[0])
        if m:
            r["port"], r["proto"], w = m[1], m[2] or "any", []
    while len(w) >= 2 and w[0] in ("from", "to", "port", "proto"):
        key, val, w = w[0], w[1], w[2:]
        r[key] = val
        if key == "from" and w[:1] == ["port"]:  # kaynak portu
            r["ozel"] = True
            w = w[2:]
    r["ozel"] = r["ozel"] or bool(w)
    try:
        r["from"], r["to"] = (str(network(r[k]) or "any") for k in ("from", "to"))
    except ValueError:
        r["ozel"] = True
    return r


def added():
    rc, out = run("ufw", "show", "added")
    if rc is None:
        return []
    if rc != 0:
        sys.exit("ufw kuralları okunamadı")
    return [r for r in (parse_added(x) for x in out.splitlines() if x.startswith("ufw ")) if r]


def key(r):
    """Aynı kural mı (açıklama hariç)."""
    return (r["eylem"], *shape(r))


def shape(r):
    return (r["metin"],) if r["ozel"] else (r["yon"], r["from"], r["to"], r["port"], r["proto"])


def tuples(version):
    """ufw'nin dosyasındaki gerçek sıra; uygulama profilleri burada porta çevrilmiş durur."""
    out = []
    try:
        with open("%s/user%s.rules" % (ETC, "6" if version == 6 else ""), encoding="utf-8", errors="replace") as f:
            lines = [x.split()[3:] for x in f if x.startswith("### tuple ### ")]
    except OSError:
        return out
    for w in lines:
        w = [x for x in w if not x.startswith("comment=")]
        if len(w) not in (7, 9):
            continue
        try:
            t = {"eylem": w[0].split("_")[0], "proto": w[1], "port": w[2], "to": network(w[3]), "sport": w[4], "from": network(w[5]), "yon": w[-1]}
        except ValueError:
            continue
        t["app"] = w[6].replace("%20", " ") if len(w) == 9 and w[6] != "-" else ""
        out.append(t)
    return out


def same(t, r):
    """Dosyadaki satır, listedeki kurala mı ait?"""
    if r["ozel"]:
        w = r["argv"]
        if t["app"]:
            return t["app"] in w and w[0] == t["eylem"]
        if "on" in w and w[0] != "route":
            iface = w[w.index("on") + 1]
            rest = parse_added(shlex.join(["ufw"] + w[:w.index("on")] + w[w.index("on") + 2:]))
            return bool(rest) and not rest["ozel"] and same({**t, "yon": t["yon"].split("_")[0]}, rest) and t["yon"].endswith("_" + iface)
        return False
    return (t["eylem"], t["yon"], t["port"], t["proto"], t["sport"], str(t["from"] or "any"), str(t["to"] or "any")) == (r["eylem"], r["yon"], r["port"], r["proto"], "any", r["from"], r["to"])


class Client:
    """Bu oturumun geldiği adres ve bağlandığı SSH portu."""

    def __init__(self, conn):
        f = conn.split()
        if len(f) != 4:
            sys.exit("SSH_CONNECTION okunamadı: kendi SSH erişiminiz korunamaz")
        self.addr, self.server = (ipaddress.ip_address(x.split("%")[0]) for x in (f[0], f[2]))
        self.addr, self.server = (getattr(x, "ipv4_mapped", None) or x for x in (self.addr, self.server))
        self.port = int(f[3])
        m = re.search(r"^\d+: (\S+)\s+inet6? %s/" % re.escape(str(self.server)), run("ip", "-o", "addr")[1], re.M)
        self.iface = m[1].split("@")[0] if m else ""

    def reaches(self, rules, default):
        """İlk eşleşen kural karar verir. Kesin bilinemeyen koşulda (kaynak portu) izin yok, engel var sayılır."""
        for t in rules:
            allow = t["eylem"] in ("allow", "limit")
            direction, _, iface = t["yon"].partition("_")
            if direction != "in" or (iface and iface != self.iface) or (allow and t["sport"] != "any"):
                continue
            if t["proto"] in ("tcp", "any") and has_port(t["port"], self.port) and has(t["from"], self.addr) and has(t["to"], self.server):
                return allow
        return default == "allow"


def state():
    rc, out = run("ufw", "status", "verbose")
    m = re.search(r"^Default: (\w+) \(incoming\), (\w+) \(outgoing\)", out, re.M)
    return {"kurulu": rc is not None, "acik": bool(re.search(r"^Status: active", out, re.M)), "gelen": m[1] if m else "", "giden": m[2] if m else ""}


def wanted(text, note):
    m = ADD.fullmatch(text)
    if not m:
        sys.exit("kural anlaşılamadı: allow|deny|reject|limit in|out from <adres|any> to <adres|any> port <port|baş:son|any> proto <tcp|udp|any>")
    act, way, src, dst, port, proto = m.groups()
    try:
        a, b = network(src), network(dst)
    except ValueError:
        sys.exit("adres geçersiz: IPv4/IPv6 adresi, ağ (192.0.2.0/24) ya da any olmalı")
    if a and b and a.version != b.version:
        sys.exit("kaynak ve hedef aynı türden olmalı (ikisi de IPv4 ya da IPv6)")
    if port != "any":
        lo, _, hi = port.partition(":")
        if not (1 <= int(lo) <= 65535 and (not hi or int(lo) < int(hi) <= 65535)):
            sys.exit("port 1-65535 arasında olmalı; aralıkta ilk sayı küçük olmalı")
        port = str(int(lo)) + (":" + str(int(hi)) if hi else "")
        if hi and proto == "any":
            sys.exit("port aralığı için tcp ya da udp seçin")
    elif not a and not b:
        sys.exit("hem adres hem port 'any' olamaz: bütün trafiği açar ya da keser")
    if act == "limit" and way == "out":
        sys.exit("hız sınırı yalnız gelen trafik için kullanılabilir")
    if not NOTE.fullmatch(note) or note == KNOCK_NOTE:
        sys.exit("açıklama en çok 60 karakter olabilir; tırnak ve özel işaret kullanılamaz")
    src, dst = str(a or "any"), str(b or "any")
    body = [act, way, "from", src, "to", dst] + (["port", port] if port != "any" else []) + (["proto", proto] if proto != "any" else [])
    return {"id": "", "metin": " ".join(body), "argv": body, "eylem": act, "yon": way, "from": src, "to": dst, "port": port, "proto": proto, "aciklama": note, "ozel": False,
            "net": (a, b)}


def as_tuple(r):
    return {"eylem": r["eylem"], "proto": r["proto"], "port": r["port"], "to": r["net"][1], "sport": "any", "from": r["net"][0], "yon": r["yon"], "app": ""}


def blocks(r):
    return r["eylem"] in ("deny", "reject")


def plan(cfg, client, rules, st):
    """(silinecek kural | None, eklenecek kural | None, komutlar). Uygun değilse nedeni yazıp çıkar."""
    if not st["kurulu"] or not st["acik"]:
        sys.exit("güvenlik duvarı (ufw) bu sunucuda açık değil; önce sertleştirmeyi uygulayın")
    old = new = None
    if cfg.get("sil"):
        old = next((r for r in rules if r["id"] == cfg["sil"]), None)
        if not old:
            sys.exit("silinecek kural sunucuda bulunamadı; kurallar değişmiş olabilir, yeniden okuyun")
        if old["aciklama"] == KNOCK_NOTE:
            sys.exit("bu kural port knocking'e ait; İki adımlı giriş kartından yönetilir")
    if cfg.get("ekle"):
        new = wanted(cfg["ekle"], cfg.get("aciklama") or "")
        twin = next((r for r in rules if shape(r) == shape(new) and r is not old), None)
        if twin and twin["aciklama"] == KNOCK_NOTE:
            sys.exit("bu kural port knocking'e ait; İki adımlı giriş kartından yönetilir")
        if twin:
            sys.exit("aynı port ve adres için zaten bir kural var; onu düzenleyin")
    if not old and not new:
        sys.exit("ne eklenecek ne silinecek kural verildi")
    if old and new and key(old) == key(new) and old["aciklama"] == new["aciklama"]:
        sys.exit("kural zaten böyle; değişiklik yok")

    # yalnız açıklama değişiyorsa ya da engel izne dönüyorsa kural YERİNDE kalır (sıra değişmez); öbür değişiklikte silinip yeniden eklenir
    in_place = bool(old and new and shape(old) == shape(new) and new["aciklama"] and (old["eylem"] == new["eylem"] or not blocks(new)))
    cmds = []
    if old and not in_place:
        w = old["argv"]
        cmds.append(["ufw", "--force", "route", "delete"] + w[1:] if w[0] == "route" else ["ufw", "--force", "delete"] + w)
    if new:
        # engel izinlerden önce gelmeli, yoksa ilk eşleşen izin geçerli olur
        cmds.append(["ufw"] + (["prepend"] if blocks(new) and not in_place else []) + new["argv"] + (["comment", new["aciklama"]] if new["aciklama"] else []))

    now = tuples(client.addr.version)
    after = [t for t in now if not (old and not in_place and same(t, old))]
    if in_place:
        after = [as_tuple(new) if same(t, old) else t for t in after]
    elif new and all(n is None or n.version == client.addr.version for n in new["net"]):
        after = [as_tuple(new)] + after if blocks(new) else after + [as_tuple(new)]
    if client.reaches(now, st["gelen"]) and not client.reaches(after, st["gelen"]):
        sys.exit("bu değişiklik sizin SSH erişiminizi keserdi (adresiniz %s, port %d)" % (client.addr, client.port))
    return old, new, cmds


def apply(cfg, client):
    before = added()
    old, new, cmds = plan(cfg, client, before, state())
    for argv in cmds:
        rc, out = run(*argv)
        if rc != 0:
            sys.exit("ufw komutu başarısız: %s: %s" % (shlex.join(argv), " ".join(out.split())[:300]))
    # ufw olmayan kuralı silerken de 0 döner: sonuç kendi listesinden doğrulanır
    left = added()
    if old and any(r["id"] == old["id"] for r in left) and not (new and key(new) == key(old)):
        sys.exit("kural silinemedi: %s" % old["metin"])
    if new and not any(key(r) == key(new) and r["aciklama"] == new["aciklama"] for r in left):
        sys.exit("kural eklenemedi: %s" % new["metin"])
    others = {key(r) for r in before} - {key(old) if old else None, key(new) if new else None}
    if others - {key(r) for r in left}:
        sys.exit("başka bir kural da değişti")
    if not state()["acik"]:
        sys.exit("ufw değişiklikten sonra kapandı")


def row(tur, *cells):
    print("\t".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(x)) for x in (tur, *cells, *[""] * (10 - len(cells)))))


def listeners():
    for line in run("ss", "-H", "-tulnp")[1].splitlines():
        f = line.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        addr, _, port = f[4].rpartition(":")
        m = re.search(r'"([^"]{1,40})"', line)
        if port.isdigit():
            yield f[0], int(port), addr.strip("[]").split("%")[0], m[1] if m else ""


def read(cfg, client):
    st = state()
    rules = added() if st["kurulu"] else []
    print("tur\tid\teylem\tyon\tkaynak\thedef\tport\tproto\taciklama\tisaret\tmetin")
    row("meta", "okundu", int(time.time()))
    for k in ("kurulu", "acik"):
        row("meta", k, int(st[k]))
    for k in ("gelen", "giden"):
        row("meta", k, st[k])
    now = tuples(client.addr.version)
    open_now = client.reaches(now, st["gelen"])
    row("meta", "ssh", client.port, "", client.addr)
    row("meta", "kesildi", int(len(rules) > MAX))
    own = {key(r) for r in (parse_added("ufw " + x) for x in cfg.get("ayar") or []) if r}
    for r in rules[:MAX]:
        flags = []
        if r["aciklama"] == KNOCK_NOTE or (open_now and not client.reaches([t for t in now if not same(t, r)], st["gelen"])):
            flags.append("korumali")
        if key(r) in own:
            flags.append("ayar")
        if r["ozel"]:
            flags.append("ozel")
        row("kural", r["id"], r["eylem"], r["yon"], r["from"], r["to"], r["port"], r["proto"], r["aciklama"], ",".join(flags), r["metin"])
    for proto, port, addr, name in sorted(set(listeners()))[:MAX]:
        row("dinleyen", "", "", "", addr, "", port, proto, name)


def main():
    cfg = json.loads(sys.argv[1])
    client = Client(cfg.get("ssh") or "")
    if cfg["is"] == "oku":
        return read(cfg, client)
    if cfg["is"] == "uygula":
        return apply(cfg, client)
    old, new, _ = plan(cfg, client, added(), state())
    for title, r in (("Silinecek", old), ("Eklenecek", new)):
        if r:
            print("%s: %s%s" % (title, r["metin"], " (%s)" % r["aciklama"] if r["aciklama"] else ""))


main()
