# Proxmox sunucusunda sanal makine: okur, tek Ubuntu Server VM'i açar, kurulumu bitince ISO'ları çıkarır. Şema ve kurallar: docs/sanal-makine-sema.md
# Betik ve isteği (ISTEK, JSON metni) stdin'den gelir: parola ne komut satırında ne günlükte görünür. Hiçbir VM silinmez, var olan VM'e dokunulmaz.
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

KOK = os.environ.get("SANAL_MAKINE_ROOT", "")            # yalnız test
ETIKET, VG, GB = "keylab-vm", "sistem", 1024 ** 3
os.environ["LC_ALL"] = "C"
os.umask(0o077)

AD = re.compile(r"[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?")
KULLANICI = re.compile(r"[a-z][a-z0-9_-]{0,31}")
DEPO = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}")
KOPRU = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,14}")
ISO = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}:iso/[A-Za-z0-9_.+-]{1,200}\.iso")
UBUNTU = re.compile(r"ubuntu-[0-9.]+-live-server-amd64[A-Za-z0-9_.+-]*\.iso")
ANAHTAR = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]{40,}={0,3})")
# bölüm: (ad, bağlama noktası, en az GB). EFI (1) ve /boot (2) sabittir.
BOLUM = [("root", "/", 10), ("var", "/var", 8), ("log", "/var/log", 1), ("audit", "/var/log/audit", 1), ("vartmp", "/var/tmp", 1), ("home", "/home", 1), ("swap", "", 1)]
SABIT = 3
RESERVED = {"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "backup", "list", "irc", "nobody", "admin", "sshd", "adm", "sudo"}


class Hata(Exception):
    pass


def kos(*a, stdin=None, sure=60):
    try:
        p = subprocess.run(list(a), input=stdin, capture_output=True, text=True, errors="replace", timeout=sure)
    except FileNotFoundError:
        raise Hata("%s komutu yok. Bu işlem yalnız Proxmox sunucusunda çalışır." % a[0])
    except subprocess.TimeoutExpired:
        raise Hata("%s %d saniyede yanıt vermedi." % (a[0], sure))
    return p.returncode, p.stdout, p.stderr


def sebep(err):
    return (err.strip().splitlines() or ["neden bildirilmedi"])[-1][:300]


def api(yol, *a):
    rc, out, err = kos("pvesh", "get", yol, *a, "--output-format", "json")
    if rc:
        raise Hata("Proxmox yanıtı alınamadı (%s): %s" % (yol, sebep(err)))
    try:
        return json.loads(out)
    except ValueError:
        raise Hata("Proxmox yanıtı anlaşılamadı (%s)." % yol)


def dugum():
    return os.environ.get("SANAL_MAKINE_DUGUM") or os.uname().nodename.split(".")[0]


def oku_dosya(yol):
    try:
        with open(KOK + yol, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def anahtar_izi(satir):
    """"tür gövde …" → SHA256 parmak izi; okunamazsa boş."""
    f = str(satir).split()
    try:
        return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(f[1], validate=True)).digest()).decode().rstrip("=")
    except (IndexError, ValueError):
        return ""


def ortam():
    """Yeni VM için gereken her şey: depolar, ISO'lar, köprüler, sınırlar."""
    d, o = dugum(), {"depo": {}, "iso": [], "ag": []}
    for s in api("/nodes/%s/storage" % d):
        ad, tur = str(s.get("storage", "")), str(s.get("content", "")).split(",")
        if not s.get("active") or not DEPO.fullmatch(ad):
            continue
        if "images" in tur:
            o["depo"][ad] = (int(s.get("avail") or 0) // GB, int(s.get("total") or 0) // GB)
        if "iso" in tur:
            for i in api("/nodes/%s/storage/%s/content" % (d, ad), "--content", "iso"):
                v = str(i.get("volid", ""))
                if ISO.fullmatch(v) and UBUNTU.fullmatch(v.split("/", 1)[1]):
                    o["iso"].append(v)
    o["ag"] = sorted(str(n.get("iface", "")) for n in api("/nodes/%s/network" % d, "--type", "any_bridge") if KOPRU.fullmatch(str(n.get("iface", ""))))
    m = re.search(r"^MemTotal:\s+(\d+) kB", oku_dosya("/proc/meminfo"), re.M)
    o["bellek"] = int(m.group(1)) // 1024 ** 2 if m else 0
    o["cekirdek"] = len(re.findall(r"^processor\s*:", oku_dosya("/proc/cpuinfo"), re.M))
    o["kvm"] = os.path.exists(KOK + "/dev/kvm")
    o["kume"] = os.path.exists(KOK + "/etc/pve/corosync.conf")
    return o


def istek_coz(metin):
    """`ad=web1 cekirdek=2 …` → sözlük; bilinmeyen, eksik ya da yinelenen alan reddedilir."""
    alanlar = ["no", "ad", "kullanici", "tur", "cekirdek", "bellek", "disk", "depo", "iso", "ag"] + [b[0] for b in BOLUM]
    v = {}
    for parca in metin.split():
        k, esit, deger = parca.partition("=")
        if not esit or k not in alanlar or k in v or not deger:
            raise Hata("İstek anlaşılamadı: %s" % parca[:60])
        v[k] = deger
    eksik = [a for a in alanlar if a not in v]
    if eksik:
        raise Hata("İstekte eksik alan var: %s" % ", ".join(eksik))
    for k in ["no", "cekirdek", "bellek", "disk"] + [b[0] for b in BOLUM]:
        if not re.fullmatch(r"[1-9][0-9]{0,8}", v[k]):
            raise Hata("%s pozitif bir tam sayı olmalı." % k)
        v[k] = int(v[k])
    if not AD.fullmatch(v["ad"]):
        raise Hata("VM adı küçük harf, rakam ve tireden oluşmalı.")
    if not KULLANICI.fullmatch(v["kullanici"]) or v["kullanici"] in RESERVED:
        raise Hata("Bu kullanıcı adı kullanılamaz: %s" % v["kullanici"][:40])
    if v["tur"] not in ("docker", "sunucu"):
        raise Hata("Tür docker ya da sunucu olmalı.")
    if not DEPO.fullmatch(v["depo"]) or not KOPRU.fullmatch(v["ag"]) or not ISO.fullmatch(v["iso"]):
        raise Hata("Depo, ağ ya da ISO adı geçersiz.")
    if not 100 <= v["no"] <= 999999999:
        raise Hata("VM numarası 100 ya da daha büyük olmalı.")
    if v["bellek"] < 2:
        raise Hata("Ubuntu kurulumu için en az 2 GB bellek gerekir.")
    if not 60 <= v["disk"] <= 2000:
        raise Hata("Disk 60 ile 2000 GB arasında olmalı.")
    for ad, yol, az in BOLUM:
        if v[ad] < az:
            raise Hata("%s en az %d GB olmalı." % (yol or "swap", az))
    v["bos"] = v["disk"] - SABIT - sum(v[b[0]] for b in BOLUM)
    if v["bos"] < 1:
        raise Hata("Bölümler diske sığmıyor: en az 1 GB boş kalmalı.")
    return v


def denetle(i):
    v = istek_coz(str(i.get("istek", "")))
    if not ANAHTAR.fullmatch(str(i.get("anahtar", ""))):
        raise Hata("SSH açık anahtarı geçersiz (tür ve gövde, açıklamasız tek satır).")
    o = ortam()
    if not o["kvm"]:
        raise Hata("Bu sunucuda donanım sanallaştırması (KVM) kapalı, VM çalışmaz. Proxmox'un kendisi bir VM ise dış tarafta iç içe sanallaştırmayı açın.")
    if o["kume"]:
        raise Hata("Bu Proxmox bir kümenin parçası; yalnız tek sunucu destekleniyor.")
    if v["iso"] not in o["iso"]:
        raise Hata("Ubuntu Server ISO'su bulunamadı: %s" % v["iso"])
    if v["ag"] not in o["ag"]:
        raise Hata("Ağ köprüsü yok: %s" % v["ag"])
    if v["depo"] not in o["depo"]:
        raise Hata("Depo etkin değil ya da VM diski tutamıyor: %s" % v["depo"])
    if o["depo"][v["depo"]][0] < v["disk"] + 1:                                    # +1: EFI ayar diski
        raise Hata("%s deposunda %d GB boş yer yok." % (v["depo"], v["disk"] + 1))
    if o["cekirdek"] and v["cekirdek"] > o["cekirdek"]:
        raise Hata("Bu sunucuda %d işlemci çekirdeği var." % o["cekirdek"])
    if o["bellek"] and v["bellek"] > o["bellek"]:
        raise Hata("Bu sunucuda %d GB bellek var." % o["bellek"])
    if any(m.get("name") == v["ad"] for m in api("/nodes/%s/qemu" % dugum())):
        raise Hata("%s adında bir VM zaten var." % v["ad"])
    rc, _, _ = kos("pvesh", "get", "/cluster/nextid", "--vmid", str(v["no"]))
    if rc:
        raise Hata("%d numarası dolu. Var olan VM'e dokunulmadı; yeniden okuyup deneyin." % v["no"])
    v["ayar"] = "%s:iso/keylab-ayar-%d.iso" % (v["iso"].split(":")[0], v["no"])
    v["ayar_yolu"] = ayar_yolu(v["ayar"])
    if os.path.lexists(v["ayar_yolu"]):
        raise Hata("Ayar ISO'su zaten var, üstüne yazılmadı: %s" % v["ayar"])
    return v


def ayar_yolu(birim):
    rc, out, err = kos("pvesm", "path", birim)
    yol = out.strip()
    if rc or not yol.startswith("/") or os.path.basename(yol) != birim.split("/", 1)[1]:
        raise Hata("Ayar ISO'sunun yeri bulunamadı: %s" % sebep(err))
    if not os.path.isdir(os.path.dirname(yol)):
        raise Hata("ISO klasörü yok: %s" % os.path.dirname(yol))
    return yol


def ozet_yaz(v):
    print("VM %d (%s): %d çekirdek, %d GB bellek, %d GB disk (%s), ağ %s" % (v["no"], v["ad"], v["cekirdek"], v["bellek"], v["disk"], v["depo"], v["ag"]))
    print("Kurulum: %s, kullanıcı %s, SSH yalnız anahtarla" % (v["iso"], v["kullanici"]))
    print("Bölümler (GB): /boot/efi 1, /boot 2, " + ", ".join("%s %d" % (yol or "swap", v[ad]) for ad, yol, _ in BOLUM) + ", boş %d" % v["bos"])


def autoinstall(v, ozet, anahtar):
    """Subiquity ayarı. Üst dizin alt dizinden önce bağlanır."""
    ortak = {"wipe": "superblock", "preserve": False}
    c = [{"type": "disk", "id": "disk0", "match": {"size": "largest"}, "ptable": "gpt", "wipe": "superblock-recursive", "preserve": False, "grub_device": False},
         {"type": "partition", "id": "p-efi", "device": "disk0", "number": 1, "size": "1G", "flag": "boot", "grub_device": True, **ortak},
         {"type": "partition", "id": "p-boot", "device": "disk0", "number": 2, "size": "2G", **ortak},
         {"type": "partition", "id": "p-lvm", "device": "disk0", "number": 3, "size": -1, **ortak},
         {"type": "lvm_volgroup", "id": "vg0", "name": VG, "devices": ["p-lvm"], "preserve": False},
         {"type": "format", "id": "f-efi", "volume": "p-efi", "fstype": "fat32", "preserve": False},
         {"type": "format", "id": "f-boot", "volume": "p-boot", "fstype": "ext4", "preserve": False}]
    for ad, yol, _ in BOLUM:
        c.append({"type": "lvm_partition", "id": "lv-" + ad, "name": ad, "volgroup": "vg0", "size": "%dG" % v[ad], **ortak})
        c.append({"type": "format", "id": "f-" + ad, "volume": "lv-" + ad, "fstype": "ext4" if yol else "swap", "preserve": False})
    sira = [("root", "/"), ("boot", "/boot"), ("efi", "/boot/efi")] + [(ad, yol) for ad, yol, _ in BOLUM[1:]]
    c += [{"type": "mount", "id": "m-" + ad, "device": "f-" + ad, "path": yol} for ad, yol in sira]
    return {"autoinstall": {"version": 1, "locale": "en_US.UTF-8", "keyboard": {"layout": "tr"},
                            "identity": {"hostname": v["ad"], "username": v["kullanici"], "password": ozet},
                            "ssh": {"install-server": True, "allow-pw": False, "authorized-keys": [anahtar]},
                            "packages": ["qemu-guest-agent"], "shutdown": "poweroff",
                            "storage": {"swap": {"size": 0}, "config": c}}}


def kur(i):
    parola = str(i.get("parola") or "")
    if not 12 <= len(parola) <= 200 or not parola.isprintable():
        raise Hata("Parola en az 12 karakter olmalı. Hiçbir şey yapılmadı.")
    v = denetle(i)
    rc, ozet, err = kos("openssl", "passwd", "-6", "-stdin", stdin=parola + "\n")
    if rc or not ozet.startswith("$6$"):
        raise Hata("Parola özeti üretilemedi: %s" % sebep(err))
    gecici = tempfile.mkdtemp(prefix="keylab-vm.")
    try:
        os.mkdir(gecici + "/icerik")
        with open(gecici + "/icerik/user-data", "w", encoding="utf-8") as f:       # JSON, YAML'ın alt kümesidir: kaçış sorunu olmaz
            f.write("#cloud-config\n" + json.dumps(autoinstall(v, ozet.strip(), i["anahtar"]), indent=1) + "\n")
        with open(gecici + "/icerik/meta-data", "w", encoding="utf-8") as f:
            f.write("instance-id: keylab-%d-%d\n" % (v["no"], time.time()))
        rc, _, err = kos("genisoimage", "-quiet", "-iso-level", "3", "-J", "-R", "-V", "cidata", "-o", gecici + "/ayar.iso", gecici + "/icerik")
        if rc:
            raise Hata("Ayar ISO'su üretilemedi: %s" % sebep(err))
        with open(gecici + "/ayar.iso", "rb") as kaynak:
            fd = os.open(v["ayar_yolu"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)   # bu arada oluştuysa üstüne yazılmaz
            with os.fdopen(fd, "wb") as hedef:
                shutil.copyfileobj(kaynak, hedef)
    except OSError as e:
        raise Hata("Ayar ISO'su yazılamadı: %s" % e.strerror)
    finally:
        shutil.rmtree(gecici, ignore_errors=True)
    aciklama = "keylab kullanici=%s tur=%s %s" % (v["kullanici"], v["tur"], " ".join("%s=%d" % (b[0], v[b[0]]) for b in BOLUM))
    aciklama += " anahtar=" + anahtar_izi(i["anahtar"])                              # KeyLab VM'i eklerken hangi anahtarı kullanacağını bundan bulur
    no = str(v["no"])
    rc, _, err = kos("qm", "create", no, "--name", v["ad"], "--tags", ETIKET, "--description", aciklama, "--ostype", "l26", "--machine", "q35", "--bios", "ovmf",
                     "--efidisk0", v["depo"] + ":1,efitype=4m,pre-enrolled-keys=1", "--cores", str(v["cekirdek"]), "--cpu", "host", "--memory", str(v["bellek"] * 1024),
                     "--agent", "enabled=1", "--scsihw", "virtio-scsi-single", "--scsi0", "%s:%d,discard=on,iothread=1" % (v["depo"], v["disk"]),
                     "--net0", "virtio,bridge=" + v["ag"], "--ide2", v["iso"] + ",media=cdrom", "--ide3", v["ayar"] + ",media=cdrom",
                     "--boot", "order=scsi0;ide2", sure=600)
    if rc:
        os.unlink(v["ayar_yolu"])                                                  # bu koşuda biz yazdık; içinde parola özeti var
        raise Hata("VM açılamadı: %s" % sebep(err))
    rc, _, err = kos("qm", "start", no, sure=300)
    if rc:
        raise Hata("VM %s açıldı ama başlatılamadı: %s. Proxmox ekranından başlatabilirsiniz." % (no, sebep(err)))
    print("VM %s başladı. Proxmox'ta VM %s > Console'u açın ve \"Continue with autoinstall? (yes|no)\" sorusuna yes yazın." % (no, no))
    print("Kurulum bitince VM kendini kapatır. Sonra KeyLab'da \"Kurulumu tamamla\" düğmesine basın.")


def ayar(no):
    """KeyLab'ın açtığı VM'in ayarı; etiketi olmayan VM reddedilir."""
    c = api("/nodes/%s/qemu/%s/config" % (dugum(), no))
    if ETIKET not in re.split(r"[;, ]", str(c.get("tags", ""))):
        raise Hata("%s KeyLab'ın açtığı bir VM değil, dokunulmadı." % no)
    c["bilgi"] = dict(p.split("=", 1) for p in str(c.get("description", "")).split() if "=" in p)
    return c


def ayar_isosu(c, no):
    """ide3'te takılı kendi ayar ISO'muz (yoksa boş)."""
    m = re.match(r"([A-Za-z][A-Za-z0-9_.-]*:iso/keylab-ayar-%s\.iso)(,|$)" % no, str(c.get("ide3", "")))
    return m.group(1) if m else ""


def durum(no):
    rc, out, _ = kos("qm", "status", no)
    m = re.match(r"status: (\w+)", out)
    return m.group(1) if not rc and m else ""


def yanit(no):
    try:
        return kos("qm", "agent", no, "ping", sure=15)[0] == 0
    except Hata:
        return False


def icerde(no, *a):
    """VM'in içinde salt okunur komut; çıkış kodu 0 değilse None."""
    try:
        rc, out, _ = kos("qm", "guest", "exec", no, "--timeout", "20", "--", *a, sure=40)
        j = json.loads(out) if not rc else {}
    except (Hata, ValueError):
        return None
    return str(j.get("out-data", "")) if j.get("exitcode") == 0 else None


def bolumler(no):
    """VM'in içindeki bölümler: {bağlama noktası: GB}"""
    out = icerde(no, "lsblk", "-bPno", "SIZE,MOUNTPOINT")
    return None if out is None else {y: int(b) / GB for b, y in re.findall(r'SIZE="(\d+)" MOUNTPOINT="([^"]+)"', out)}


def kontrol(no, bilgi):
    """→ [(ad, sonuç, metin)]; sonuç: tamam | sorun | okunamadi"""
    r, var = [], bolumler(no)
    if var is None:
        r.append(("bolumler", "okunamadi", ""))
    else:
        beklenen = [("/boot/efi", "1"), ("/boot", "2")] + [(yol or "[SWAP]", bilgi.get(ad, "")) for ad, yol, _ in BOLUM]
        fark = [y for y, g in beklenen if str(g).isdigit() and var.get(y) != int(g)]
        r.append(("bolumler", "sorun" if fark else "tamam", " ".join(fark)))
    out = icerde(no, "sshd", "-T")
    r.append(("ssh_parola", "okunamadi" if out is None else "tamam" if re.search(r"^passwordauthentication no$", out, re.M) else "sorun", ""))
    out = icerde(no, "systemctl", "--failed", "--no-legend", "--plain")
    kotu = [] if out is None else [s.split()[0] for s in out.splitlines() if s.split()]
    r.append(("servisler", "okunamadi" if out is None else "sorun" if kotu else "tamam", " ".join(kotu[:10])))
    return r


def adres(no):
    rc, out, _ = kos("qm", "guest", "cmd", no, "network-get-interfaces", sure=20)
    try:
        ag = json.loads(out) if not rc else []
    except ValueError:
        ag = []
    for n in ag:
        if re.match(r"lo$|docker|br-|veth", str(n.get("name", ""))):
            continue
        for a in n.get("ip-addresses") or []:
            ip = str(a.get("ip-address", ""))
            if a.get("ip-address-type") == "ipv4" and re.fullmatch(r"[0-9.]{7,15}", ip) and not ip.startswith(("127.", "169.254.")):
                return ip
    return ""


def parmak_izi(no):
    out = icerde(no, "cat", "/etc/ssh/ssh_host_ed25519_key.pub") or ""
    return anahtar_izi(out) if out.startswith("ssh-ed25519 ") else ""


def bitir(i):
    no, bekle = str(i.get("no", "")), int(os.environ.get("SANAL_MAKINE_BEKLE", "300"))
    if not re.fullmatch(r"[1-9][0-9]{2,8}", no):
        raise Hata("VM numarası geçersiz.")
    c = ayar(no)
    iso = ayar_isosu(c, no)
    if durum(no) == "running" and not yanit(no):
        raise Hata("VM %s açık ama yanıt vermiyor: kurulum sürüyor olabilir. Proxmox konsoluna bakın; kurulum bitince VM kendini kapatır." % no)
    if durum(no) != "running":
        rc, _, err = kos("qm", "start", no, sure=300)
        if rc:
            raise Hata("VM %s başlatılamadı: %s" % (no, sebep(err)))
    son = time.monotonic() + bekle
    while not yanit(no):
        if time.monotonic() > son:
            raise Hata("VM %s açıldı ama %d saniyede yanıt vermedi; ISO'lar yerinde bırakıldı. Proxmox konsoluna bakın: \"Continue with autoinstall?\" sorusu duruyorsa yes yazın, kurulum bitince yeniden deneyin." % (no, bekle))
        time.sleep(min(5, bekle / 5 + 0.01))
    if "/var/log/audit" not in (bolumler(no) or {}):
        raise Hata("VM %s yanıt veriyor ama kurulan bölümler görünmüyor; ISO'lar yerinde bırakıldı." % no)
    if iso:
        rc, _, err = kos("qm", "set", no, "--ide2", "none,media=cdrom", "--ide3", "none,media=cdrom")
        if rc or ayar_isosu(ayar(no), no):
            raise Hata("ISO'lar VM'den çıkarılamadı: %s" % sebep(err))
        yol = ayar_yolu(iso)
        if os.path.isfile(yol) and not os.path.islink(yol):
            os.unlink(yol)
        print("ISO'lar çıkarıldı, parola özetini taşıyan ayar ISO'su silindi.")
    print("VM %s kuruldu ve açık." % no)


def temiz(s):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(s))[:300]


def oku():
    def satir(*a):
        print("\t".join(temiz(x) for x in (list(a) + [""] * 7)[:7]))
    o = ortam()
    satir("tur", "ad", "deger", "ek", "durum", "asama", "metin")
    for k, v in [("okundu", int(time.time())), ("kvm", int(o["kvm"])), ("kume", int(o["kume"])), ("cekirdek", o["cekirdek"]), ("bellek", o["bellek"]), ("sonraki", api("/cluster/nextid"))]:
        satir("meta", k, v)
    for ad, (bos, toplam) in sorted(o["depo"].items()):
        satir("depo", ad, bos, toplam)
    for v in sorted(o["iso"], reverse=True):
        satir("iso", v)
    for a in o["ag"]:
        satir("ag", a)
    for m in sorted(api("/nodes/%s/qemu" % dugum()), key=lambda m: int(m.get("vmid", 0))):
        no = str(m.get("vmid", ""))
        if m.get("template") or not re.fullmatch(r"[1-9][0-9]{2,8}", no):
            continue
        if ETIKET not in re.split(r"[;, ]", str(m.get("tags", ""))):
            satir("vm", m.get("name", ""), no, "", m.get("status", ""), "yabanci")
            continue
        c = ayar(no)
        bilgi, acik = c["bilgi"], m.get("status") == "running"
        cevap = acik and yanit(no)
        asama = ("kuruluyor" if acik and not cevap else "tamamla") if ayar_isosu(c, no) else "hazir"
        satir("vm", m.get("name", ""), no, bilgi.get("kullanici", ""), m.get("status", ""), asama, adres(no) if cevap else "")
        if bilgi.get("anahtar"):
            satir("anahtar", no, bilgi["anahtar"])
        if asama == "hazir" and cevap:
            satir("parmakizi", no, parmak_izi(no))
            for ad, sonuc, metin in kontrol(no, bilgi):
                satir("kontrol", no, ad, sonuc, "", "", metin)


def main():
    i = json.loads(globals().get("ISTEK") or "{}")
    if not os.path.isdir(KOK + "/etc/pve"):
        raise Hata("Bu sunucu Proxmox değil (/etc/pve yok).")
    if i.get("is") == "denetle":
        ozet_yaz(denetle(i))
    elif i.get("is") in ("kur", "bitir", "oku"):
        {"kur": lambda: kur(i), "bitir": lambda: bitir(i), "oku": oku}[i["is"]]()
    else:
        raise Hata("Bilinmeyen işlem.")


try:
    main()
except Hata as e:
    sys.exit(str(e))
