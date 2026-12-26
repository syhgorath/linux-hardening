#!/usr/bin/env python3
"""Port knocking'in sunucu tarafı (docs/design/2fa-knock.md §4.3, §4.7). ROOT olarak koşar.

check: SALT OKUNUR engel denetimi. {"problems", "warnings", "ports", "interface"} yazar.
conf:  knock.seq dosyasından knockd ayarını üretir (0600), "changed" ya da "same" yazar; --compare yalnız karşılaştırır.
live:  kapı tablosu, birimler ve knockd gerçekten çalışıyor mu. {"ok", "reason"} yazar; emin olunamıyorsa ok=false.

Vuruş dizisi HİÇBİR çıktıda geçmez: beklenmeyen hatada yalnız hatanın türü yazılır (ileti değer taşıyabilir).
"""
import argparse
import glob
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time

GATE, KNOCKD = "access2fa-gate.service", "access2fa-knockd.service"
IFACE = re.compile(r"[A-Za-z0-9_.@:-]{1,15}")


def run(*argv):
    """(çıkış kodu, stdout); çalıştırılamazsa (None, "")."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return r.returncode, r.stdout


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def ssh_ports():
    """sshd'nin ayarındaki ve soket biriminin dinlediği portlar. Fazlası zararsız, eksiği kapının dışında kalan bir SSH portudur."""
    rc, conf = run("sshd", "-T")
    if rc != 0:
        return []
    ports = set(re.findall(r"^port (\d+)$", conf, re.M)) | set(re.findall(r"^listenaddress \S*:(\d+)$", conf, re.M))
    ports |= set(re.findall(r":(\d+) \(Stream\)", run("systemctl", "show", "ssh.socket", "-p", "Listen")[1]))
    return sorted(int(p) for p in ports)


def sequence(etc):
    """(portlar, protokol, gecikme ms) ya da ValueError(kullanıcıya gösterilebilir, değer içermeyen neden)."""
    path = os.path.join(etc, "knock.seq")
    try:
        st = os.lstat(path)
    except OSError:
        raise ValueError("vuruş dizisi sunucuda yok: önce dizi adımı çalışmalı") from None
    if not os.path.isfile(path) or os.path.islink(path) or st.st_mode & 0o077 or st.st_uid != os.geteuid():
        raise ValueError("vuruş dizisi dosyası yalnız root'a açık düz bir dosya değil: dizi adımını yeniden çalıştırın")
    v = dict(ln.split("=", 1) for ln in (read(path) or "").splitlines() if "=" in ln)
    ports, proto, delay = v.get("KNOCK_PORTS", "").split(","), v.get("KNOCK_PROTO"), v.get("KNOCK_DELAY_MS", "")
    ok = (3 <= len(ports) <= 10 and len(set(ports)) == len(ports) and all(re.fullmatch(r"[1-9][0-9]{0,4}", p) and int(p) <= 65535 for p in ports)
          and proto in ("tcp", "udp") and re.fullmatch(r"[0-9]{1,4}", delay))
    if not ok:
        raise ValueError("vuruş dizisi dosyası geçersiz: dizi adımını yeniden çalıştırın")
    return [int(p) for p in ports], proto, int(delay)


def flushes(path, seen):
    """nft dosyası (include'larıyla) `flush ruleset` içeriyor mu. Okunamayan dosya "içeriyor" sayılır."""
    if path in seen:
        return False
    seen.add(path)
    text = read(path)
    if text is None:
        return True
    text = re.sub(r"#.*", "", text)
    if re.search(r"\bflush\s+ruleset\b", text):
        return True
    return any(flushes(p, seen) for inc in re.findall(r'^\s*include\s+"([^"]+)"', text, re.M)
               for p in (glob.glob(os.path.join(os.path.dirname(path), inc)) or ([] if glob.has_magic(inc) else [inc])))


def interface(connection, wanted, problems, warnings):
    """knockd'nin dinleyeceği arayüz: bu bağlantının geldiği sunucu adresinin arayüzü (ya da ayarda yazılan)."""
    parts = connection.split()
    found = ""
    try:
        client, server = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[2])
    except (ValueError, IndexError):
        problems.append("Bu bağlantının adresleri okunamadı (SSH_CONNECTION); port knocking'in dinleyeceği arayüz bilinemiyor.")
        return wanted
    if client.version == 6 or server.version == 6:
        problems.append("Sunucuya IPv6 ile bağlısınız. Port knocking açıkken SSH'a IPv6'dan girilemez: sunucuyu IPv4 adresiyle ekleyip yeniden deneyin.")
        return wanted
    rc, out = run("ip", "-j", "-4", "addr", "show")
    links = json.loads(out) if rc == 0 and out.strip() else []
    for link in links:
        if any(a.get("local") == str(server) for a in link.get("addr_info", [])):
            found = link["ifname"]
    if wanted:
        if not IFACE.fullmatch(wanted) or wanted not in [link["ifname"] for link in links]:
            problems.append("hardening_access2fa_interface: sunucuda bu adla IPv4 adresi olan bir arayüz yok.")
        elif wanted != found:
            warnings.append(f"Vuruşlar {wanted} arayüzünde dinlenecek ama siz {found or '?'} üzerinden bağlısınız: bu yoldan yeni giriş açılamaz ve onaylanamaz.")
        return wanted
    if not found or not IFACE.fullmatch(found):
        problems.append("Bağlandığınız sunucu adresi hiçbir arayüzde bulunamadı; hardening_access2fa_interface ile yazın.")
    elif found == "lo":
        problems.append("Sunucuya kendi içinden (loopback) bağlısınız; vuruşların geleceği arayüz bilinemiyor. hardening_access2fa_interface ile yazın.")
    return found


def check(a):
    problems, warnings = [], []
    ports = ssh_ports()
    if not ports:
        problems.append("SSH portu okunamadı (sshd -T).")
    try:
        if set(sequence(a.etc)[0]) & set(ports):
            problems.append("Vuruş dizisinde SSH portu var: dizi adımını başka bir diziyle yeniden çalıştırın.")
    except ValueError as e:
        problems.append(f"{e}.".capitalize())
    iface = interface(a.connection, a.interface, problems, warnings)

    enabled = run("systemctl", "is-enabled", "nftables.service")[1].strip()
    active = run("systemctl", "is-active", "nftables.service")[1].strip()
    if enabled.startswith("enabled") or active == "active":
        if flushes(a.nftables_conf, set()):
            problems.append("nftables.service açık ve ayarı `flush ruleset` içeriyor: her başlayışında knock kapısını silerdi. "
                            "Kullanmıyorsanız kapatın: `sudo systemctl disable nftables` (durdurmak da bütün kuralları siler); kullanıyorsanız yalnız kendi tablolarınızı silsin.")
        else:
            warnings.append("nftables.service açık: elle durdurulur ya da yeniden başlatılırsa knock kapısı da silinir (`sudo systemctl start access2fa-gate` değil, `restart` geri yükler).")
    if "Status: active" in run("ufw", "status")[1]:
        warnings.append("ufw düşürdüğü paketleri günlüğe yazar: vuruş portlarınız /var/log/ufw.log ve sistem günlüğünde görünür "
                        "(yalnız root ve adm grubu okur). İstemiyorsanız: `sudo ufw logging off`.")
    return {"problems": problems, "warnings": warnings, "ports": ports, "interface": iface}


def config(etc, iface, seconds):
    if not IFACE.fullmatch(iface) or not 1 <= seconds <= 3600:
        raise ValueError("arayüz ya da süre geçersiz")
    ports, proto, delay = sequence(etc)
    # KeyLab TCP vuruşunda port başına 0,5 sn'ye kadar bekler; araya kullanıcının seçtiği gecikme girer
    window = 10 + math.ceil(len(ports) * (delay + 500) / 1000)
    # ekle-sil-ekle: adres kümede zaten varsa süresi baştan başlasın (yalnız `add` eski süreyi bırakır)
    elem = "element inet access2fa knocked { %IP%"
    command = f'/usr/sbin/nft "add {elem} timeout {seconds}s }}; delete {elem} }}; add {elem} timeout {seconds}s }}"'
    return "\n".join([
        "# Ansible tarafından yönetilir (hardening_access2fa). Vuruş dizisi içerir.", "[options]", "  UseSyslog", f"  Interface = {iface}", "", "[ssh]",
        "  sequence = " + ",".join(f"{p}:{proto}" for p in ports), f"  seq_timeout = {window}",
        *(["  tcpflags = syn"] if proto == "tcp" else []), f"  start_command = {command}", ""])


def conf(a):
    path = os.path.join(a.etc, "access2fa-knockd.conf")
    text = config(a.etc, a.interface, a.open_seconds)
    try:
        st = os.lstat(path)
        same = read(path) == text and not os.path.islink(path) and st.st_mode & 0o777 == 0o600 and st.st_uid == os.geteuid()
    except OSError:
        same = False
    if same or a.compare:
        return "same" if same else "changed"
    fd, tmp = tempfile.mkstemp(dir=a.etc, prefix=".access2fa-knockd.")   # mkstemp: 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return "changed"


def right(expr):
    """Bir eşleşme ifadesinin (anahtar, değer) özeti."""
    m = expr.get("match", {})
    left = m.get("left", {})
    if m.get("op") != "==":
        return None, None
    return left.get("meta", {}).get("key") or left.get("payload", {}).get("field"), m.get("right")


def gate_problem(ports):
    rc, out = run("nft", "-j", "list", "table", "inet", "access2fa")
    if rc != 0:
        return "knock kapısı yüklü değil"
    objs = json.loads(out)["nftables"]
    chains = {o["chain"]["name"]: o["chain"] for o in objs if "chain" in o}
    rules = {}
    for o in objs:
        if "rule" in o:
            rules.setdefault(o["rule"]["chain"], []).append(o["rule"]["expr"])
    if set(chains) != {"input", "gate"} or chains["input"].get("hook") != "input":
        return "knock kapısının zincirleri beklenen biçimde değil"
    first, gate = rules.get("input", []), rules.get("gate", [])
    if len(first) != 1 or len(first[0]) != 3 or first[0][2] != {"jump": {"target": "gate"}}:
        return "knock kapısının giriş kuralı beklenen biçimde değil"
    key, val = right(first[0][0])
    got = val.get("set", []) if isinstance(val, dict) else [val]
    if key != "dport" or sorted(got) != sorted(ports):
        return "knock kapısı SSH portlarıyla eşleşmiyor"
    if (len(gate) != 3 or right(gate[0][0]) != ("iif", "lo") or gate[0][1:] != [{"accept": None}]
            or right(gate[1][0]) != ("saddr", "@knocked") or gate[1][1:] != [{"accept": None}] or gate[2][-1] != {"drop": None}
            or any("match" in e for e in gate[2])):
        return "knock kapısına başka bir kural eklenmiş"
    for o in objs:
        for e in o.get("set", {}).get("elem", []):
            if not isinstance(e, dict) or not e.get("elem", {}).get("timeout"):
                return "knock kapısında süresiz bir adres var"
    return ""


def live(a):
    problem = gate_problem([int(p) for p in a.ports.split(",") if p] or ssh_ports())
    if problem:
        return problem
    for unit in (GATE, KNOCKD):
        if run("systemctl", "is-enabled", unit)[1].strip() != "enabled":
            return f"{unit} açılışta başlamayacak (etkin değil)"
    if run("systemctl", "is-active", GATE)[1].strip() != "active":
        return f"{GATE} çalışmıyor"
    # Restart=always: çöken knockd kısa süreliğine "active" görünür; aynı süreç ayakta kalmalı
    before = run("systemctl", "show", "-P", "MainPID", KNOCKD)[1].strip()
    time.sleep(a.settle)
    after = run("systemctl", "show", "-P", "MainPID", KNOCKD)[1].strip()
    if before in ("", "0") or before != after or run("systemctl", "is-active", KNOCKD)[1].strip() != "active":
        return f"knockd ayakta kalmıyor (journalctl -u {KNOCKD})"
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("check", "conf", "live"))
    ap.add_argument("--etc", default="/etc/linux-hardening")
    ap.add_argument("--connection", default="")
    ap.add_argument("--interface", default="")
    ap.add_argument("--nftables-conf", default="/etc/nftables.conf")
    ap.add_argument("--open-seconds", type=int, default=30)
    ap.add_argument("--compare", action="store_true")
    ap.add_argument("--ports", default="")
    ap.add_argument("--settle", type=float, default=3)
    a = ap.parse_args()
    try:
        if a.mode == "check":
            print(json.dumps(check(a), ensure_ascii=False))
        elif a.mode == "conf":
            print(conf(a))
        else:
            reason = live(a)
            print(json.dumps({"ok": not reason, "reason": reason}, ensure_ascii=False))
    except Exception as e:  # iz (traceback) ve ileti dosyadaki değeri taşıyabilir
        sys.exit(f"HATA: port knocking adımı ({a.mode}) tamamlanamadı: {type(e).__name__}")


if __name__ == "__main__":
    main()
