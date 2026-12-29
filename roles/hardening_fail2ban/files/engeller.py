"""fail2ban durumu (salt okunur) ve istenirse tek adresin engelini kaldırma. Sunucuda root olarak `python3 -I - [adres]` ile koşar.
Çıktı TSV: tur ad deger s1 s2 s3 (docs/fail2ban-durum-sema.md). Adres yoksa hiçbir şey değişmez."""
import glob
import ipaddress
import re
import subprocess
import sys
import time

MAX = 500


def f2b(*args):
    try:
        r = subprocess.run(["fail2ban-client", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        return None, ""
    except subprocess.TimeoutExpired:
        return 1, ""
    return r.returncode, r.stdout


def row(tur, ad="", deger="", s1=0, s2=0, s3=0):
    print("\t".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(x)) for x in (tur, ad, deger, s1, s2, s3)))


def number(jail, key):
    rc, out = f2b("get", jail, key)
    m = re.match(r"-?\d+", out.strip())
    return int(m.group()) if rc == 0 and m else 0


def epoch(text):
    try:
        return int(time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return 0


def bans(jail):
    out = f2b("get", jail, "banip", "--with-time")[1]
    for line in out.splitlines():
        m = re.match(r"(\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+ (-?\d+) = (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", line)
        if not m:
            continue
        try:
            ip = str(ipaddress.ip_network(m.group(1), strict=False)) if "/" in m.group(1) else str(ipaddress.ip_address(m.group(1)))
        except ValueError:
            continue
        yield ip, epoch(m.group(2)), 0 if int(m.group(3)) < 0 else epoch(m.group(4))


def main():
    unban = str(ipaddress.ip_address(sys.argv[1])) if len(sys.argv) > 1 else ""
    print("tur\tad\tdeger\ts1\ts2\ts3")
    row("meta", "okundu", s1=int(time.time()))
    rc, out = f2b("status")
    row("meta", "kurulu", s1=int(rc is not None))
    row("meta", "calisiyor", s1=int(rc == 0))
    if unban:
        # `unban <adres>` bütün jail'lerden çıkarır; yazdığı sayı 0 ise adres engelli değildi
        done, n = f2b("unban", unban)
        if done != 0:
            sys.exit("engel kaldırılamadı: fail2ban çalışmıyor ya da yanıt vermedi")
        row("meta", "kaldirilan", unban, int(n.strip() or 0) if n.strip().isdigit() else 0)
    m = re.search(r"Jail list:\s*(.*)", out)
    total = 0
    for jail in [j for j in re.split(r"[,\s]+", m.group(1) if m else "") if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", j)]:
        found = sorted(bans(jail), key=lambda b: -b[1])
        row("jail", jail, len(found), number(jail, "maxretry"), number(jail, "findtime"), number(jail, "bantime"))
        for ip, start, end in found:
            total += 1
            if total <= MAX:
                row("engel", jail, ip, start, end)
    row("meta", "kesildi", s1=int(total > MAX))
    for name, pattern in (("nginx", "/var/log/nginx/*error.log"), ("apache", "/var/log/apache2/*error.log"), ("postfix", "/usr/sbin/postfix"),
                          ("dovecot", "/usr/sbin/dovecot"), ("tekrar", "/var/log/fail2ban.log")):
        row("servis", name, "", int(bool(glob.glob(pattern))))


main()
