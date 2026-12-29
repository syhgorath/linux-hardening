#!/usr/bin/env python3
"""Sunucu loglarının özeti (SALT OKUNUR): systemd günlüğü + fail2ban.log -> TSV (standart çıktı). Şema: docs/sunucu-loglari-sema.md

Kullanım: python3 -I - <gün>   (root gerekir; root olmadan günlüğün yalnız bir kısmı görünür)
Ham satır taşınmaz, olaylar toplanır. sudo komutlarının ARGÜMANLARI alınmaz (parola içerebilir); yalnız program yolu yazılır.
Yalnız standart kütüphane; dosya yazmaz.
"""
import glob
import gzip
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

COLS = ("son", "ilk", "tur", "sayi", "ozne", "kaynak", "ayrinti")
MAX_ROWS = 200        # tür başına satır
MAX_LINES = 200000    # sorgu başına günlük satırı (en yeniler)
MAX_SECONDS = 40      # sorgu başına süre
MAX_FIELD = 200
FIELDS = "MESSAGE,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_PID"
AUTH = ("sshd", "sshd-session", "sshd-auth", "sudo", "sudo-rs", "useradd", "userdel", "usermod", "passwd", "chpasswd", "fail2ban-server", "fail2ban.actions")

FAILED = re.compile(r"^Failed (\S+) for (?!invalid user )(.{0,100}) from (\S+) port \d+")
INVALID = re.compile(r"^Invalid user (.{0,100}?) ?from (\S+)(?: port \d+)?$")
CLOSED = re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from) authenticating user (.{0,100}) (\S+) port \d+")
ACCEPTED = re.compile(r"^Accepted (\S+) for (.{1,100}) from (\S+) port \d+ ssh2(?:: (.*))?$")
SUDO = re.compile(r"^\s*(\S+) : \s*(?:(?!TTY=|PWD=)(.*?) ; )?(?:TTY=|PWD=).*?COMMAND=(.*)$", re.S)
F2B = re.compile(r"\[([A-Za-z0-9_.-]{1,64})\] (Ban|Unban) (\S+)\s*$")
F2B_TIME = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
UFW = re.compile(r"\[UFW (?:BLOCK|LIMIT BLOCK)\].*? SRC=(\S+) .*?PROTO=(\S+)(?:.*? DPT=(\d+))?")
USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$", re.I)


def clean(value):
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return " ".join(text.split())[:MAX_FIELD]


def ip(value):
    try:
        return str(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        return ""


def user(value):
    """Kullanıcı adı kutusuna yanlışlıkla parola yazılmış olabilir: ada benzemeyen değer aktarılmaz."""
    return value if USER.match(value) else "?"


class Table:
    def __init__(self):
        self.rows = {}
        self.pids = set()      # girişi ya da reddi zaten sayılan ssh bağlantıları
        self.closed = []
        self.last_ban = {}

    def add(self, kind, key, when, subject="", source="", detail="", names=False):
        row = self.rows.setdefault((kind, key), {"son": when, "ilk": when, "sayi": 0, "ozne": [], "kaynak": source, "ayrinti": detail})
        row["sayi"] += 1
        if when >= row["son"]:
            row["son"], row["ayrinti"] = when, detail
        row["ilk"] = min(row["ilk"], when)
        if subject and subject not in row["ozne"] and (not row["ozne"] or names and len(row["ozne"]) < 5):
            row["ozne"].append(subject)

    def auth(self, when, ident, pid, msg):
        if ident.startswith("sshd"):
            self.ssh(when, pid, msg)
        elif ident.startswith("sudo"):
            self.sudo(when, msg)
        elif ident.startswith("fail2ban"):
            self.ban(when, msg)
        elif re.match(r"(new user: name=|delete user |add '.*' to (?:shadow )?group |change user |lock user |unlock user )", msg) and "shadow group" not in msg:
            self.add("hesap", msg.split(", UID=")[0], when, ident, "", msg.split(", UID=")[0])
        elif "password changed for " in msg:
            self.add("hesap", msg, when, ident, "", msg.split("): ")[-1])

    def ssh(self, when, pid, msg):
        m = ACCEPTED.match(msg)
        if m:
            method, name, addr, key = m.groups()
            self.pids.add(pid)
            fp = re.sub(r"^\S+ ID .*$", "certificate", key or "")
            self.add("giris", (name, addr, method, fp), when, clean(name), ip(addr), (method + " " + fp).strip())
            return
        m = FAILED.match(msg)
        if m and m.group(1) not in ("none",):
            self.pids.add(pid)
            self.add("red", ip(m.group(3)), when, user(m.group(2)), ip(m.group(3)), names=True)
            return
        m = INVALID.match(msg)
        if m:
            self.pids.add(pid)
            self.add("red", ip(m.group(2)), when, user(m.group(1)), ip(m.group(2)), names=True)
            return
        m = CLOSED.match(msg)
        if m:
            self.closed.append((when, pid, m.group(1), m.group(2)))

    def sudo(self, when, msg):
        m = SUDO.match(msg)
        if not m:
            return
        name, problem, command = m.groups()
        if problem:
            self.add("sudo_red", (name, problem), when, clean(name), "", re.sub(r"^\d+ incorrect.*", "wrong password", problem))
            return
        ansible = "BECOME-SUCCESS-" in command
        self.add("sudo", (name, "ansible" if ansible else command.split(" ")[0]), when, clean(name), "", "ansible" if ansible else command.split(" ")[0])

    def ban(self, when, msg):
        m = F2B.search(msg)
        if not m or not ip(m.group(3)):
            return
        jail, what, addr = m.group(1), m.group(2), ip(m.group(3))
        if when >= self.last_ban.get((jail, addr), (0, ""))[0]:
            self.last_ban[(jail, addr)] = (when, what)
        if what == "Ban":
            self.add("engel", (jail, addr), when, jail, addr)

    def finish(self):
        for when, pid, name, addr in self.closed:      # yalnız anahtar deneyip kapanan bağlantı: "Failed" satırı yoktur
            if pid not in self.pids:
                self.add("red", ip(addr), when, user(name), ip(addr), names=True)
        for (kind, key), row in self.rows.items():
            if kind == "engel":
                row["ayrinti"] = "active" if self.last_ban[key][1] == "Ban" else "ended"
        out, cut = [], 0
        for kind in ("giris", "red", "sudo", "sudo_red", "hesap", "engel", "duvar", "hata", "birim"):
            rows = [r for (k, _), r in self.rows.items() if k == kind]
            order = "sayi" if kind in ("red", "duvar") else "son"
            rows.sort(key=lambda r: (-r[order], -r["son"]))
            cut += max(0, len(rows) - MAX_ROWS)
            out += [(r["son"], r["ilk"], kind, r["sayi"], ", ".join(r["ozne"]), r["kaynak"], r["ayrinti"]) for r in rows[:MAX_ROWS]]
        return out, cut


def journal(since, *match):
    """En yeniden eskiye (zaman, ad, birim, pid, ileti). Süre ya da satır sınırı aşılırsa sonunda None verir."""
    cmd = ["journalctl", "--quiet", "--no-pager", "-r", "-o", "json", "--output-fields=" + FIELDS]
    if since:
        cmd += ["--since", "@%d" % since]
    proc = subprocess.Popen(cmd + list(match), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    end = time.monotonic() + MAX_SECONDS
    try:
        for n, line in enumerate(proc.stdout):
            if n >= MAX_LINES or time.monotonic() > end:
                yield None
                return
            try:
                e = json.loads(line)
                when = int(e["__REALTIME_TIMESTAMP"]) // 1000000
            except (ValueError, KeyError, TypeError):
                continue
            msg = e.get("MESSAGE")
            if isinstance(msg, list):                    # ikili ileti bayt dizisi olarak gelir
                try:
                    msg = bytes(msg).decode("utf-8", "replace")
                except (ValueError, TypeError):
                    continue
            if isinstance(msg, str):
                yield when, str(e.get("SYSLOG_IDENTIFIER") or ""), str(e.get("_SYSTEMD_UNIT") or ""), str(e.get("_PID") or ""), msg
    finally:
        proc.kill()
        proc.wait()


def oldest():
    """Günlükteki en eski kayıt: istenen süre günlüğün tuttuğundan uzun olabilir."""
    try:
        proc = subprocess.Popen(["journalctl", "--quiet", "--no-pager", "-o", "json", "--output-fields=_PID"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            return int(json.loads(proc.stdout.readline())["__REALTIME_TIMESTAMP"]) // 1000000
        finally:
            proc.kill()
            proc.wait()
    except (OSError, ValueError, KeyError):
        return 0


def fail2ban_files(since, pattern="/var/log/fail2ban.log*"):
    for path in sorted(glob.glob(pattern)):
        try:
            if os.path.getmtime(path) < since:
                continue
            with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = F2B_TIME.match(line)
                    if m and "] Ban " in line or m and "] Unban " in line:
                        when = int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")))
                        if when >= since:
                            yield when, line
        except (OSError, EOFError, ValueError):
            continue


def collect(days, now):
    since, table, limited = now - days * 86400, Table(), False
    for row in journal(since, *["SYSLOG_IDENTIFIER=" + x for x in AUTH]):
        if row is None:
            limited = True
        else:
            table.auth(row[0], row[1], row[3], row[4])
    for when, line in fail2ban_files(since):
        table.ban(when, line)
    for row in journal(since, "_TRANSPORT=kernel"):
        if row is None:
            limited = True
            continue
        m = UFW.search(row[4])
        if m and ip(m.group(1)):
            table.add("duvar", ip(m.group(1)), row[0], (m.group(3) + "/" if m.group(3) else "") + clean(m.group(2)).lower(), ip(m.group(1)), names=True)
    for row in journal(since, "-p", "3"):
        if row is None:
            limited = True
        elif not row[1].startswith(("sshd", "sudo")):    # giriş ve sudo redleri kendi türünde
            unit = row[1] or row[2]
            table.add("hata", (unit, re.sub(r"\d+", "#", row[4])[:120]), row[0], clean(unit), "", row[4])
    try:
        units = subprocess.run(["systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager"], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=20, universal_newlines=True).stdout
    except (OSError, subprocess.SubprocessError):
        units = ""
    for line in units.splitlines():
        parts = line.split(None, 4)
        if parts:
            table.add("birim", parts[0], now, clean(parts[0]), "", parts[4] if len(parts) > 4 else "")
    rows, cut = table.finish()
    meta = [("gun", days), ("okundu", now), ("eski", oldest()), ("kesildi", 1 if limited or cut else 0)]
    return [(now, now, "meta", 1, k, "", v) for k, v in meta] + rows


def main(argv):
    days = int(argv[1]) if len(argv) == 2 and argv[1].isdigit() else 0
    if not 1 <= days <= 90:
        sys.exit("gün 1-90 arası olmalı")
    print("\t".join(COLS))
    for row in collect(days, int(time.time())):
        print("\t".join(clean(x) for x in row))


if __name__ == "__main__":
    main(sys.argv)
