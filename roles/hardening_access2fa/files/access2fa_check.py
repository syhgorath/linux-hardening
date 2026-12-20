#!/usr/bin/env python3
"""İki adımlı giriş (2FA) için SALT OKUNUR denetim (docs/design/2fa-knock.md §3). Hiçbir şey yazmaz.

--mode platform: yalnız desteklenen sistem mi. --mode full: kuruluma engel her şey. Çıktı: {"problems": [...], "warnings": [...]}.
Bir şey denetlenemiyorsa "sorun yok" SAYILMAZ. TOTP kayıt dosyasının içeriği okunmaz (yalnız varlığı ve boyutu).
"""
import argparse
import json
import os
import re
import subprocess
import sys

MARKED = re.compile(r"auth\s+required\s+pam_google_authenticator\.so\s+# access2fa\s*$")
SUPPORTED = {("ubuntu", "26.04"), ("debian", "13")}


def path(root, p):
    return root + p if root else p


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def run(*argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def platform(root, problems):
    info = {}
    for line in (read(path(root, "/etc/os-release")) or "").splitlines():
        k, _, v = line.partition("=")
        info[k] = v.strip().strip('"')
    if os.path.exists(path(root, "/etc/pve")) or os.path.exists(path(root, "/usr/bin/pveversion")):
        problems.append("Proxmox VE hostunda iki adımlı giriş desteklenmiyor.")
    if "Raspberry Pi" in (read(path(root, "/proc/device-tree/model")) or ""):
        problems.append("Raspberry Pi'de iki adımlı giriş desteklenmiyor.")
    if (info.get("ID"), info.get("VERSION_ID")) not in SUPPORTED:
        problems.append(f"Desteklenmeyen sistem: {info.get('ID', '?')} {info.get('VERSION_ID', '?')} (yalnız Ubuntu 26.04 ve Debian 13).")


def has_key(home):
    for name in ("authorized_keys", "authorized_keys2"):
        for line in (read(os.path.join(home, ".ssh", name)) or "").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                return True
    return False


def enrolled(home):
    try:
        return os.stat(os.path.join(home, ".google_authenticator")).st_size > 0
    except OSError:
        return False


def full(root, user, packages, problems, warnings):
    if user == "root":
        problems.append("Giriş kullanıcısı root. Sudo yetkili ayrı bir kullanıcıyla bağlanın.")

    accounts = {}
    for line in (run("getent", "passwd") or "").splitlines():
        f = line.split(":")
        if len(f) == 7:
            accounts[f[0]] = path(root, f[5])
    if user not in accounts:
        problems.append(f"Giriş kullanıcısı ({user}) hesap listesinde bulunamadı; denetlenemedi.")
    else:
        if not has_key(accounts[user]):
            problems.append(f"{user} için authorized_keys yok ya da boş: anahtarsız kurulursa giriş kalmaz.")
        if not enrolled(accounts[user]):
            problems.append(f"{user} için TOTP kaydı yok: önce kayıt adımı (QR) çalışmalı.")

    status = (run("passwd", "-S", user) or "").split()
    if len(status) < 2 or status[1] != "P":
        problems.append(f"{user} hesabının kullanılabilir bir parolası yok (passwd -S). Konsoldan kurtarma için şart: sunucuda `sudo passwd {user}`.")

    conf = read(path(root, "/etc/ssh/sshd_config")) or ""
    includes = [ln.split(None, 1)[1] for ln in conf.splitlines() if ln.strip().lower().startswith("include ")]
    if not any("sshd_config.d/" in i for i in includes):
        problems.append("/etc/ssh/sshd_config, sshd_config.d klasörünü içermiyor (Include yok); ayar etkisiz kalırdı.")

    pam = (read(path(root, "/etc/pam.d/sshd")) or "").splitlines()
    if not any(re.match(r"@include\s+common-auth\s*$", ln) or MARKED.match(ln) for ln in pam):
        problems.append("/etc/pam.d/sshd beklenen biçimde değil (`@include common-auth` satırı yok); elle değiştirilmiş dosyaya dokunulmaz.")

    effective = {}
    for line in (run("sshd", "-T") or "").splitlines():
        k, _, v = line.partition(" ")
        effective[k.lower()] = v.strip()
    if not effective:
        problems.append("sshd'nin etkin ayarı okunamadı (sshd -T); root girişi ve anahtar kaynakları denetlenemedi.")
    if effective and effective.get("usepam") != "yes":
        problems.append("sshd'de UsePAM yes değil; doğrulama kodu sorulamaz.")
    if effective.get("authorizedkeyscommand", "none") != "none":
        warnings.append("sshd AuthorizedKeysCommand kullanıyor: oradan anahtar alan hesaplar görülemez; onlar TOTP kaydı olmadan giremez.")
    known = effective.get("authorizedkeysfile", "")
    if known and any(p not in (".ssh/authorized_keys", ".ssh/authorized_keys2") for p in known.split()):
        warnings.append(f"sshd anahtarları standart dışı yerden de okuyor ({known}): o hesaplar bu denetimde görülmeyebilir.")

    others = sorted(u for u, home in accounts.items()
                    if u != user and not (u == "root" and effective.get("permitrootlogin") == "no")
                    and has_key(home) and not enrolled(home))
    if others:
        problems.append("SSH anahtarı olup TOTP kaydı olmayan başka hesap(lar) var, kurulum onları dışarıda bırakırdı: " + ", ".join(others) + ".")

    if (run("timedatectl", "show", "-p", "NTPSynchronized", "--value") or "").strip() != "yes":
        problems.append("Saat eşzamanlı değil (NTPSynchronized): kodlar reddedilir.")

    missing = [p for p in packages if not (run("dpkg-query", "-W", "-f", "${Status}", p) or "").strip().endswith("ok installed")]
    if missing:
        problems.append("Eksik paket(ler): " + ", ".join(missing) + " (önce hazırlık adımı).")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("platform", "full"), required=True)
    ap.add_argument("--user", default="")
    ap.add_argument("--root", default="")
    ap.add_argument("--packages", default="")
    a = ap.parse_args()
    problems, warnings = [], []
    platform(a.root, problems)
    if a.mode == "full":
        if not a.user:
            sys.exit("--user gerekli")
        full(a.root, a.user, [p for p in a.packages.split(",") if p], problems, warnings)
    print(json.dumps({"problems": problems, "warnings": warnings}, ensure_ascii=False))


if __name__ == "__main__":
    main()
