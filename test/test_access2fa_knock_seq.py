#!/usr/bin/env python3
"""Port knocking, dilim 2.2: vuruş dizisini sunucuya yazan betik (access2fa-knock.sh). Sahte sshd/systemctl ve geçici klasörle.

Sır hijyeni: dizi ve sudo parolası çıktıda görünmemeli; dizi yalnız knock.seq içinde (0600), parola hiçbir dosyada olmamalı.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/access2fa-knock.sh"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402

TMP = Path(tempfile.mkdtemp())
BIN, ETC = TMP / "bin", TMP / "etc"
PAROLA, DIZI = "KANARYA-PAROLA-7731", "41733,52917,38461"
ICERIK = f"KNOCK_PORTS={DIZI}\nKNOCK_PROTO=tcp\nKNOCK_DELAY_MS=300\n"


def girdi(ports=DIZI, proto="tcp", delay="300", bas=PAROLA + "\n"):
    return f"{bas}KNOCK_PORTS={ports}\nKNOCK_PROTO={proto}\nKNOCK_DELAY_MS={delay}\n"


def kur(seq=None, state=None, etc=True, sshd="echo port 22", soket=""):
    for d in (BIN, ETC):
        shutil.rmtree(d, ignore_errors=True)
    BIN.mkdir()
    if etc:
        ETC.mkdir()
    if seq is not None:
        (ETC / "knock.seq").write_text(seq)
        (ETC / "knock.seq").chmod(0o644)
    if state:
        (ETC / "access2fa.state").write_text(state)
    for ad, govde in (("sshd", sshd), ("systemctl", f"echo 'Listen={soket}'")):
        (BIN / ad).write_text(f"#!/bin/sh\n{govde}\n")
        (BIN / ad).chmod(0o755)


def kos(stdin, *arg, euid="0"):
    env = {**os.environ, "HK_ETC": str(ETC), "HK_SSHD": str(BIN / "sshd"), "HK_SYSTEMCTL": str(BIN / "systemctl"), "HK_EUID": euid}
    p = subprocess.run(["bash", *arg, str(SCRIPT)], input=stdin, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr


def seq():
    f = ETC / "knock.seq"
    return f.read_text() if f.exists() else None


def mode():
    return oct((ETC / "knock.seq").stat().st_mode & 0o777)


def sizinti(out):
    """çıktıda dizi, tek tek portlar ya da parola var mı"""
    return [x for x in [PAROLA, DIZI, *DIZI.split(",")] if x in out]


def kalinti():
    return [p.name for p in ETC.iterdir() if p.name.startswith(".knock")] if ETC.exists() else []


print("-- yazma")
for ad, bas in (("NOPASSWD: parola satiri betige duser", PAROLA + "\n"), ("parolayi sudo okudu", ""), ("bos parola satiri", "\n")):
    kur()
    rc, out = kos(girdi(bas=bas))
    check(f"{ad}: yazilir, 0600", rc == 0 and seq() == ICERIK and mode() == "0o600" and kalinti() == [], f"{rc} {out} {seq()}")
    check(f"{ad}: ciktida sir yok", sizinti(out) == [], out)
    check(f"{ad}: parola hicbir dosyada", not any(PAROLA.encode() in p.read_bytes() for p in ETC.iterdir()))
kur(etc=False)
rc, out = kos(girdi())
check("klasor yoksa 0755 acilir", rc == 0 and seq() == ICERIK and oct(ETC.stat().st_mode & 0o777) == "0o755", out)
kur()
rc, out = kos(girdi(proto="udp", delay="0"))
check("udp ve 0 ms gecerli", rc == 0 and "KNOCK_PROTO=udp\nKNOCK_DELAY_MS=0\n" in seq(), out)
kur()
rc, out = kos(girdi().rstrip("\n"))
check("son satirda satir sonu olmasa da okunur", rc == 0 and seq() == ICERIK, out)

print("-- idempotent ve acik knock")
kur(seq=ICERIK)
once = (ETC / "knock.seq").stat().st_ino
rc, out = kos(girdi())
check("ayni dizi: dosya degismez, izin daraltilir", rc == 0 and "değişiklik yok" in out and (ETC / "knock.seq").stat().st_ino == once and mode() == "0o600" and kalinti() == [], out)
kur(seq=ICERIK.replace("300", "400"), state="totp=yes\nknock=yes\n")
rc, out = kos(girdi())
check("knock acikken yeni dizi: yazilir ve onceki dizinin gecerli oldugu soylenir", rc == 0 and seq() == ICERIK and "ÖNCEKİ" in out and sizinti(out) == [], out)
kur(state="totp=yes\n")
rc, out = kos(girdi())
check("knock kapaliyken uyari yok", rc == 0 and "ÖNCEKİ" not in out, out)
kur()
(TMP / "hedef").write_text("dokunma")
(ETC / "knock.seq").symlink_to(TMP / "hedef")
rc, out = kos(girdi())
check("sembolik bag izlenmez", rc == 0 and (TMP / "hedef").read_text() == "dokunma" and not (ETC / "knock.seq").is_symlink() and seq() == ICERIK, out)

print("-- redler (dosya degismez, sir sizmaz)")
ESKI = "KNOCK_PORTS=1,2,3\nKNOCK_PROTO=tcp\nKNOCK_DELAY_MS=1\n"
A, B, C = DIZI.split(",")
for ad, stdin, neden in [
    ("iki port", girdi(f"{A},{B}"), "3-10 port"),
    ("on bir port", girdi(DIZI + "," + ",".join(str(n) for n in range(1001, 1009))), "3-10 port"),
    ("yinelenen port", girdi(f"{A},{B},{A}"), "farklı olmalı"),
    ("SSH portu (sshd)", girdi(f"{A},2222,{C}"), "SSH portu olamaz"),
    ("SSH portu (soket)", girdi(f"{A},2200,{C}"), "SSH portu olamaz"),
    ("65536", girdi(f"{A},{B},65536"), "1-65535"),
    ("alti hane", girdi(f"{A},{B},100000"), "1-65535"),
    ("tasan sayi", girdi(f"{A},{B},18446744073709551617"), "1-65535"),
    ("sifir", girdi(f"{A},{B},0"), "1-65535"),
    ("basta sifir", girdi(f"{A},{B},0{C}"), "1-65535"),
    ("bos parca", girdi(f"{A},,{B},{C}"), "virgülle"),
    ("sonda virgul", girdi(DIZI + ","), "virgülle"),
    ("kabuk karakteri", girdi(f"{A},{B},$(id)"), "virgülle"),
    ("bosluklu", girdi(f"{A}, {B},{C}"), "virgülle"),
    ("protokol", girdi(proto="icmp"), "tcp ya da udp"),
    ("aralik buyuk", girdi(delay="5001"), "0-5000"),
    ("aralik sayi degil", girdi(delay="3e2"), "0-5000"),
    ("eksik alan", f"{PAROLA}\nKNOCK_PORTS={DIZI}\nKNOCK_PROTO=tcp\n", "eksik"),
    ("bos girdi", "", "eksik"),
    ("yalniz parola", PAROLA + "\n", "eksik"),
    ("iki kez dizi", girdi() + f"KNOCK_PORTS={DIZI}\n", "iki kez"),
    ("araya giren satir", f"KNOCK_PORTS={DIZI}\n{PAROLA}\nKNOCK_PROTO=tcp\nKNOCK_DELAY_MS=300\n", "beklenmeyen satır"),
]:
    kur(seq=ESKI, sshd="printf 'port 22\\nport 2222\\n'", soket="0.0.0.0:2200 (Stream)")
    rc, out = kos(stdin)
    check(f"{ad}: reddedilir", rc == 1 and neden in out and seq() == ESKI and kalinti() == [], f"{rc} {out}")
    check(f"{ad}: sir sizmaz", sizinti(out) == [], out)
kur(seq=ESKI, sshd="exit 1")
rc, out = kos(girdi())
check("SSH portu okunamazsa yazilmaz", rc == 1 and "sshd -T" in out and seq() == ESKI, out)
kur()
rc, out = kos(girdi(), euid="1000")
check("root degilse reddedilir", rc == 1 and "root" in out and seq() is None, out)

print("-- iz surme (bash -x) ile de sir yazilmaz")
kur()
rc, out = kos(girdi(), "-x")
check("bash -x: dizi ve parola izde yok", rc == 0 and sizinti(out) == [], out[-400:])
metin = SCRIPT.read_text(encoding="utf-8")
check("here-string/here-doc yok (kabuk gecici dosyaya yazabilir)", re.search(r"<<", metin) is None)

shutil.rmtree(TMP)
print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
