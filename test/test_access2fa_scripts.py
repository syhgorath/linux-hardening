#!/usr/bin/env python3
"""İki adımlı giriş, dilim 1.4: kayıt betiği (access2fa-enroll.sh) ve konsoldan kurtarma betiği (hardening-access2fa off).

Sahte google-authenticator / unix_chkpwd / sshd / systemctl ve sahte dosya ağacıyla. Kurtarma ayrıca GERÇEK geri alma betiğiyle sınanır.
Sır hijyeni: parola ve kayıt sırrı HOME'daki kayıt dosyası dışında hiçbir dosyaya yazılmamalı.
"""
import getpass
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from jinja2 import Environment

ROOT = Path(__file__).resolve().parent.parent
ENROLL = ROOT / "scripts/access2fa-enroll.sh"
OFF = ROOT / "roles/hardening_access2fa/files/hardening-access2fa.sh"
ME = getpass.getuser()
PAROLA, SIR = "KANARYA-PAROLA-7731", "KANARYASIR234567"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402


TMP = Path(tempfile.mkdtemp())
BIN, HOME, FS, LOG = TMP / "bin", TMP / "home", TMP / "fs", TMP / "calls.log"


def fake(name, body):
    BIN.mkdir(exist_ok=True)
    f = BIN / name
    f.write_text("#!/bin/sh\n" + body + "\n")
    f.chmod(0o755)
    return f


def files_with(needle):
    return sorted(str(p.relative_to(TMP)) for p in TMP.rglob("*") if p.is_file() and BIN not in p.parents and needle.encode() in p.read_bytes())


def enroll_setup(existing=None, chk_ok=True, tool="ok", state=None, modes="NONE,ANSI,UTF8,UTF8_INVERSE,UTF8_GREY", help_rc=0):
    for d in (BIN, HOME, FS):
        shutil.rmtree(d, ignore_errors=True)
    HOME.mkdir()
    FS.mkdir()
    LOG.write_text("")
    if existing is not None:
        (HOME / ".google_authenticator").write_text(existing)
    if state:
        (FS / "state").write_text(state)
    # sahte unix_chkpwd: parolayı stdin'den okur, argümanda görmemeli
    fake("unix_chkpwd", f'echo "chkpwd $*" >> "{LOG}"; p=$(tr -d "\\000"); [ "$p" = "{PAROLA if chk_ok else "baska"}" ]')
    write = f'for a; do [ "$prev" = -s ] && out=$a; prev=$a; done; printf "%s\\n" {SIR} > "$out"; chmod 400 "$out"; echo "QR-BURADA {SIR}"'
    fake("google-authenticator", f'[ "$1" = --help ] && {{ echo "-Q, --qr-mode={{{modes}}}" >&2; exit {help_rc}; }}; echo "ga $*" >> "{LOG}"; prev=""; ' + {"ok": write, "fail": write + "; exit 1", "empty": "exit 0"}[tool])


def enroll(stdin):
    env = {**os.environ, "HOME": str(HOME), "PATH": f"{BIN}:{os.environ['PATH']}", "HA_UNIX_CHKPWD": str(BIN / "unix_chkpwd"), "HA_STATE": str(FS / "state")}
    p = subprocess.run(["bash", str(ENROLL)], input=stdin, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr, LOG.read_text()


def record():
    f = HOME / ".google_authenticator"
    return f.read_text() if f.exists() else None


def leftovers():
    return [p.name for p in HOME.iterdir() if p.name != ".google_authenticator"]


print("-- enroll")
enroll_setup()
rc, out, calls = enroll(f"{PAROLA}\n\n")
check("basarili kayit: dosya yerinde ve 0400", rc == 0 and record() == SIR + "\n" and oct((HOME / ".google_authenticator").stat().st_mode & 0o777) == "0o400", out[-600:])
check("arac tasarimdaki ayarlarla ve gecici dosyayla cagrilir", "ga -t -d -f -r 3 -R 30 -w 3 -Q UTF8_GREY -s " + str(HOME / ".2fa-kayit.") in calls, calls)
check("parola arguman olarak verilmez, ciktida gorunmez", PAROLA not in calls and PAROLA not in out and f"chkpwd {ME} nonull" in calls, calls)
check("sir yalniz kayit dosyasinda, parola hicbir dosyada", files_with(SIR) == ["home/.google_authenticator"] and files_with(PAROLA) == [], f"{files_with(SIR)} {files_with(PAROLA)}")
check("gecici klasor kalmaz", leftovers() == [], str(leftovers()))

for ad, modes, help_rc, beklenen in [("eski surum", "NONE,ANSI,UTF8", 0, "UTF8"), ("yardim hata koduyla biter", "NONE,ANSI,UTF8,UTF8_GREY", 1, "UTF8_GREY")]:
    enroll_setup(modes=modes, help_rc=help_rc)
    rc, out, calls = enroll(f"{PAROLA}\n\n")
    check(f"QR bicimi, {ad}: {beklenen}", rc == 0 and f"-Q {beklenen} -s " in calls and record() is not None, calls)

enroll_setup()
rc, out, calls = enroll("yanlis\nyanlis\nyanlis\n")
check("parola uc kez yanlis: arac calismaz, dosya yok", rc != 0 and "ga " not in calls and record() is None and calls.count("chkpwd") == 3, f"{calls} {out[-400:]}")
enroll_setup()
rc, out, calls = enroll("\n\n\n")
check("bos parola denetime bile gitmez", rc != 0 and "chkpwd" not in calls and "ga " not in calls, calls)
enroll_setup()
rc, out, calls = enroll(f"yanlis\n{PAROLA}\n\n")
check("ikinci denemede dogru parola: devam eder", rc == 0 and record() is not None, out[-400:])
enroll_setup()
rc, out, calls = enroll("")
check("girdi yoksa durur", rc != 0 and record() is None, out[-400:])

for tool in ("fail", "empty"):
    enroll_setup(existing="ESKI\n", tool=tool)
    rc, out, calls = enroll(f"e\n{PAROLA}\n\n")
    check(f"arac basarisiz ({tool}): eski kayit aynen durur, gecici kalmaz", rc != 0 and record() == "ESKI\n" and leftovers() == [], f"{record()} {leftovers()}")

enroll_setup(existing="ESKI\n")
rc, out, calls = enroll("\n")
check("kayit varken varsayilan hayir: korunur, parola bile sorulmaz", rc == 0 and record() == "ESKI\n" and calls == "", out[-400:])
enroll_setup(existing="ESKI\n")
rc, out, calls = enroll(f"e\n{PAROLA}\n\n")
check("e denince yenilenir", rc == 0 and record() == SIR + "\n", out[-400:])
enroll_setup(existing="ESKI\n", state="totp=yes\n")
rc, out, calls = enroll(f"e\n{PAROLA}\n\n")
check("2FA acikken kayit YENILENMEZ", rc == 0 and record() == "ESKI\n" and calls == "", out[-400:])
enroll_setup(state="totp=yes\n")
rc, out, calls = enroll(f"{PAROLA}\n\n")
check("2FA acik ama kayit yoksa (yeni kullanici) kayit yapilir", rc == 0 and record() is not None, out[-400:])
enroll_setup()
(BIN / "google-authenticator").unlink()
rc, out, calls = enroll(f"{PAROLA}\n")
if shutil.which("google-authenticator") is None:
    check("arac kurulu degil: hazirlik adimini soyler", rc != 0 and "hazırlık adımını" in out, out[-400:])

print("-- kurtarma (off)")
PAM0 = "# PAM configuration\n@include common-auth\naccount required pam_nologin.so\n"
PAM1 = PAM0.replace("@include common-auth", "auth required pam_google_authenticator.so # access2fa")
tpl = (ROOT / "roles/hardening_rollback/templates/hardening-rollback.sh.j2").read_text()
rb = TMP / "hardening-rollback"
rb.write_text(Environment(keep_trailing_newline=True).from_string(tpl).render(hardening_rollback_timeout=600, hardening_ssh_service="ssh"))
rb.chmod(0o755)


def p(path):
    return FS / path.lstrip("/")


def put(path, text):
    p(path).parent.mkdir(parents=True, exist_ok=True)
    p(path).write_text(text)


def read(path):
    return p(path).read_text() if p(path).exists() else None


def box(sshd_ok=True):
    for d in (BIN, HOME, FS):
        shutil.rmtree(d, ignore_errors=True)
    LOG.write_text("")
    put("/etc/pam.d/sshd", PAM0)
    p("/etc/ssh/sshd_config.d").mkdir(parents=True)
    fake("sshd", f"exit {0 if sshd_ok else 1}")
    fake("systemctl", f'echo "systemctl $*" >> "{LOG}"')


def enabled():
    put("/etc/pam.d/sshd", PAM1)
    p("/etc/pam.d/sshd").chmod(0o644)
    put("/etc/ssh/sshd_config.d/00-access-2fa.conf", "AuthenticationMethods publickey,keyboard-interactive\n")
    put("/etc/linux-hardening/access2fa.state", "totp=yes\n")
    put("/home/u/.google_authenticator", SIR + "\n")


def env():
    return {**os.environ, "HA_ROOT": str(FS), "HA_SSHD": str(BIN / "sshd"), "HA_SYSTEMCTL": str(BIN / "systemctl"), "HA_ROLLBACK": str(rb),
            "HR_ROOT": str(FS), "HR_SYSTEMCTL": str(BIN / "systemctl"), "HR_SSHD": str(BIN / "sshd"), "HR_UFW": "yok-ufw"}


def off(*args):
    r = subprocess.run(["sh", str(OFF), *args], capture_output=True, text=True, env=env(), stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout + r.stderr


def closed():
    return (read("/etc/pam.d/sshd") == PAM0 and read("/etc/ssh/sshd_config.d/00-access-2fa.conf") is None
            and read("/etc/linux-hardening/access2fa.state") == "totp=no\n")


def arm():
    subprocess.run(["sh", str(rb), "arm"], env=env(), check=True, capture_output=True)


box()
rc, out = off()
check("argumansiz calismaz", rc == 2 and "kullanim" in out, out)
rc, out = off("knock")
check("bilinmeyen alt komut calismaz", rc == 2, out)
box()
enabled()
rc, out = off("off")
check("acik 2FA kapanir: PAM parolaya doner, drop-in silinir, totp=no", rc == 0 and closed(), f"{out} {read('/etc/pam.d/sshd')}")
check("PAM izni korunur, gecici dosya kalmaz", oct(p("/etc/pam.d/sshd").stat().st_mode & 0o777) == "0o644" and sorted(x.name for x in p("/etc/pam.d").iterdir()) == ["sshd"])
check("sshd yenilenir", "systemctl reload ssh" in LOG.read_text(), LOG.read_text())
check("TOTP kaydina dokunulmaz", read("/home/u/.google_authenticator") == SIR + "\n")
LOG.write_text("")
rc, out = off("off")
check("ikinci kosu degisiklik yapmaz, sshd yenilenmez", rc == 0 and "zaten kapali" in out and "reload" not in LOG.read_text() and closed(), out)
box()
rc, out = off("off")
check("hic kurulmamis sunucu: durum dosyasi olusturulmaz", rc == 0 and read("/etc/linux-hardening/access2fa.state") is None and read("/etc/pam.d/sshd") == PAM0, out)
box()
enabled()
put("/etc/pam.d/sshd", PAM1 + "@include common-auth\n")
rc, out = off("off")
check("common-auth zaten varsa isaretli satir silinir (iki kez eklenmez)", rc == 0 and read("/etc/pam.d/sshd").count("@include common-auth") == 1 and "google" not in read("/etc/pam.d/sshd"), read("/etc/pam.d/sshd"))
box()
enabled()
put("/etc/pam.d/sshd", "auth required pam_google_authenticator.so nullok\n@include common-auth\n")
rc, out = off("off")
check("kullanicinin isaretsiz kendi 2FA satirina dokunulmaz", "pam_google_authenticator.so nullok" in read("/etc/pam.d/sshd"), out)
box(sshd_ok=False)
enabled()
rc, out = off("off")
check("sshd -t basarisiz: hata verir, sshd yenilenmez", rc != 0 and "reload" not in LOG.read_text() and "sshd -t" in out, out)

# gercek geri alma betigiyle: onay bekleyen ilk etkinlestirme
box()
arm()
enabled()
rc, out = off("off")
check("onay bekleyen kurulumda sayac iptal edilir", rc == 0 and not p("/var/lib/hardening-rollback/armed").exists() and closed(), out)
subprocess.run(["sh", str(rb), "restore"], env=env(), capture_output=True)
check("sonradan tetiklenen geri alma 2FA'yi geri getirmez", closed())
box()
enabled()
arm()
rc, out = off("off")
subprocess.run(["sh", str(rb), "restore"], env=env(), capture_output=True)
check("yedekte 2FA varken de sayac iptal edilir ve 2FA geri gelmez", rc == 0 and closed(), f"{out} {read('/etc/pam.d/sshd')}")
box()
arm()
rc, out = off("off")
check("2FA ile ilgisiz bekleyen geri almaya dokunulmaz", rc == 0 and p("/var/lib/hardening-rollback/armed").exists(), out)

shutil.rmtree(TMP, ignore_errors=True)
print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
