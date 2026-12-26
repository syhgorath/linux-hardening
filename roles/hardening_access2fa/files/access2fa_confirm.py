#!/usr/bin/env python3
"""İki adımlı giriş onayının kanıtı (docs/design/2fa-knock.md §4.5).

--mark: ayar uygulandıktan hemen sonra açılış kimliğini ve çekirdek saatini yazar.
--verify: bu komutu taşıyan sshd oturumu işaretten SONRA başlamış mı VE o oturum süreci kodla (keyboard-interactive/pam) kabul
edilmiş mi. --knock ile ayrıca: o adresten işaretten sonra doğru vuruş gelmiş mi. Biri eksik ya da okunamıyorsa REDDEDER. Yanlışlıkla onayı önler; sudo yetkili kullanıcıya karşı güvenlik sınırı değildir.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time


def read(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def boot_id(proc):
    return read(f"{proc}/sys/kernel/random/boot_id").strip()


def stat(proc, pid):
    """(comm, ppid, starttime tiki)."""
    s = read(f"{proc}/{pid}/stat")
    comm = s[s.index("(") + 1:s.rindex(")")]
    rest = s[s.rindex(")") + 2:].split()
    return comm, int(rest[1]), int(rest[19])


def sessions(proc, pid):
    out = []
    for _ in range(64):
        if pid <= 1:
            break
        comm, ppid, start = stat(proc, pid)
        if comm.startswith("sshd-session"):
            out.append((pid, start))
        pid = ppid
    return out


def journal(*argv):
    r = subprocess.run(["journalctl", "-b", "-q", *argv], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    return r.stdout.splitlines() if r.returncode == 0 else []


def knocked(address, since_us):
    """knockd bu adresten tamamlanmış bir diziyi işaretten sonra kaydetmiş mi."""
    for line in journal("-o", "json", "-u", "access2fa-knockd.service"):
        e = json.loads(line)
        if e.get("MESSAGE") == f"{address}: ssh: OPEN SESAME" and int(e["__MONOTONIC_TIMESTAMP"]) > since_us:
            return True
    return False


def verify(a):
    mark = json.loads(read(a.path))
    if mark["boot_id"] != boot_id(a.proc):
        return "sunucu kurulumdan sonra yeniden başlatılmış; kanıt karşılaştırılamıyor"
    found = sessions(a.proc, a.pid)
    if not found:
        return "bu komut bir SSH oturumundan gelmiyor"
    if any(start <= mark["ticks"] for _, start in found):
        return "bu bağlantı kurulumdan ÖNCE açılmış (eski ortak oturum); yeni bir girişle onaylayın"
    wanted = re.compile(rf"^Accepted keyboard-interactive/pam for {re.escape(a.user)} from (\S+) ")
    for pid, _ in found:
        hit = next(filter(None, map(wanted.match, journal("-o", "cat", f"_PID={pid}"))), None)
        if hit and a.knock and not knocked(hit.group(1), mark["mono_us"]):
            return "bu girişin adresinden kurulumdan sonra doğru vuruş gelmemiş (knockd kaydı yok)"
        if hit:
            return ""
    return "bu girişte doğrulama kodu sorulduğuna dair kayıt yok (journal)"


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--mark", action="store_true")
    g.add_argument("--verify", action="store_true")
    ap.add_argument("--path", required=True)
    ap.add_argument("--user", default="")
    ap.add_argument("--knock", action="store_true")
    ap.add_argument("--proc", default="/proc")
    ap.add_argument("--pid", type=int, default=os.getpid())
    a = ap.parse_args()
    if a.mark:
        ticks = int(float(read(f"{a.proc}/uptime").split()[0]) * os.sysconf("SC_CLK_TCK"))
        fd = os.open(a.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            # journal CLOCK_MONOTONIC, /proc ise açılıştan beri geçen süreyi (uyku dahil) kullanır: ikisi ayrı yazılır
            json.dump({"boot_id": boot_id(a.proc), "ticks": ticks, "mono_us": time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000}, f)
        return
    try:
        reason = verify(a) if a.user else "kullanıcı adı verilmedi"
    except (OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired) as e:
        reason = f"kanıt okunamadı ({type(e).__name__})"
    print(json.dumps({"ok": not reason, "reason": reason}, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
