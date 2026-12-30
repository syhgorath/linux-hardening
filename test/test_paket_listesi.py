#!/usr/bin/env python3
"""hardening_preflight/paket_listesi: gereken paketin adayı yoksa apt listesi yenilenir (önizlemede de), varsa dokunulmaz; rollerden ÖNCE koşar.
Sahte apt-cache/apt-get ile gerçek Ansible koşusu; gerçek sisteme dokunmaz."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402

TASKS = lib.load("roles/hardening_preflight/tasks/paket_listesi.yml")
ESKI_PATH = os.environ["PATH"]


def kos(eksik, vars_=None, check_mode=False, dusen=0):
    """eksik: adayı olmayan paketler; dusen: kaç `apt-get update` denemesi hata versin. (rc, çıktı, update sayısı, sorulan paketler)"""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "apt-cache").write_text(f'#!/bin/sh\n[ "$LC_ALL" = C ] || exit 9\necho "$2" >> {d}/soru\ncase " {eksik} " in *" $2 "*) echo "  Candidate: (none)" ;; *) echo "  Candidate: 1.0" ;; esac\n')
        (d / "apt-get").write_text(f'#!/bin/sh\necho "$@" >> {d}/update\n[ "$(wc -l < {d}/update)" -gt {dusen} ]\n')
        for f in ("apt-cache", "apt-get"):
            (d / f).chmod(0o755)
        os.environ["PATH"] = f"{d}:{ESKI_PATH}"
        try:
            tasks = [{**t, "delay": 0} if "delay" in t else t for t in TASKS]
            rc, out = lib.play_tasks(tasks, vars_, check_mode=check_mode)
        finally:
            os.environ["PATH"] = ESKI_PATH
        oku = lambda ad: (d / ad).read_text().split("\n")[:-1] if (d / ad).exists() else []
        return rc, out, oku("update"), oku("soru")


rc, out, up, soru = kos("")
check("adaylar varsa liste yenilenmez", rc == 0 and up == [] and "dma" in soru and "ufw" in soru, out)
rc, out, up, _ = kos("dma")
check("adayı olmayan paket varsa liste bir kez yenilenir", rc == 0 and up == ["update"], out)
rc, out, up, _ = kos("dma", check_mode=True)
check("önizlemede (--check) de yenilenir", rc == 0 and up == ["update"], out)
check("yenileme değişiklik sayılmaz", "changed=0" in out, out)
rc, out, up, _ = kos("dma", dusen=1)
check("geçici hata (apt kilidi, ağ) yeniden denenir", rc == 0 and len(up) == 2, out)
rc, out, up, _ = kos("dma", dusen=99)
check("yenilenemezse durur", rc != 0, out)
rc, out, up, soru = kos("dma ufw", {"hardening_platform": "proxmox-host"})
check("Proxmox'ta dma ve ufw aranmaz (orada kurulmaz)", rc == 0 and up == [] and not {"dma", "ufw"} & set(soru), soru)
rc, out, up, soru = kos("aide", {"hardening_aide_enabled": False})
check("kapalı alanın paketi aranmaz", rc == 0 and up == [] and "aide" not in soru, soru)
alanlar = {f"hardening_{a}_enabled": False for a in ("base", "auth", "apparmor", "auditd", "fail2ban", "aide", "ufw")}
rc, out, up, soru = kos("dma", alanlar)
check("bütün alanlar kapalıyken hata vermez, bir şey yapmaz", rc == 0 and up == [] and soru == [], out)

pb = lib.load("playbooks/harden.yml")[0]
adim = next((t for t in pb["pre_tasks"] if t.get("ansible.builtin.include_role", {}).get("tasks_from") == "paket_listesi"), None)
check("harden.yml rollerden önce (pre_tasks) çağırır", adim is not None)
sira = [t.get("ansible.builtin.include_role", {}).get("tasks_from") for t in pb["pre_tasks"]]
check("erişim korumalarından SONRA (onlar durduracaksa sunucuya dokunulmaz)", sira.index("paket_listesi") > max(sira.index("access"), sira.index("access2fa")), sira)
beklenen = {"base", "auth", "apparmor", "auditd", "fail2ban", "aide", "ufw"}
check("tek rol koşusunda (--tags) da çalışır", adim is not None and set(adim["tags"]) == beklenen and set(adim["ansible.builtin.include_role"]["apply"]["tags"]) == beklenen)

sys.exit(1 if lib.fails else 0)
