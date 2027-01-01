#!/usr/bin/env python3
"""Her değişkenin KeyLab'da yeri var: ya `settings` (temel) ya da `card` + `section` + `label` (Gelişmiş). Kartsız kalanlar burada, nedeniyle."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import ROOT, check_eq as check  # noqa: E402

KARTSIZ = {
    "hardening_ufw_rule_add": "KeyLab doldurur (firewall_change)",
    "hardening_ufw_rule_comment": "KeyLab doldurur (firewall_change)",
    "hardening_ufw_rule_delete": "KeyLab doldurur (firewall_change)",
    "hardening_user_op": "KeyLab doldurur (users_change)",
    "hardening_user_name": "KeyLab doldurur (users_change)",
    "hardening_user_key": "KeyLab doldurur (users_change)",
    "hardening_user_key_id": "KeyLab doldurur (users_change)",
    "hardening_user_sudo": "KeyLab doldurur (users_change)",
    "hardening_vm_spec": "KeyLab doldurur (vm_create)",
    "hardening_vm_key": "KeyLab doldurur (vm_create)",
    "hardening_vm_id": "KeyLab doldurur (vm_finish)",
    "hardening_fail2ban_unban": "KeyLab doldurur (fail2ban_unban)",
    "hardening_remove_items": "yalnız kaldırma eylemleri",
    "hardening_remove_restore_from": "yalnız kaldırma eylemleri",
    "hardening_platform": "sunucu eklenirken seçilir",
    "hardening_ssh_kbdinteractive": "iki adımlı giriş kendi kartından kurulur",
}
m = json.loads((ROOT / "component.json").read_text(encoding="utf-8"))
temel = {s["var"] for s in m["settings"]}
kartlar = {c["id"] for c in m["setting_cards"]}
yersiz = [v["name"] for v in m["vars"] if v["name"] not in temel and not (v.get("card") and v.get("section") and v.get("label"))]
check("her degiskenin yeri var (ya da nedeni yazili)", sorted(KARTSIZ), sorted(yersiz))
check("temel ayar Gelismis'te yinelenmez", [v["name"] for v in m["vars"] if v["name"] in temel and v.get("card")], [])
check("kartlar tanimli", sorted({v["card"] for v in m["vars"] if v.get("card")} - kartlar), [])
adlar = [(v["card"], v["label"]) for v in m["vars"] if v.get("card")] + [(s["card"], s["label"]) for s in m["settings"]]
check("ayni kartta iki ayar ayni adi tasimaz", sorted({a for a in adlar if adlar.count(a) > 1}), [])
pve = {v["name"] for v in m["vars"] if v.get("platforms") == ["proxmox-host"]}
check("Proxmox degiskenleri yalniz Proxmox kartinda", sorted(v for v in pve if v not in {s["var"] for s in m["settings"] if s["card"] == "proxmox"}
      and next(x for x in m["vars"] if x["name"] == v).get("card") != "proxmox" and v not in KARTSIZ), [])
print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
