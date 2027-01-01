#!/usr/bin/env python3
"""Eylem onay düzeyleri (component.yml + türetilmiş component.json).

`apply` bilinçli olarak evet/hayır ister (önizleme şartıyla); diğer değiştiren eylemler sunucu adını yazdırmaya devam eder.
Tablo tam eşleşir: yeni eylem eklenince onay düzeyi burada açıkça yazılmalı.
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402


WANT = {
    "audit": "yes-no", "logs": "none",
    "fail2ban_status": "none",
    "fail2ban_apply": "yes-no",
    "fail2ban_unban": "yes-no",
    "firewall_status": "none",
    "firewall_change": "yes-no",
    "users_status": "none",
    "users_change": "yes-no",
    "vm_status": "none",
    "vm_create": "yes-no",
    "vm_finish": "yes-no",
    "preview": "none",
    "apply": "yes-no",
    "pve_firewall_preview": "none",
    "pve_firewall_apply": "type-server-name",
    "rollback_status": "none",
    "rollback_disarm": "type-server-name",
    "rollback_now": "type-server-name",
    "kaldir_onizle": "none",
    "kaldir": "type-server-name",
    "kaldir_geri_yukle": "type-server-name",
    "access2fa_status": "none",
    "access2fa_prepare": "yes-no",
    "access2fa_enroll": "yes-no",
    "access2fa_preview": "none",
    "access2fa_apply": "type-server-name",
    "access2fa_confirm": "yes-no",
    "access2fa_disable": "type-server-name",
    "access2fa_knock": "yes-no",
    "access2fa_knock_disable": "type-server-name",
}

for fname, comp in (
    ("component.yml", yaml.safe_load((ROOT / "component.yml").read_text(encoding="utf-8"))),
    ("component.json", json.loads((ROOT / "component.json").read_text(encoding="utf-8"))),
):
    acts = comp["actions"]
    check(f"{fname}: eylem onaylari", WANT, {n: a.get("confirm") for n, a in acts.items()})
    check(f"{fname}: apply onizleme sarti ve uyarilar duruyor", (["preview"], True), (acts["apply"].get("requires"), bool(acts["apply"].get("warnings"))))

print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
