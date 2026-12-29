#!/usr/bin/env python3
"""Konu kartları (component.yml setting_cards/settings): uygulama paketin tamamını uygular, bu yüzden önizlemeden sonra hep sorulur."""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
m = yaml.safe_load((ROOT / "component.yml").read_text(encoding="utf-8"))
bad = 0


def check(name, ok, detail=""):
    global bad
    print(f"  {'ok ' if ok else 'HATA'} {name}{'' if ok else ' ' + str(detail)}")
    bad += not ok


cards = [c["id"] for c in m["setting_cards"]]
topic = [s for s in m["settings"] if s["card"] != "erisim_koruma"]
by_var = {s["var"]: s for s in m["settings"]}
known = {v["name"] for v in m["vars"]}

check("sinirlar: en cok 40 ayar, 10 kart", len(m["settings"]) <= 40 and len(cards) <= 10, (len(m["settings"]), len(cards)))
check("her kartin simgesi var", all(c.get("icon") for c in m["setting_cards"]))
# saldırı engelleme kendi dar eylemiyle uygulanır (SSH ve duvara dokunmaz); diğer konular paketin tamamıyla
check("her konu ayari yalniz kendi eylemiyle uygulanir", all(s["apply_via"] == (["fail2ban_apply"] if s["card"] == "saldiri" else ["apply"]) for s in topic))
a = m["actions"]["apply"]
check("apply onizlemeden sonra hep sorar", a.get("ask_after_preview") is True and a["confirm"] == "yes-no" and a["requires"] == ["preview"])
check("degiskenler tanimli ve bir kez", all(s["var"] in known for s in topic) and len(by_var) == len(m["settings"]))
check("klavye etkilesimli giris kartta yok", "hardening_ssh_kbdinteractive" not in by_var)
for v in ("hardening_ssh_allow_from", "hardening_ssh_disable_password", "hardening_ssh_allow_users", "hardening_ssh_allow_groups",
          "hardening_ufw_prune_ssh", "hardening_ufw_outgoing_deny"):
    s = by_var.get(v, {})
    check(f"{v}: erisim uyarisi yazili", "access-loss" in s.get("risk", []) and bool(s.get("risk_note")), s)
print("TAMAM" if not bad else f"{bad} HATA")
sys.exit(1 if bad else 0)
