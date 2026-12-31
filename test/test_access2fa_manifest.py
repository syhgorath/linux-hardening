#!/usr/bin/env python3
"""İki adımlı giriş, dilim 1.6: manifest sözleşmesi (eylemler, kart, akış). component.json, component.yml'den üretilmiş olmalı."""
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check  # noqa: E402


m = yaml.safe_load((ROOT / "component.yml").read_text(encoding="utf-8"))
acts = {k: v for k, v in m["actions"].items() if k.startswith("access2fa_")}
check("component.json guncel", json.loads((ROOT / "component.json").read_text(encoding="utf-8")) == m)
check("dokuz eylem var", sorted(acts) == sorted(f"access2fa_{n}" for n in "status prepare enroll preview apply confirm disable knock knock_disable".split()), str(sorted(acts)))
check("hepsi yalniz generic platformda", all(a["platforms"] == ["generic"] for a in acts.values()))

print("-- erisimi degistirenler")
check("yalniz enroll terminal", [k for k, a in acts.items() if a.get("terminal")] == ["access2fa_enroll"])
check("yalniz confirm yeni giris ister", [k for k, a in acts.items() if a.get("fresh_login")] == ["access2fa_confirm"])
check("terminal adimi sudo istemez ve sonuc dosyasi yok", acts["access2fa_enroll"]["requires_sudo"] is False and "outputs" not in acts["access2fa_enroll"]
      and re.fullmatch(r"scripts/[\w.-]+\.sh", acts["access2fa_enroll"]["cmd"]) and (ROOT / acts["access2fa_enroll"]["cmd"]).exists())
kn = acts["access2fa_knock"]
check("diziyi yalniz knock adimi ister: root, sonucsuz, terminalsiz", [k for k, a in m["actions"].items() if "secret_input" in a] == ["access2fa_knock"]
      and kn["secret_input"] == "knock_sequence" and kn["requires_sudo"] is True and "outputs" not in kn and not kn.get("terminal") and (ROOT / kn["cmd"]).exists())
check("knock adimi yalniz degisken acikken kosar", [(k, a["when_var"]) for k, a in m["actions"].items() if "when_var" in a] == [("access2fa_knock", "hardening_access2fa_knock")])
check("riskli deger sorusu yok: yalniz degistiren 2FA, fail2ban, duvar kuralı, hesap ve VM eylemlerinde", [k for k, x in m["actions"].items() if x.get("risk_vars") == [] and k not in ("fail2ban_apply", "fail2ban_unban", "firewall_change", "users_change", "vm_create", "vm_finish")]
      == [k for k, x in acts.items() if "changes-config" in x["effects"]] and not [k for k, x in m["actions"].items() if x.get("risk_vars")])
check("knock_disable sunucu adi ister", acts["access2fa_knock_disable"]["confirm"] == "type-server-name")
check("apply once onizlemeyi ister", acts["access2fa_apply"]["requires"] == ["access2fa_preview"])
check("apply ve disable sunucu adi ister", acts["access2fa_apply"]["confirm"] == acts["access2fa_disable"]["confirm"] == "type-server-name")
check("status ve preview degistirmez", acts["access2fa_status"]["effects"] == [] and acts["access2fa_preview"]["effects"] == [])
check("status sudo istemez", acts["access2fa_status"]["requires_sudo"] is False)
check("prepare yalniz paket kurar", acts["access2fa_prepare"]["effects"] == ["installs-package"])
for k, a in acts.items():
    pb = re.search(r"playbooks/\S+\.yml", a["cmd"])
    if pb:
        check(f"{k}: playbook var", (ROOT / pb.group()).exists(), a["cmd"])
        text = (ROOT / pb.group()).read_text(encoding="utf-8") + "".join(p.read_text(encoding="utf-8") for p in (ROOT / "roles/hardening_access2fa/tasks").glob("*.yml"))
        check(f"{k}: sonuc satiri onekle ayni", a["outputs"]["prefix"].split()[-1] in text if "outputs" in a else True)

ignored = {ln.split()[0] for ln in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines() if ln.endswith(" export-ignore")}
declared = {a["cmd"].split()[0] for a in m["actions"].values()}
server_scripts = {str(p.relative_to(ROOT)) for p in (ROOT / "scripts").glob("access2fa-*.sh")}
check("sunucu betigi ya menude bildirilir ya pakete girmez (ikisi birden degil)", all((s in declared) != (s in ignored) for s in server_scripts), str(sorted(server_scripts)))

print("-- kart ve akis")
card = next(c for c in m["setting_cards"] if c["id"] == "erisim_koruma")
check("akis sirasi: hazirlik, kayit, dizi, onizleme, uygulama, onay", card["flow"] == ["access2fa_prepare", "access2fa_enroll", "access2fa_knock", "access2fa_preview", "access2fa_apply", "access2fa_confirm"], str(card["flow"]))
check("erisim karti yalniz kendi sayfasinda", not [c["id"] for c in m["setting_cards"] if c.get("catalog")])
check("hazirlik uyarisi kurdugu butun paketleri soyler", all(x in acts["access2fa_prepare"]["warnings"][0] for x in
      sum((yaml.safe_load((ROOT / "roles/hardening_access2fa/defaults/main.yml").read_text(encoding="utf-8"))[k] for k in ("hardening_access2fa_packages", "hardening_access2fa_knock_packages")), [])))
cs = {s["id"]: s for s in m["settings"] if s["card"] == "erisim_koruma"}
check("kartta iki ayar: totp, knock", list(cs) == ["totp", "knock"], str(list(cs)))
ks = cs["knock"]
check("knock ayari: degisken, eylemler, durum, risk", ks["var"] == "hardening_access2fa_knock" and ks["apply_via"] == ["access2fa_apply", "access2fa_knock_disable"]
      and ks["state"] == {"action": "access2fa_status", "key": "knock"} and "access-loss" in ks["risk"])
check("knock akisi: kart akisindan yalniz 2FA kaydi duser", ks.get("flow") == [x for x in card["flow"] if x != "access2fa_enroll"], str(ks.get("flow")))
check("knock paketlerini prepare kurar (akista kalmali)", "hardening_access2fa_knock_packages" in (ROOT / "roles/hardening_access2fa/tasks/prepare.yml").read_text(encoding="utf-8"))
st = cs["totp"]
check("totp kart akisini kullanir (knock aciksa diziyi de yazar)", "flow" not in st)
check("ayar: degisken tanimli, apply_via apply ve disable", st["var"] == "hardening_access2fa_totp" and st["apply_via"] == ["access2fa_apply", "access2fa_disable"])
check("ayar: durum status'tan totp", st["state"] == {"action": "access2fa_status", "key": "totp"})
check("ayar erisim kaybi riski tasir", "access-loss" in st["risk"])
vs = {v["name"]: v for v in m["vars"]}
check("totp degiskeni: bool, varsayilan false, warn_if true", vs["hardening_access2fa_totp"]["type"] == "bool" and vs["hardening_access2fa_totp"]["default"] is False
      and vs["hardening_access2fa_totp"]["warn_if"] is True)
t = vs["hardening_access2fa_rollback_timeout"]
check("sure degiskeni: 120-3600, varsayilan 600", (t["min"], t["max"], t["default"]) == (120, 3600, 600))
k, o, i = (vs[f"hardening_access2fa_{n}"] for n in ("knock", "knock_open_seconds", "interface"))
check("knock degiskeni: bool, varsayilan false, warn_if true", (k["type"], k["default"], k.get("warn_if")) == ("bool", False, True))
check("acik kalma suresi 10-300, varsayilan 30; arayuz varsayilani bos", (o["min"], o["max"], o["default"], i["default"]) == (10, 300, 30, ""))
d = yaml.safe_load((ROOT / "roles/hardening_access2fa/defaults/main.yml").read_text(encoding="utf-8"))
check("varsayilanlar rol varsayilaniyla ayni", d["hardening_access2fa_totp"] is False and d["hardening_access2fa_rollback_timeout"] == 600)

print("TAMAM" if lib.fails == 0 else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
