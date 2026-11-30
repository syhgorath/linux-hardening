#!/usr/bin/env bash
# playbooks/rollback.yml: varsayılan koşu YALNIZCA status; disarm/now açıkça --tags ile istenmeden ÇALIŞMAZ.
# shellcheck source=test/lib.sh
. "$(dirname "$0")/lib.sh"
PB="$ROOT/playbooks/rollback.yml"

list() { # ek argumanlar -> secilen gorev adlari
  ap -i "$TESTDIR/inventory-local.yml" "$PB" --list-tasks "$@" | grep -E '^\s+(Check|Say|Read|Show|Disarm|Restore)' | sed -E 's/^\s+//; s/\s+TAGS:.*$//'
}
all_default=$(list)
expect_contains "varsayilan: status okunur" "$all_default" "Read status"
expect_contains "varsayilan: durum gosterilir" "$all_default" "Show status"
expect_not_contains "varsayilan: DISARM CALISMAZ" "$all_default" "Disarm"
expect_not_contains "varsayilan: RESTORE CALISMAZ" "$all_default" "Restore previous state"

dis=$(list --tags disarm)
expect_contains "--tags disarm: disarm calisir" "$dis" "Disarm"
expect_not_contains "--tags disarm: restore CALISMAZ" "$dis" "Restore previous state"

now=$(list --tags now)
expect_contains "--tags now: restore calisir" "$now" "Restore previous state"
expect_not_contains "--tags now: disarm CALISMAZ" "$now" "Disarm"

st=$(list --tags status)
expect_contains "--tags status: status" "$st" "Read status"

# Koruma/preflight YOK (kontrol kaybindan sonra da calisabilmeli)
text=$(cat "$PB")
expect_not_contains "preflight gerektirmez" "$text" "hardening_preflight"

# Sonuc satiri: betik kurulu degilken sabit anahtarlar, YAML ciktisinda TEK (katlanmamis) satir
if [ ! -e /usr/local/sbin/hardening-rollback ]; then
  out=$(ANSIBLE_CALLBACK_RESULT_FORMAT=yaml ap -i "$TESTDIR/inventory-local.yml" "$PB" 2>&1)
  want="SSHPOCKET_RESULT linux-hardening.rollback_status installed=no armed=unknown timer=unknown remaining_seconds=unknown timeout_seconds=unknown"
  if printf '%s\n' "$out" | grep -qxE "[[:space:]]*$want"; then ok "kurulu degil: sonuc satiri tek satir (yaml)"; else bad "sonuc satiri bulunamadi/katlanmis"; fi
else
  ok "betik bu makinede kurulu: kurulu-degil satiri atlandi"
fi

# Sahte betikle (hardening_rollback_ctl_path): yeni betik satirini oldugu gibi, eski betik (v0.1.0) ciktisini yeni satira cevirerek gosterir
printf '#!/bin/sh\necho "SSHPOCKET_RESULT linux-hardening.rollback_status installed=yes armed=yes timer=active remaining_seconds=212 timeout_seconds=300"\n' > "$TMP/yeni-betik"
printf '#!/bin/sh\necho armed=yes\necho timer=active\necho "Fri 2026-10-16 10:00:00 UTC 3min left n/a n/a hardening-rollback.timer hardening-rollback.service"\n' > "$TMP/eski-betik"
printf '#!/bin/sh\necho armed=garip\necho timer=\n' > "$TMP/bozuk-betik"
chmod +x "$TMP/yeni-betik" "$TMP/eski-betik" "$TMP/bozuk-betik"
status_line() { # betik -> yaml ciktisindaki sonuc satiri
  ANSIBLE_CALLBACK_RESULT_FORMAT=yaml ap -i "$TESTDIR/inventory-local.yml" "$PB" --tags status -e "hardening_rollback_ctl_path=$1" \
    | grep -E '^[[:space:]]+SSHPOCKET_RESULT ' | sed -E 's/^[[:space:]]+//'
}
P="SSHPOCKET_RESULT linux-hardening.rollback_status"
expect_eq "yeni betik: satir oldugu gibi" "$P installed=yes armed=yes timer=active remaining_seconds=212 timeout_seconds=300" "$(status_line "$TMP/yeni-betik")"
expect_eq "eski betik: satir cevrilir" "$P installed=yes armed=yes timer=active remaining_seconds=unknown timeout_seconds=unknown" "$(status_line "$TMP/eski-betik")"
expect_eq "bozuk cikti: unknown" "$P installed=yes armed=unknown timer=unknown remaining_seconds=unknown timeout_seconds=unknown" "$(status_line "$TMP/bozuk-betik")"
# disarm: armed iken changed=1, armed degilken changed=0 (sshpocket turu: armed=no iken changed=1 donuyordu)
printf '#!/bin/sh\necho disarmed\n' > "$TMP/disarm-armed"
printf '#!/bin/sh\necho "armed degil: yapilacak bir sey yok"\n' > "$TMP/disarm-degil"
chmod +x "$TMP/disarm-armed" "$TMP/disarm-degil"
disarm_recap() { ap -i "$TESTDIR/inventory-local.yml" "$PB" --tags disarm -e "hardening_rollback_ctl_path=$1" 2>&1 | grep -E 'changed=' | sed -E 's/.*(changed=[0-9]+).*/\1/'; }
expect_eq "disarm armed iken: changed=1" "changed=1" "$(disarm_recap "$TMP/disarm-armed")"
expect_eq "disarm armed degilken: changed=0" "changed=0" "$(disarm_recap "$TMP/disarm-degil")"
# disarm onay bekleyen 2FA degisikliginde reddedilirse (cikis 4) playbook basarisiz olur ve nedeni gosterir
printf '#!/bin/sh\necho "HATA: iki adimli giris degisikligi onay bekliyor; disarm REDDEDILDI"\nexit 4\n' > "$TMP/disarm-ret"; chmod +x "$TMP/disarm-ret"
out=$(ap -i "$TESTDIR/inventory-local.yml" "$PB" --tags disarm -e "hardening_rollback_ctl_path=$TMP/disarm-ret")
expect_contains "disarm reddi: playbook basarisiz" "$out" "failed=1"
expect_contains "  nedeni gorunur" "$out" "disarm REDDEDILDI"
finish
