#!/bin/sh
# linux-hardening: iki adımlı girişi KONSOLDAN kapatır (docs/design/2fa-knock.md §5.1). Ağa ve Ansible'a ihtiyaç duymaz.
#
#   sudo /usr/local/sbin/hardening-access2fa off
#
# Bekleyen geri alma sayacını iptal eder, sshd drop-in'ini siler, PAM'deki işaretli satırı parolaya döndürür, sshd'yi yeniler.
# TOTP kayıt dosyasına dokunmaz. İkinci kez çalışınca değişiklik yoktur.
# Test için: HA_ROOT (yol öneki), HA_SSHD, HA_SYSTEMCTL, HA_ROLLBACK.
set -eu

ROOT="${HA_ROOT:-}"
SSHD="${HA_SSHD:-/usr/sbin/sshd}"
SYSTEMCTL="${HA_SYSTEMCTL:-systemctl}"
ROLLBACK="${HA_ROLLBACK:-/usr/local/sbin/hardening-rollback}"
ROLLBACK_STATE="$ROOT/var/lib/hardening-rollback"
PAM="$ROOT/etc/pam.d/sshd"
DROPIN="$ROOT/etc/ssh/sshd_config.d/00-access-2fa.conf"
STATE="$ROOT/etc/linux-hardening/access2fa.state"
MARK='pam_google_authenticator\.so.*# access2fa'

say() {
  logger -t hardening-access2fa -- "$*" 2>/dev/null || true
  echo "$*"
}

if [ "${1:-}" != off ] || [ $# -ne 1 ]; then
  echo "kullanim: sudo hardening-access2fa off" >&2
  exit 2
fi
if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then
  echo "HATA: root gerekir: sudo $0 off" >&2
  exit 1
fi

fail=0
changed=0
active() { grep -qx 'totp=yes' "$1" 2>/dev/null; }

# ÖNCE sayaç: yarıda tetiklenirse 2FA'yı geri yazabilirdi. 2FA ile ilgisi olmayan bekleyen bir geri almaya dokunulmaz.
if [ -e "$ROLLBACK_STATE/armed" ] && { active "$STATE" || active "$ROLLBACK_STATE/access2fa/state"; }; then
  if "$ROLLBACK" disarm --confirmed; then
    say "bekleyen geri alma sayaci iptal edildi"
    changed=1
  else
    say "UYARI: geri alma sayaci iptal edilemedi; 2FA'yi geri yazabilir. Sure dolduktan sonra bu komutu yeniden calistirin."
    fail=1
  fi
fi

if [ -e "$DROPIN" ]; then
  rm -f "$DROPIN"
  say "silindi: $DROPIN"
  changed=1
fi

if grep -q "$MARK" "$PAM" 2>/dev/null; then
  cp -p "$PAM" "$PAM.access2fa-tmp"
  if grep -Eq '^@include[[:space:]]+common-auth([[:space:]]|$)' "$PAM"; then
    sed "/$MARK/d" "$PAM" > "$PAM.access2fa-tmp"
  else
    sed "s/^.*$MARK.*\$/@include common-auth/" "$PAM" > "$PAM.access2fa-tmp"
  fi
  mv -f "$PAM.access2fa-tmp" "$PAM"
  say "PAM: SSH yeniden parolayi soruyor (dogrulama kodu satiri kaldirildi)"
  changed=1
fi

if active "$STATE"; then
  printf 'totp=no\n' > "$STATE"
  changed=1
fi

if [ "$changed" = 0 ] && [ "$fail" = 0 ]; then
  say "iki adimli giris zaten kapali: degisiklik yok"
  exit 0
fi

if "$SSHD" -t; then
  if "$SYSTEMCTL" is-active --quiet ssh; then
    "$SYSTEMCTL" reload ssh || { say "HATA: sshd yenilenemedi: sudo systemctl restart ssh"; fail=1; }
  fi
else
  say "HATA: sshd yapilandirmasi gecersiz (sshd -t); yukaridaki satiri duzeltin, sshd yenilenmedi"
  fail=1
fi

[ "$fail" = 0 ] && say "iki adimli giris kapatildi"
exit "$fail"
