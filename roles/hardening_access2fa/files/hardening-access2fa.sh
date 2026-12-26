#!/bin/sh
# linux-hardening: iki adımlı girişi ve port knocking'i KONSOLDAN kapatır (docs/design/2fa-knock.md §5.1). Ağa ve Ansible'a ihtiyaç duymaz.
#
#   sudo /usr/local/sbin/hardening-access2fa off         ikisini de kapatır
#   sudo /usr/local/sbin/hardening-access2fa off knock   yalnız port knocking'i kapatır, iki adımlı giriş kalır
#
# Bekleyen geri alma sayacını iptal eder, sshd drop-in'ini siler, PAM'deki işaretli satırı parolaya döndürür, sshd'yi yeniler.
# Knock: kapı tablosu, paketin knockd'si ve sshd birim ekleri kalkar; kapı yüzünden başlamamış sshd başlatılır.
# TOTP kayıt dosyasına ve knock dizisi dosyasına (knock.seq) dokunmaz. İkinci kez çalışınca değişiklik yoktur.
# Test için: HA_ROOT (yol öneki), HA_SSHD, HA_SYSTEMCTL, HA_ROLLBACK, HA_NFT, HA_UFW.
set -eu

ROOT="${HA_ROOT:-}"
SSHD="${HA_SSHD:-/usr/sbin/sshd}"
SYSTEMCTL="${HA_SYSTEMCTL:-systemctl}"
NFT="${HA_NFT:-nft}"
UFW="${HA_UFW:-ufw}"
ROLLBACK="${HA_ROLLBACK:-/usr/local/sbin/hardening-rollback}"
ROLLBACK_STATE="$ROOT/var/lib/hardening-rollback"
PAM="$ROOT/etc/pam.d/sshd"
DROPIN="$ROOT/etc/ssh/sshd_config.d/00-access-2fa.conf"
STATE="$ROOT/etc/linux-hardening/access2fa.state"
UNITS="$ROOT/etc/systemd/system"
GATE_RULES="$ROOT/etc/linux-hardening/access2fa-gate.nft"
KNOCKD_CONF="$ROOT/etc/linux-hardening/access2fa-knockd.conf"
GATE=access2fa-gate.service
KNOCKD=access2fa-knockd.service
MARK='pam_google_authenticator\.so.*# access2fa'

say() {
  logger -t hardening-access2fa -- "$*" 2>/dev/null || true
  echo "$*"
}

case "$*" in
  off) what=all ;;
  "off knock") what=knock ;;
  *)
    echo "kullanim: sudo hardening-access2fa off [knock]" >&2
    exit 2
    ;;
esac
if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then
  echo "HATA: root gerekir: sudo $0 $*" >&2
  exit 1
fi

fail=0
changed=0
active() { grep -qx 'totp=yes' "$1" 2>/dev/null; }

knock_present() {
  grep -qx 'knock=yes' "$STATE" 2>/dev/null && return 0
  for f in "$GATE_RULES" "$KNOCKD_CONF" "$UNITS/$GATE" "$UNITS/$KNOCKD" "$UNITS/ssh.service.d/access2fa.conf" "$UNITS/ssh.socket.d/access2fa.conf"; do
    if [ -e "$f" ]; then return 0; fi
  done
  "$NFT" list table inet access2fa >/dev/null 2>&1
}

# Kartın eklediği "allow <port>/tcp" kuralı; SSH'a izin veren başka kural yoksa BIRAKILIR (bu komut erişimi asla daraltmamalı)
ufw_cleanup() {
  added=$("$UFW" show added 2>/dev/null) || return 0
  for port in $(printf '%s\n' "$added" | sed -n "s/^ufw allow \([0-9][0-9]*\)\/tcp comment 'access2fa'\$/\1/p"); do
    if printf '%s\n' "$added" | grep -v "comment 'access2fa'" | grep -E '^ufw (allow|limit) ' | grep -Eq "( port $port( |\$)| $port(/tcp)?( |\$)|OpenSSH)"; then
      "$UFW" --force delete allow "$port/tcp" >/dev/null 2>&1 || say "UYARI: ufw kurali silinemedi: allow $port/tcp"
    else
      say "ufw: allow $port/tcp BIRAKILDI (SSH icin baska izin yok)"
    fi
  done
}

# Sıra önemli: önce sshd birim ekleri kalkar; yoksa kapı durunca sshd de durur (Requires=)
knock_off() {
  rm -f "${UNITS:?}/ssh.service.d/access2fa.conf" "${UNITS:?}/ssh.socket.d/access2fa.conf"
  rmdir "$UNITS/ssh.service.d" "$UNITS/ssh.socket.d" 2>/dev/null || true
  "$SYSTEMCTL" daemon-reload || { say "HATA: systemd daemon-reload basarisiz"; fail=1; }
  "$SYSTEMCTL" disable --now "$KNOCKD" "$GATE" >/dev/null 2>&1 || true
  "$NFT" delete table inet access2fa >/dev/null 2>&1 || true
  if "$NFT" list table inet access2fa >/dev/null 2>&1; then
    say "HATA: knock kapisi silinemedi: sudo nft delete table inet access2fa"
    fail=1
  fi
  rm -f "${UNITS:?}/${GATE:?}" "${UNITS:?}/${KNOCKD:?}" "${GATE_RULES:?}" "${KNOCKD_CONF:?}"
  "$SYSTEMCTL" daemon-reload || true
  "$SYSTEMCTL" reset-failed "$KNOCKD" "$GATE" >/dev/null 2>&1 || true   # knockd durdurulunca hata koduyla cikar: "failed" izi kalmasin
  ufw_cleanup
  say "port knocking kapatildi: SSH portu vurus istemiyor"
  changed=1
}

# Kapı yüklenemediğinde sshd hiç başlamamış olabilir
start_sshd() {
  for u in ssh.socket ssh.service; do
    if "$SYSTEMCTL" is-enabled --quiet "$u" 2>/dev/null && ! "$SYSTEMCTL" is-active --quiet "$u"; then
      "$SYSTEMCTL" reset-failed "$u" >/dev/null 2>&1 || true
      if "$SYSTEMCTL" start "$u"; then say "baslatildi: $u"; else say "HATA: $u baslatilamadi"; fail=1; fi
    fi
  done
}

knock=no
if knock_present; then knock=yes; fi

# ÖNCE sayaç: yarıda tetiklenirse 2FA'yı geri yazabilirdi. 2FA ile ilgisi olmayan bekleyen bir geri almaya dokunulmaz.
cancel=no
if [ "$knock" = yes ] || [ -e "$ROLLBACK_STATE/knock/gate.service" ]; then cancel=yes; fi
if [ "$what" = all ] && { active "$STATE" || active "$ROLLBACK_STATE/access2fa/state"; }; then cancel=yes; fi
if [ -e "$ROLLBACK_STATE/armed" ] && [ "$cancel" = yes ]; then
  if "$ROLLBACK" disarm --confirmed; then
    say "bekleyen geri alma sayaci iptal edildi"
    changed=1
  else
    say "UYARI: geri alma sayaci iptal edilemedi; 2FA'yi geri yazabilir. Sure dolduktan sonra bu komutu yeniden calistirin."
    fail=1
  fi
fi

if [ "$knock" = yes ]; then knock_off; fi

if [ "$what" = all ] && [ -e "$DROPIN" ]; then
  rm -f "$DROPIN"
  say "silindi: $DROPIN"
  changed=1
fi

if [ "$what" = all ] && grep -q "$MARK" "$PAM" 2>/dev/null; then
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

if grep -qx 'knock=yes' "$STATE" 2>/dev/null; then
  if [ "$what" = knock ] && active "$STATE"; then totp=yes; else totp=no; fi
  printf 'totp=%s\nknock=no\n' "$totp" > "$STATE"
  changed=1
elif [ "$what" = all ] && active "$STATE"; then
  printf 'totp=no\n' > "$STATE"
  changed=1
fi

if [ "$changed" = 0 ] && [ "$fail" = 0 ]; then
  if [ "$what" = knock ]; then say "port knocking zaten kapali: degisiklik yok"; else say "iki adimli giris zaten kapali: degisiklik yok"; fi
  exit 0
fi

# sshd -t'den ÖNCE: hiç başlamamış sshd'de /run/sshd yoktur ve sshd -t o yüzden hata verir (ssh.service kendi denetimini yapar)
if [ "$knock" = yes ]; then start_sshd; fi
if "$SSHD" -t; then
  if "$SYSTEMCTL" is-active --quiet ssh; then
    "$SYSTEMCTL" reload ssh || { say "HATA: sshd yenilenemedi: sudo systemctl restart ssh"; fail=1; }
  fi
else
  say "HATA: sshd yapilandirmasi gecersiz (sshd -t); yukaridaki satiri duzeltin, sshd yenilenmedi"
  fail=1
fi

if [ "$fail" = 0 ] && [ "$what" = all ]; then say "iki adimli giris kapatildi"; fi
exit "$fail"
