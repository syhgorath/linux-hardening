#!/bin/sh
# Ansible tarafından yönetilir (hardening_rollback). Elle düzenlemeyin.
#
#   hardening-rollback arm      önceki durumu yedekler (zaten armed ise yedeği korur), zamanlayıcıyı başlatır
#   hardening-rollback disarm   değişiklik onaylandı: armed'ı ve yedeği siler, zamanlayıcıyı durdurur. İki adımlı giriş değişikliği onay
#                               bekliyorsa REDDEDER (çıkış 4); yalnız yeni girişle onaylayan eylem `disarm --confirmed` kullanır
#   hardening-rollback pending  iki adımlı giriş değişikliği onay bekliyor mu: pending=yes|no
#   hardening-rollback restore  önceki duruma döner (zamanlayıcı bunu çağırır); armed değilse hiçbir şey yapmaz
#   hardening-rollback status   durumu TEK satir olarak yazar (kararli anahtarlar; docs/design/rollback-timer.md 4.4)
#   hardening-rollback changed  erişim dosyaları arm anındaki yedekle aynı mı: "fark: <yol>" satırları ve son satırda changed=yes|no|unknown
#
# Kapsam: sshd drop-in, ufw dosyaları, Proxmox pve-firewall (cluster.fw), PAM (common-* dosyaları, /var/lib/pam durumu, hardening-faillock profili, faillock.conf) ve
# iki adımlı giriş dosyaları (sshd 00-access-2fa.conf, access2fa.state, 2FA söz konusuysa /etc/pam.d/sshd; docs/design/2fa-knock.md) ve knock kapısı
# (nft tablosu, paketin knockd ayarı, iki servis, sshd birim ekleri; yalnız arm'dan beri değiştiyse). PAM geri alınırken
# kilit sayaçları (/run/faillock) da silinir: geri alma kimseyi kilitli bırakmamalı.
#
# Test için ortam değişkenleri: HR_ROOT (yol öneki), HR_UFW, HR_PVEFW, HR_SSHD, HR_NFT, HR_SYSTEMCTL, HR_SSH_SERVICE, HR_NOW (epoch saniye), HR_BOOT_ID (açılış kimliği dosyası).
set -eu

ROOT="${HR_ROOT:-}"
STATE="$ROOT/var/lib/hardening-rollback"
ARMED="$STATE/armed"
RESTORED="$STATE/restored"   # restore tamamlaninca yazilir (epoch): armed degilken disarm "zamanlayici onceden tetiklendi"yi sessiz gecmesin
DROPIN="$ROOT/etc/ssh/sshd_config.d/00-hardening.conf"
UFWDIR="$ROOT/etc/ufw"
UFW="${HR_UFW:-ufw}"
PVEFW="${HR_PVEFW:-pve-firewall}"
PVE_FW_FILE="$ROOT/etc/pve/firewall/cluster.fw"
SSHD="${HR_SSHD:-/usr/sbin/sshd}"
SYSTEMCTL="${HR_SYSTEMCTL:-systemctl}"
NFT="${HR_NFT:-nft}"
DEFAULT_SSH_SERVICE='ssh'
SSH_SERVICE="${HR_SSH_SERVICE:-$DEFAULT_SSH_SERVICE}"
TIMER="hardening-rollback.timer"
TIMEOUT_SECONDS=300
UFW_FILES="ufw.conf user.rules user6.rules"
PAMDIR="$ROOT/etc/pam.d"
PAMSTATEDIR="$ROOT/var/lib/pam"
PAMCONFIGS="$ROOT/usr/share/pam-configs"
FAILLOCK_PROFILE_NAME='hardening-faillock*'
FAILLOCK_CONF="$ROOT/etc/security/faillock.conf"
FAILLOCK_TALLY="$ROOT/run/faillock"
PAM_FILES="common-auth common-account common-password common-session common-session-noninteractive"
PAM_STATE_FILES="account auth password session session-noninteractive seen"
FA_PAM="$ROOT/etc/pam.d/sshd"
FA_DROPIN="$ROOT/etc/ssh/sshd_config.d/00-access-2fa.conf"
FA_STATE="$ROOT/etc/linux-hardening/access2fa.state"
FA_MARK='# access2fa'   # paketin /etc/pam.d/sshd'ye yazdığı satırın işareti
KN_FILES="gate.nft knockd.conf gate.service knockd.service ssh.service.conf ssh.socket.conf"   # yollar: kn_path
KN_GATE=access2fa-gate.service
KN_KNOCKD=access2fa-knockd.service
BOOT_ID="${HR_BOOT_ID:-/proc/sys/kernel/random/boot_id}"

# systemd altinda (INVOCATION_ID dolu) stdout zaten journal'a (hardening-rollback etiketiyle) gider; logger'i da
# cagirmak her satiri iki kez kaydederdi. Elle/Ansible calistirmada stdout journal'a gitmez: logger ile yazilir.
log() {
  if [ -z "${INVOCATION_ID:-}" ]; then
    logger -t hardening-rollback -- "$*" 2>/dev/null || true
  fi
  echo "$*"
}

do_backup() {
  mkdir -p "$STATE/ufw"
  chmod 0700 "$STATE"
  rm -f "$STATE/had-dropin" "$STATE/00-hardening.conf" "$STATE/ufw-active"
  for f in $UFW_FILES; do rm -f "$STATE/ufw/$f"; done
  pam_clear_backup
  if [ -e "$DROPIN" ]; then
    cp -p "$DROPIN" "$STATE/00-hardening.conf"
    : > "$STATE/had-dropin"
  fi
  for f in $UFW_FILES; do
    if [ -e "$UFWDIR/$f" ]; then cp -p "$UFWDIR/$f" "$STATE/ufw/$f"; fi
  done
  pam_backup
  pve_backup
  fa_backup
  kn_backup
  if "$UFW" status 2>/dev/null | grep -q '^Status: active'; then
    echo yes > "$STATE/ufw-active"
  else
    echo no > "$STATE/ufw-active"
  fi
}

# Proxmox pve-firewall (yalnizca /etc/pve/firewall dizini varsa): cluster.fw ve guvenlik duvarinin acik/kapali durumu.
# pmxcfs (FUSE) chown/chmod desteklemez: cp -p yerine cat ile yalniz ICERIK kopyalanir.
pve_clear_backup() {
  rm -rf "$STATE/pve-firewall"
}

pve_backup() {
  pve_clear_backup
  if [ -d "$(dirname "$PVE_FW_FILE")" ]; then
    mkdir -p "$STATE/pve-firewall"
    if [ -e "$PVE_FW_FILE" ]; then
      cat "$PVE_FW_FILE" > "$STATE/pve-firewall/cluster.fw"
      : > "$STATE/pve-firewall/had-file"
    fi
    : > "$STATE/pve-firewall/present"
  fi
}

pve_restore() {
  if [ -e "$STATE/pve-firewall/present" ]; then
    if [ -e "$STATE/pve-firewall/had-file" ]; then
      cat "$STATE/pve-firewall/cluster.fw" > "$PVE_FW_FILE" || log "UYARI: cluster.fw geri yazilamadi"
      log "pve-firewall cluster.fw onceki icerige donduruldu"
    else
      rm -f "$PVE_FW_FILE" || log "UYARI: cluster.fw silinemedi"
      log "pve-firewall cluster.fw onceden yoktu: silindi"
    fi
    # kurallar hemen uygulansin; olmazsa son care: guvenlik duvarini durdur (kurallar kalkar)
    if ! "$PVEFW" restart >/dev/null 2>&1; then
      log "UYARI: pve-firewall restart basarisiz; pve-firewall stop deneniyor"
      "$PVEFW" stop >/dev/null 2>&1 || log "UYARI: pve-firewall stop basarisiz"
    fi
  fi
}

# İki adımlı giriş dosyaları: hiçbiri yoksa yedek yalnız "present" işaretinden ibarettir.
fa_clear_backup() {
  rm -rf "$STATE/access2fa"
}

fa_backup() {
  fa_clear_backup
  mkdir -p "$STATE/access2fa"
  if [ -e "$FA_PAM" ]; then cp -p "$FA_PAM" "$STATE/access2fa/pam-sshd"; fi
  if [ -e "$FA_DROPIN" ]; then cp -p "$FA_DROPIN" "$STATE/access2fa/dropin"; fi
  if [ -e "$FA_STATE" ]; then cp -p "$FA_STATE" "$STATE/access2fa/state"; fi
  : > "$STATE/access2fa/present"
}

# arm anında vardıysa geri yaz, yoktuysa sil
fa_restore_file() { # hedef yedek
  if [ -e "$2" ]; then
    cp -p "$2" "$1" || log "UYARI: $1 geri yazilamadi"
  elif [ -e "$1" ]; then
    rm -f "$1" || log "UYARI: $1 silinemedi"
    log "$1 onceden yoktu: silindi"
  fi
}

# /etc/pam.d/sshd yalniz 2FA soz konusuysa (satir isareti ya da durum dosyasi; simdi veya arm aninda) geri yazilir: 2FA'siz sunucuda
# apply sirasinda paket guncellemesinin yazdigi dosya ezilmez.
fa_involved() {
  [ -e "$FA_STATE" ] || [ -e "$STATE/access2fa/state" ] || grep -qF "$FA_MARK" "$FA_PAM" 2>/dev/null || grep -qF "$FA_MARK" "$STATE/access2fa/pam-sshd" 2>/dev/null
}

fa_restore() {
  [ -e "$STATE/access2fa/present" ] || return 0   # eski surumun yedegi: dokunma
  if [ -e "$STATE/access2fa/pam-sshd" ] && fa_involved; then
    cp -p "$STATE/access2fa/pam-sshd" "$FA_PAM" || log "UYARI: $FA_PAM geri yazilamadi"
    log "iki adimli giris: /etc/pam.d/sshd onceki icerige donduruldu"
  fi
  fa_restore_file "$FA_DROPIN" "$STATE/access2fa/dropin"
  fa_restore_file "$FA_STATE" "$STATE/access2fa/state"
}

# Knock kapisi (docs/design/2fa-knock.md 4.3): hepsi pakete ait dosyalar; dagitimin knockd.service ve /etc/knockd.conf'una dokunulmaz.
kn_path() {
  case "$1" in
    gate.nft) echo "$ROOT/etc/linux-hardening/access2fa-gate.nft" ;;
    knockd.conf) echo "$ROOT/etc/linux-hardening/access2fa-knockd.conf" ;;
    gate.service) echo "$ROOT/etc/systemd/system/$KN_GATE" ;;
    knockd.service) echo "$ROOT/etc/systemd/system/$KN_KNOCKD" ;;
    ssh.service.conf) echo "$ROOT/etc/systemd/system/ssh.service.d/access2fa.conf" ;;
    ssh.socket.conf) echo "$ROOT/etc/systemd/system/ssh.socket.d/access2fa.conf" ;;
  esac
}

kn_clear_backup() {
  rm -rf "${STATE:?}/knock"
}

kn_backup() {
  kn_clear_backup
  mkdir -p "$STATE/knock"
  for f in $KN_FILES; do
    if [ -e "$(kn_path "$f")" ]; then cp -p "$(kn_path "$f")" "$STATE/knock/$f"; fi
  done
  : > "$STATE/knock/present"
}

kn_differs() {
  for f in $KN_FILES; do
    if [ -e "$STATE/knock/$f" ]; then
      cmp -s "$(kn_path "$f")" "$STATE/knock/$f" || return 0
    elif [ -e "$(kn_path "$f")" ]; then
      return 0
    fi
  done
  return 1
}

kn_touched=no
kn_restore() {
  [ -e "$STATE/knock/present" ] || return 0   # eski surumun yedegi: dokunma
  kn_differs || return 0                      # siradan apply knock'a dokunmaz: calisan kapi yeniden kurulmaz
  kn_touched=yes
  mkdir -p "$ROOT/etc/linux-hardening" "$ROOT/etc/systemd/system/ssh.service.d" "$ROOT/etc/systemd/system/ssh.socket.d"
  # sshd birim ekleri EN ONCE: kapi durdurulurken sshd'yi de durdurmasinlar (Requires=)
  for f in ssh.service.conf ssh.socket.conf; do fa_restore_file "$(kn_path "$f")" "$STATE/knock/$f"; done
  "$SYSTEMCTL" daemon-reload || log "UYARI: systemd daemon-reload basarisiz"
  if [ -e "$STATE/knock/gate.service" ]; then
    for f in $KN_FILES; do fa_restore_file "$(kn_path "$f")" "$STATE/knock/$f"; done
    "$SYSTEMCTL" daemon-reload || log "UYARI: systemd daemon-reload basarisiz"
    "$SYSTEMCTL" enable "$KN_GATE" "$KN_KNOCKD" >/dev/null 2>&1 || true
    "$SYSTEMCTL" start "$KN_GATE" || log "UYARI: knock kapisi baslatilamadi"
    "$NFT" -f "$(kn_path gate.nft)" || log "UYARI: knock kapisi kurallari yuklenemedi"
    "$SYSTEMCTL" restart "$KN_KNOCKD" || log "UYARI: knockd baslatilamadi"
    log "knock kapisi onceki haline donduruldu"
  else
    "$SYSTEMCTL" disable --now "$KN_KNOCKD" "$KN_GATE" >/dev/null 2>&1 || true
    "$NFT" delete table inet access2fa >/dev/null 2>&1 || true
    if "$NFT" list table inet access2fa >/dev/null 2>&1; then log "UYARI: knock kapisi tablosu silinemedi"; fi
    for f in $KN_FILES; do fa_restore_file "$(kn_path "$f")" "$STATE/knock/$f"; done
    "$SYSTEMCTL" daemon-reload || log "UYARI: systemd daemon-reload basarisiz"
    "$SYSTEMCTL" reset-failed "$KN_KNOCKD" "$KN_GATE" >/dev/null 2>&1 || true   # knockd durdurulunca hata koduyla cikar
    log "knock kapisi onceden yoktu: kaldirildi"
  fi
  rmdir "$ROOT/etc/systemd/system/ssh.service.d" "$ROOT/etc/systemd/system/ssh.socket.d" 2>/dev/null || true
}

# Kapi yuklenemediginde sshd de baslamaz (Requires=): geri almadan sonra calismiyorsa baslatilir
kn_start_sshd() {
  [ "$kn_touched" = yes ] || return 0
  for u in ssh.socket "$SSH_SERVICE.service"; do
    if "$SYSTEMCTL" is-enabled --quiet "$u" 2>/dev/null && ! "$SYSTEMCTL" is-active --quiet "$u"; then
      "$SYSTEMCTL" reset-failed "$u" >/dev/null 2>&1 || true
      if "$SYSTEMCTL" start "$u"; then log "$u calismiyordu: baslatildi"; else log "UYARI: $u baslatilamadi"; fi
    fi
  done
}

pam_clear_backup() {
  rm -rf "$STATE/pam" "$STATE/pam-state" "$STATE/faillock-profiles"
  rm -f "$STATE/had-faillock-conf" "$STATE/faillock.conf"
}

pam_backup() {
  mkdir -p "$STATE/pam" "$STATE/pam-state" "$STATE/faillock-profiles"
  for f in $PAM_FILES; do
    if [ -e "$PAMDIR/$f" ]; then cp -p "$PAMDIR/$f" "$STATE/pam/$f"; fi
  done
  for f in $PAM_STATE_FILES; do
    if [ -e "$PAMSTATEDIR/$f" ]; then cp -p "$PAMSTATEDIR/$f" "$STATE/pam-state/$f"; fi
  done
  # faillock profilleri (ad onekiyle): arm anindaki hepsi saklanir
  if [ -d "$PAMCONFIGS" ]; then
    find "$PAMCONFIGS" -maxdepth 1 -type f -name "$FAILLOCK_PROFILE_NAME" -exec cp -p {} "$STATE/faillock-profiles/" \; 2>/dev/null || true
  fi
  if [ -e "$FAILLOCK_CONF" ]; then
    cp -p "$FAILLOCK_CONF" "$STATE/faillock.conf"
    : > "$STATE/had-faillock-conf"
  fi
}

pam_restore() {
  # PAM dosyalari OLDUGU GIBI (arm anindaki hallerine) geri yazilir; pam-auth-update calistirilmaz (yigin bozuksa o da bozuk calisabilir)
  if [ -d "$STATE/pam" ]; then
    for f in $PAM_FILES; do
      if [ -e "$STATE/pam/$f" ]; then cp -p "$STATE/pam/$f" "$PAMDIR/$f"; fi
    done
    log "PAM dosyalari onceki icerige donduruldu"
  fi
  if [ -d "$STATE/pam-state" ]; then
    for f in $PAM_STATE_FILES; do
      if [ -e "$STATE/pam-state/$f" ]; then cp -p "$STATE/pam-state/$f" "$PAMSTATEDIR/$f"; fi
    done
  fi
  # simdiki faillock profilleri silinir, arm anindakiler (varsa) geri yazilir
  find "$PAMCONFIGS" -maxdepth 1 -type f -name "$FAILLOCK_PROFILE_NAME" -delete 2>/dev/null || true
  if [ -d "$STATE/faillock-profiles" ]; then
    find "$STATE/faillock-profiles" -maxdepth 1 -type f -exec cp -p {} "$PAMCONFIGS/" \; 2>/dev/null || true
  fi
  if [ -e "$STATE/had-faillock-conf" ]; then
    cp -p "$STATE/faillock.conf" "$FAILLOCK_CONF"
  fi
  # kilit sayaclari: geri alma kimseyi kilitli birakmamali (yalniz /run/faillock icindeki dosyalar)
  if [ -d "$FAILLOCK_TALLY" ]; then find "$FAILLOCK_TALLY" -mindepth 1 -maxdepth 1 -type f -delete 2>/dev/null || true; fi
}

do_arm() {
  mkdir -p "$STATE"
  chmod 0700 "$STATE"
  rm -f "$RESTORED"
  # acilis kimligi: yeniden baslatmada zamanlayici bastan sayar, status kalan sureyi o zaman bilmez
  if [ -r "$BOOT_ID" ]; then cat "$BOOT_ID" > "$STATE/armed-boot"; else rm -f "$STATE/armed-boot"; fi
  if [ -e "$ARMED" ]; then
    log "zaten armed: ilk yedek korunuyor, geri sayim yenileniyor"
  else
    do_backup
    : > "$ARMED"
  fi
  "$SYSTEMCTL" enable "$TIMER" >/dev/null 2>&1 || true
  "$SYSTEMCTL" restart "$TIMER"
  # armed dosyasina bitis zamani (epoch) yazilir: status kalan sureyi buradan hesaplar (dosyanin varligi hala armed demektir)
  echo $(( ${HR_NOW:-$(date +%s)} + TIMEOUT_SECONDS )) > "$ARMED"
  log "armed"
}

# durum dosyasinda 2FA acik mi (access2fa.state: "totp=yes" satiri)
fa_active() { # dosya
  [ -r "$1" ] && grep -qx 'totp=yes' "$1"
}

# Onay bekleyen 2FA degisikligi: armed, 2FA simdi ya da arm aninda acik ve erisim dosyalari degismis (emin olunamiyorsa da bekliyor)
fa_pending() {
  [ -e "$ARMED" ] || return 1
  fa_active "$FA_STATE" || fa_active "$STATE/access2fa/state" || return 1
  [ "$(do_changed | tail -n 1)" != "changed=no" ]
}

do_pending() {
  if fa_pending; then echo "pending=yes"; else echo "pending=no"; fi
}

do_disarm() {
  if [ "${1:-}" != "--confirmed" ] && fa_pending; then
    log "HATA: iki adimli giris degisikligi onay bekliyor; disarm REDDEDILDI (yeni bir girisle onaylanir; geri almak icin: restore)"
    return 4
  fi
  was_armed=0
  [ -e "$ARMED" ] && was_armed=1
  rm -f "$ARMED" "$STATE/armed-boot" "$STATE/had-dropin" "$STATE/00-hardening.conf" "$STATE/ufw-active"
  for f in $UFW_FILES; do rm -f "$STATE/ufw/$f"; done
  rmdir "$STATE/ufw" 2>/dev/null || true
  pam_clear_backup
  pve_clear_backup
  fa_clear_backup
  kn_clear_backup
  "$SYSTEMCTL" disable --now "$TIMER" >/dev/null 2>&1 || true
  if [ "$was_armed" = 1 ]; then
    log "disarmed"
  elif [ -e "$RESTORED" ]; then
    # zamanlayici apply bitmeden tetiklendi: ufw/ssh/PAM geri alindi, apply sertlesmemis sunucuyu "basarili" saymamali. Kayit bir kez bildirilir (tekrar disarm sessiz)
    rm -f "$RESTORED"
    log "HATA: geri alma zamanlayicisi disarm'dan ONCE tetiklenmis (hardening_rollback_timeout cok kisa olabilir); degisiklikler geri alindi, sunucu sertlestirilmemis olabilir"
    return 3
  else
    log "armed degil: yapilacak bir sey yok"
  fi
}

do_restore() {
  if [ ! -e "$ARMED" ]; then
    log "armed degil: yapilacak bir sey yok"
    exit 0
  fi
  # PAM EN ONCE: bozuk bir yigin giris ve sudo'yu kapatir; ssh/ufw geri alma adimlari bir nedenle takilsa bile PAM dondurulmus olmali
  pam_restore
  # iki adimli giris: sshd -t/reload'dan ONCE (drop-in'i asagidaki reload uygular)
  fa_restore
  kn_restore
  # ssh: onceki drop-in icerigini geri yaz; yoksa sil
  if [ -e "$STATE/had-dropin" ]; then
    cp -p "$STATE/00-hardening.conf" "$DROPIN"
    log "sshd drop-in onceki icerige donduruldu"
  else
    rm -f "$DROPIN"
    log "sshd drop-in onceden yoktu: silindi"
  fi
  if "$SSHD" -t >/dev/null 2>&1; then
    "$SYSTEMCTL" reload "$SSH_SERVICE" || log "UYARI: sshd reload basarisiz"
  else
    log "UYARI: sshd -t basarisiz; sshd reload edilmedi"
  fi
  kn_start_sshd
  # ufw: yedekteki dosyalari geri yaz, aktif/pasif durumunu eski haline getir
  if [ -e "$STATE/ufw-active" ] && command -v "$UFW" >/dev/null 2>&1; then
    for f in $UFW_FILES; do
      if [ -e "$STATE/ufw/$f" ]; then cp -p "$STATE/ufw/$f" "$UFWDIR/$f"; fi
    done
    if [ "$(cat "$STATE/ufw-active")" = "yes" ]; then
      "$UFW" --force enable >/dev/null 2>&1 || log "UYARI: ufw enable basarisiz"
      # ufw zaten aktifse enable kurallari yeniden YUKLEMEZ: dosyalar eski ama cekirdekteki (nft) kurallar bozuk kalir; reload canli kurallari dosyadan yazar
      "$UFW" --force reload >/dev/null 2>&1 || log "UYARI: ufw reload basarisiz"
      log "ufw onceki kurallarla aktif birakildi"
    else
      "$UFW" --force disable >/dev/null 2>&1 || log "UYARI: ufw disable basarisiz"
      log "ufw onceden pasifti: pasif birakildi"
    fi
  fi
  pve_restore
  rm -f "$ARMED" "$STATE/armed-boot"
  pam_clear_backup
  pve_clear_backup
  fa_clear_backup
  kn_clear_backup
  "$SYSTEMCTL" disable --now "$TIMER" >/dev/null 2>&1 || true
  echo "${HR_NOW:-$(date +%s)}" > "$RESTORED"
  log "geri alma tamamlandi"
}

do_status() {
  armed=no remaining=unknown
  if [ -e "$ARMED" ]; then
    armed=yes
    deadline=$(cat "$ARMED" 2>/dev/null || true)
    case "$deadline" in
      ''|*[!0-9]*) ;;   # bos ya da sayi degil (eski surum): bilinmiyor
      *)
        remaining=$(( deadline - ${HR_NOW:-$(date +%s)} ))
        if [ "$remaining" -lt 0 ]; then remaining=0; fi
        ;;
    esac
    if [ -e "$STATE/armed-boot" ] && [ -r "$BOOT_ID" ] && ! cmp -s "$STATE/armed-boot" "$BOOT_ID"; then
      remaining=unknown   # arm'dan sonra yeniden baslatilmis: yazili bitis zamani artik gecerli degil
    fi
  fi
  timer=$("$SYSTEMCTL" is-active "$TIMER" 2>/dev/null || true)
  if [ -z "$timer" ]; then timer=unknown; fi
  echo "SSHPOCKET_RESULT linux-hardening.rollback_status installed=yes armed=$armed timer=$timer remaining_seconds=$remaining timeout_seconds=$TIMEOUT_SECONDS"
}

# Erisim dosyalari arm yedegiyle ayni mi. Emin olunamayan her durum "unknown": cagiran bunu "degisti" saymali.
diff_found=no
note_diff() { # yol
  diff_found=yes
  echo "fark: $1"
}

compare() { # simdiki yedek (yedek yoksa dosya arm aninda yoktu)
  if [ -e "$2" ]; then
    if [ ! -e "$1" ] || ! cmp -s "$1" "$2"; then note_diff "${1#"$ROOT"}"; fi
  elif [ -e "$1" ]; then
    note_diff "${1#"$ROOT"}"
  fi
}

do_changed() {
  if [ ! -e "$ARMED" ] || [ ! -e "$STATE/ufw-active" ] || [ ! -d "$STATE/pam" ] || [ ! -e "$STATE/access2fa/present" ] || [ ! -e "$STATE/knock/present" ]; then
    echo "changed=unknown"
    return 0
  fi
  compare "$DROPIN" "$STATE/00-hardening.conf"
  for f in $UFW_FILES; do compare "$UFWDIR/$f" "$STATE/ufw/$f"; done
  active=no
  if "$UFW" status 2>/dev/null | grep -q '^Status: active'; then active=yes; fi
  if [ "$active" != "$(cat "$STATE/ufw-active")" ]; then note_diff "ufw durumu"; fi
  for f in $PAM_FILES; do compare "$PAMDIR/$f" "$STATE/pam/$f"; done
  compare "$FAILLOCK_CONF" "$STATE/faillock.conf"
  for f in "$PAMCONFIGS"/$FAILLOCK_PROFILE_NAME; do
    if [ -e "$f" ]; then compare "$f" "$STATE/faillock-profiles/${f##*/}"; fi
  done
  for f in "$STATE/faillock-profiles"/*; do
    if [ -e "$f" ] && [ ! -e "$PAMCONFIGS/${f##*/}" ]; then note_diff "${PAMCONFIGS#"$ROOT"}/${f##*/}"; fi
  done
  if [ -e "$STATE/pve-firewall/present" ]; then compare "$PVE_FW_FILE" "$STATE/pve-firewall/cluster.fw"; fi
  compare "$FA_PAM" "$STATE/access2fa/pam-sshd"
  compare "$FA_DROPIN" "$STATE/access2fa/dropin"
  compare "$FA_STATE" "$STATE/access2fa/state"
  for f in $KN_FILES; do compare "$(kn_path "$f")" "$STATE/knock/$f"; done
  echo "changed=$diff_found"
}

case "${1:-}" in
  arm) do_arm ;;
  disarm) do_disarm "${2:-}" ;;
  pending) do_pending ;;
  restore) do_restore ;;
  status) do_status ;;
  changed) do_changed ;;
  *) echo "kullanim: hardening-rollback arm|disarm|restore|status|changed|pending" >&2; exit 2 ;;
esac
