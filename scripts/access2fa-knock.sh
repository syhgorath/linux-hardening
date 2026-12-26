#!/usr/bin/env bash
# Port knocking: vuruş dizisini sunucuya yazar (docs/design/2fa-knock.md §4.7, dilim 2.2). ROOT olarak koşar; dizi YALNIZ stdin'den gelir:
#   KNOCK_PORTS=<port,port,...>   KNOCK_PROTO=tcp|udp   KNOCK_DELAY_MS=<0-5000>
# Önlerinde sudo parolasının satırı bulunabilir (sudo parola istemediyse satır betiğe düşer): okunmadan atılır, yazılmaz.
# Yalnız /etc/linux-hardening/knock.seq dosyasını (0600) yazar; erişimi DEĞİŞTİRMEZ: kapıyı uygulama eylemi kurar.
# Dizi ya da girdi satırı hiçbir iletide geçmez. Test için: HK_ETC (klasör), HK_SSHD, HK_SYSTEMCTL, HK_EUID.
set -euo pipefail
set +x
umask 077

die() { echo "HATA: $*" >&2; exit 1; }

[ "${HK_EUID:-$(id -u)}" = 0 ] || die "root gerekir."
etc="${HK_ETC:-/etc/linux-hardening}"
seqf="$etc/knock.seq"

ports="" proto="" delay=""
while IFS= read -r satir || [ -n "$satir" ]; do
  case "$satir" in
    KNOCK_PORTS=*) [ -z "$ports" ] || die "girdi bozuk: KNOCK_PORTS iki kez geldi."; ports=${satir#*=} ;;
    KNOCK_PROTO=*) [ -z "$proto" ] || die "girdi bozuk: KNOCK_PROTO iki kez geldi."; proto=${satir#*=} ;;
    KNOCK_DELAY_MS=*) [ -z "$delay" ] || die "girdi bozuk: KNOCK_DELAY_MS iki kez geldi."; delay=${satir#*=} ;;
    *) [ -z "$ports$proto$delay" ] || die "girdi bozuk: beklenmeyen satır (yazılmadı)." ;;
  esac
done
unset satir
[ -n "$ports" ] && [ -n "$proto" ] && [ -n "$delay" ] || die "dizi gelmedi ya da eksik; dosya değiştirilmedi."

case "$proto" in tcp | udp) ;; *) die "protokol tcp ya da udp olmalı; dosya değiştirilmedi." ;; esac
case "$delay" in 0 | [1-9] | [1-9][0-9] | [1-9][0-9][0-9] | [1-4][0-9][0-9][0-9] | 5000) ;; *) die "vuruş aralığı 0-5000 ms olmalı; dosya değiştirilmedi." ;; esac

# SSH portları: sshd'nin kendi ayarı ve (soketle açılıyorsa) soket biriminin dinlediği portlar
ssh_ports=$({ "${HK_SSHD:-sshd}" -T 2>/dev/null || true; } | sed -n 's/^port \([0-9][0-9]*\)$/\1/p')
[ -n "$ssh_ports" ] || die "SSH portu okunamadı (sshd -T); dosya değiştirilmedi."
socket_ports=$({ "${HK_SYSTEMCTL:-systemctl}" show ssh.socket -p Listen 2>/dev/null || true; } | grep -Eo ':[0-9]+ ' | tr -d ': ' || true)

case ",$ports," in *,,* | *[!0-9,]*) die "dizi virgülle ayrılmış portlar olmalı; dosya değiştirilmedi." ;; esac
seen=" " count=0
IFS=, read -r -a list < <(printf '%s\n' "$ports")
for p in "${list[@]}"; do
  case "$p" in 0* | ??????*) die "dizideki her port 1-65535 olmalı (başta sıfır olmaz); dosya değiştirilmedi." ;; esac
  [ "$p" -le 65535 ] || die "dizideki her port 1-65535 olmalı (başta sıfır olmaz); dosya değiştirilmedi."
  case "$seen" in *" $p "*) die "dizideki portlar birbirinden farklı olmalı; dosya değiştirilmedi." ;; esac
  for s in $ssh_ports $socket_ports; do
    [ "$p" != "$s" ] || die "dizide SSH portu olamaz; dosya değiştirilmedi."
  done
  seen="$seen$p "
  count=$((count + 1))
done
[ "$count" -ge 3 ] && [ "$count" -le 10 ] || die "dizide 3-10 port olmalı; dosya değiştirilmedi."

if [ ! -d "$etc" ]; then
  mkdir -p "$etc"
  chmod 0755 "$etc"
fi
tmp=$(mktemp "$etc/.knock.seq.XXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 130' INT TERM HUP
printf 'KNOCK_PORTS=%s\nKNOCK_PROTO=%s\nKNOCK_DELAY_MS=%s\n' "$ports" "$proto" "$delay" > "$tmp"

if [ -f "$seqf" ] && [ ! -L "$seqf" ] && cmp -s "$tmp" "$seqf"; then
  chmod 0600 "$seqf"
  echo "Vuruş dizisi zaten aynı: değişiklik yok."
  exit 0
fi
mv -f "$tmp" "$seqf"
echo "Vuruş dizisi sunucuya kaydedildi (yalnız root okur)."
if grep -qx 'knock=yes' "$etc/access2fa.state" 2>/dev/null; then
  echo "DİKKAT: port knocking açık ve hâlâ ÖNCEKİ diziyi bekliyor; yeni dizi uygulama adımı çalışınca geçerli olur."
fi
