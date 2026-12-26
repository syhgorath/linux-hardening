#!/usr/bin/env bash
# İki adımlı giriş: TOTP kaydı (docs/design/2fa-knock.md §4.2). Sunucuda GİRİŞ KULLANICISIYLA, gerçek terminalde koşar (terminal eylemi).
# Ekrana QR, gizli anahtar ve kurtarma kodları basılır: çıktı hiçbir dosyaya yazılmaz. Erişimi DEĞİŞTİRMEZ (sshd/PAM'a dokunmaz).
#
# 1) Konsol parolasını doğrular (kurtarma yalnız konsoldan parolayla yapılır). 2) Kayıt aracını geçici dosyayla çalıştırır;
# 3) araç başarılıysa dosyayı yerine taşır. 2FA AÇIKKEN mevcut kayıt yenilenmez (doğrulanmamış bir kayıt sunucuya girişi keserdi).
# Test için: HA_UNIX_CHKPWD, HA_STATE (durum dosyası).
set -euo pipefail
set +x
umask 077

die() { echo "HATA: $*" >&2; exit 1; }

user=$(id -un)
[ "$user" != root ] || die "root için kayıt yapılmaz: sudo yetkili ayrı bir kullanıcıyla bağlanın."
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die "ev klasörü bulunamadı."
command -v google-authenticator >/dev/null 2>&1 || die "google-authenticator kurulu değil: önce hazırlık adımını çalıştırın."
chkpwd="${HA_UNIX_CHKPWD:-}"
if [ -z "$chkpwd" ]; then
  for c in /usr/sbin/unix_chkpwd /sbin/unix_chkpwd; do [ -x "$c" ] && chkpwd=$c && break; done
fi
[ -n "$chkpwd" ] || die "unix_chkpwd bulunamadı: konsol parolası doğrulanamıyor, kayıt yapılmadı."

secret="$HOME/.google_authenticator"
if [ -s "$secret" ]; then
  if grep -qx 'totp=yes' "${HA_STATE:-/etc/linux-hardening/access2fa.state}" 2>/dev/null; then
    echo "İki adımlı giriş açık ve $user için kayıt var: kayıt değiştirilmedi. Telefonu değiştirmek için önce 2FA'yı kapatın."
    exit 0
  fi
  printf 'Bu hesapta zaten bir kayıt var. Yeni QR üretilsin mi (eski kod geçersiz olur)? [e/H] '
  read -r yanit || yanit=""
  case "$yanit" in
    e | E) ;;
    *) echo "Mevcut kayıt korundu."; exit 0 ;;
  esac
fi

echo "Önce konsol parolanız doğrulanacak: telefon kaybolursa sunucuya yalnız sağlayıcı konsolundan BU parolayla girilir."
ok=0
for _ in 1 2 3; do
  printf '%s için sunucu parolası: ' "$user"
  IFS= read -rs parola || die "parola okunamadı; kayıt yapılmadı."
  echo
  # parola komut satırına ve ortama girmez: printf kabuk yerleşiğidir, unix_chkpwd stdin'den okur
  if [ -n "$parola" ] && printf '%s\0' "$parola" | "$chkpwd" "$user" nonull >/dev/null 2>&1; then
    ok=1
    break
  fi
  echo "Parola doğrulanmadı."
done
unset parola
[ "$ok" = 1 ] || die "parola doğrulanamadı; kayıt yapılmadı. Parola yoksa sunucuda: sudo passwd $user"

work=$(mktemp -d "$HOME/.2fa-kayit.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM HUP

echo
echo "Aşağıdaki QR kodu telefondaki doğrulayıcıya okutun, sonra uygulamanın gösterdiği kodu yazın."
# Küçük QR (49x25): aracın varsayılanı (98x49) gömülü terminale sığmaz, kesik QR okunmaz. Yeni sürümde düz UTF8 koyu terminalde renkleri
# ters çizer ve bazı telefon uygulamaları okumaz; UTF8_GREY kendi açık zeminini çizer. Eski sürümde bu ad yoktur.
qr=UTF8
case "$(google-authenticator --help 2>&1 || true)" in *UTF8_GREY*) qr=UTF8_GREY ;; esac
google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q "$qr" -s "$work/secret" || die "kayıt tamamlanmadı; mevcut durum değiştirilmedi."
[ -s "$work/secret" ] || die "kayıt dosyası oluşmadı; mevcut durum değiştirilmedi."
mv -f "$work/secret" "$secret"

echo
echo "Kayıt hazır. Yukarıdaki KURTARMA KODLARINI şimdi güvenli bir yere yazın: bir daha gösterilmez."
printf 'Yazdıysanız Enter: '
read -r _ || true
