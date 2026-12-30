#!/usr/bin/env bash
# scripts/release-gitarc.sh (GitArc köprüsü): passphrase'li tek kullanımlık anahtar, sahte passphrase penceresi, sahte `gh`, yerel bare origin.
# shellcheck source=test/lib.sh
. "$(dirname "$0")/lib.sh"
for c in ssh-keygen ssh-agent git; do command -v "$c" >/dev/null || { bad "$c yok"; finish; }; done

V=$(tr -d '[:space:]' < "$ROOT/VERSION")
KEY="$TMP/anahtar"; PAROLA="deneme-$RANDOM-$RANDOM"
ssh-keygen -q -t ed25519 -N "$PAROLA" -C "test-tek-kullanimlik" -f "$KEY"
BIN="$TMP/bin"; IDX="$TMP/idx"; mkdir -p "$BIN" "$IDX/scripts"
cat > "$BIN/gh" <<'GH'
#!/usr/bin/env bash
case "$1 $2" in
  "repo view") echo "sahip/depo" ;;
  "release view") exit 1 ;;
  "run list") echo "completed success $(git rev-parse HEAD)" ;;
  "release create") shift 2; echo "$@" > "$FAKE_GH_CREATE" ;;
  "api repos/sahip/depo/releases/tags/"*)
     for f in $(cat "$FAKE_GH_CREATE"); do
       case "$f" in dist/*) echo "$(basename "$f") sha256:$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$f")" ;; esac
     done ;;
  *) echo "bilinmeyen gh cagrisi: $*" >&2; exit 9 ;;
esac
GH
cat > "$BIN/sor" <<'SOR'
#!/usr/bin/env bash
echo x >> "$SOR_SAYAC"
echo "$SOR_YANIT"
SOR
cat > "$IDX/scripts/index-publish.sh" <<'IX'
#!/usr/bin/env bash
case " $* " in *" --dry-run "*) exit 0 ;; esac
# gercegi gibi imzalar: ajan burada da gorunmeli, ikinci passphrase sorulmamali
echo indeks > "$IDX_CIKTI"; ssh-keygen -q -Y sign -f "${INDEX_SIGNING_KEY:-$PAKET_SIGNING_KEY}" -n sshpocket-index "$IDX_CIKTI"
IX
chmod +x "$BIN/gh" "$BIN/sor" "$IDX/scripts/index-publish.sh"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
export FAKE_GH_CREATE="$TMP/gh.create" SOR_SAYAC="$TMP/sayac" IDX_CIKTI="$TMP/indeks"

fresh() {
  rm -rf "$TMP/r" "$TMP/o.git" "$FAKE_GH_CREATE" "$SOR_SAYAC" "$IDX_CIKTI" "$IDX_CIKTI.sig" && mkdir -p "$TMP/r"
  : > "$SOR_SAYAC"
  git init -q --bare "$TMP/o.git"
  (cd "$ROOT" && tar --exclude=.git --exclude=.venv --exclude=dist --exclude=.state -cf - .) | tar -xf - -C "$TMP/r"
  # sürüm PR'ı birleşmiş hâl: yayımlanmamış bölüm boş
  python3 -I - "$TMP/r/CHANGELOG.md" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p, encoding="utf-8").read()
open(p, "w", encoding="utf-8").write(re.sub(r"(?ms)^(## \[(?:Unreleased|Yayımlanmamış)\]\n).*?(?=^## \[)", r"\1\n", t))
PY
  (cd "$TMP/r" && git init -q -b main && git add -A && git commit -qm base && git remote add origin "$TMP/o.git" && git push -q -u origin main)
}
# kos <yanit> <surum> [ORTAM=deger...]
kos() {
  local yanit="$1" surum="$2"; shift 2
  (cd "$TMP/r" && env -u SSH_AUTH_SOCK -u DRY_RUN PATH="$BIN:$PATH" SSHPOCKET_INDEX_DIR="$IDX" SIGN_KEY_PATH="$KEY" \
    SSH_ASKPASS="$BIN/sor" SSH_ASKPASS_REQUIRE=force SOR_YANIT="$yanit" "$@" scripts/release-gitarc.sh "$surum" </dev/null 2>&1)
}
etiketsiz() {
  if [ -z "$(git -C "$TMP/r" tag; git --git-dir="$TMP/o.git" tag)" ] && [ ! -f "$FAKE_GH_CREATE" ]; then ok "$1: etiket ve Release yok"; else bad "$1: etiket ya da Release OLUSTU"; fi
}
soruldu() { expect_eq "  passphrase sorulma sayisi" "$1" "$(wc -l < "$SOR_SAYAC" | tr -d ' ')"; }

fresh
echo "-- surum VERSION ile ayni degilse"
out=$(kos "$PAROLA" v99.0.0 DRY_RUN=false); rc=$?
expect_eq "reddedildi" "1" "$rc"; expect_contains "  neden yazildi" "$out" "VERSION dosyasında '$V'"; etiketsiz "yanlis surum"

echo "-- CHANGELOG'da yayimlanmamis madde varsa"
cp "$TMP/r/CHANGELOG.md" "$TMP/cl"
python3 -I -c 'import re, sys; p = sys.argv[1]; t = open(p, encoding="utf-8").read(); open(p, "w", encoding="utf-8").write(re.sub(r"(?m)^(## \[(?:Unreleased|Yayımlanmamış)\]\n)", r"\1\n### Eklendi\n- bekleyen madde\n\n", t, count=1))' "$TMP/r/CHANGELOG.md"
out=$(kos "$PAROLA" "v$V" DRY_RUN=false); rc=$?
expect_eq "reddedildi" "1" "$rc"; expect_contains "  neden yazildi" "$out" "yayımlanmamış 1 satır"; etiketsiz "bekleyen madde"
cp "$TMP/cl" "$TMP/r/CHANGELOG.md"

echo "-- DRY_RUN verilmezse ve taninmayan degerde deneme"
for d in DRY_RUN=true DRY_RUN= DRY_RUN=hayir BASKA=1; do
  out=$(kos "$PAROLA" "v$V" "$d"); rc=$?
  expect_eq "$d: cikis 0" "0" "$rc"; expect_contains "  deneme yazildi" "$out" "Deneme tamam"; etiketsiz "$d"; soruldu 0
done

echo "-- yanlis passphrase / vazgecme"
out=$(kos "" "v$V" DRY_RUN=false); rc=$?
expect_eq "reddedildi" "1" "$rc"; expect_contains "  neden yazildi" "$out" "anahtar açılamadı"; etiketsiz "vazgecme"

echo "-- sure azaldiysa etiketten once durur"
out=$(kos "$PAROLA" "v$V" DRY_RUN=false GITARC_TIMEOUT_SECONDS=40); rc=$?
expect_eq "reddedildi" "1" "$rc"; expect_contains "  neden yazildi" "$out" "etiket atılmadı"; etiketsiz "sure"

echo "-- tam yayin"
: > "$SOR_SAYAC"
out=$(kos "$PAROLA" "v$V" DRY_RUN=false); rc=$?
expect_eq "cikis 0" "0" "$rc"; [ "$rc" = 0 ] || printf '%s\n' "$out" | tail -20
expect_contains "  yayin tamam" "$out" "✓ Yayın tamam"; soruldu 1
expect_not_contains "  passphrase ciktida yok" "$out" "$PAROLA"
if git --git-dir="$TMP/o.git" rev-parse -q --verify "refs/tags/v$V" >/dev/null; then ok "etiket itildi"; else bad "etiket itilmedi"; fi
if [ -f "$FAKE_GH_CREATE" ] && [ -f "$IDX_CIKTI.sig" ]; then ok "Release acildi, indeks imzalandi"; else bad "Release ya da indeks eksik"; fi
finish
