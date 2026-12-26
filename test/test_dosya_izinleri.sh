#!/usr/bin/env bash
# scripts/*.sh ve test/*.sh çalıştırılabilir olmalı (git'te 100755): `bash` yazmadan doğrudan çalışsın.
# (Yerelde core.fileMode=false ise `git update-index --chmod=+x` gerekir; test diskteki izne ve git kaydına bakar: yalnız diske
# bakınca yerelde geçip CI'da düşüyordu.)
# shellcheck source=test/lib.sh
. "$(dirname "$0")/lib.sh"
n=0
for f in "$ROOT"/scripts/*.sh "$ROOT"/test/*.sh; do
  [ -e "$f" ] || continue
  n=$((n+1))
  if [ -x "$f" ]; then ok "çalıştırılabilir: ${f#"$ROOT"/}"; else bad "çalıştırılamaz (chmod +x ve git update-index --chmod=+x): ${f#"$ROOT"/}"; fi
done
# git kaydındaki izin (depo dışında, örn. yayın arşivinde git yoktur: atlanır)
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r f; do bad "git kaydında çalıştırılabilir değil (git update-index --chmod=+x): $f"
  done < <(git -C "$ROOT" ls-files -s -- ':(glob)scripts/*.sh' ':(glob)test/*.sh' | awk '$1 != "100755" { print $4 }')
fi
[ "$n" -gt 0 ] || bad "hiç betik bulunamadı"
finish
