#!/usr/bin/env bash
# local-test.sh - push'tan önce yerel kontrol (GitArc "Test" düğmesi ya da elle): quick | full
#   full = test/run-all.sh'in bütün dosyaları (paralel). CI'daki linux-smoke ve üç Python sürümü burada koşmaz.
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "HATA: $*" >&2; exit 1; }
KIP="${1:-quick}"
case "$KIP" in quick|full) ;; *) die "kullanım: $0 quick|full" ;; esac
LOG=$(mktemp -d); trap 'rm -rf "$LOG"' EXIT
ANA=$(git worktree list --porcelain | sed -n '1s/^worktree //p')   # ana kopya: yalıtılmış klasörde kurulu araçlar oradan kullanılır

# .venv taşınmış/silinmiş bir Python'a bağlı kalmış olabilir: var mı diye değil, ÇALIŞIYOR mu diye bakılır (TEST_VENV ile başka yol verilebilir)
for v in "${TEST_VENV:-}" "$PWD/.venv" "$ANA/.venv"; do if [ -n "$v" ] && "$v/bin/ansible-playbook" --version >/dev/null 2>&1; then VENV="$v"; break; fi; done
if [ -z "${VENV:-}" ]; then
    # python3 paketin desteklemediği yeni bir sürüm olabilir (component.json: >=3.12,<3.15): uygun olanı öner
    PYV=""; for v in python3.14 python3.13 python3.12; do if command -v "$v" >/dev/null; then PYV="$v"; break; fi; done
    die "çalışan bir .venv yok ($ANA/.venv eksik, bozuk ya da desteklenmeyen Python'la kurulmuş). Kurulum: cd $ANA && ${PYV:-python3.14} -m venv --clear .venv && .venv/bin/pip install --require-hashes -r requirements-dev.txt"
fi
export PATH="$VENV/bin:$PATH"

if [ "$KIP" = quick ]; then
    # yalnız ansible koşmayan dosyalar (saniyeler sürer); ansible'lı testler, lint ve yayın betikleri full'dadır
    DOSYALAR=(); for f in test/test_*.sh test/test_*.py; do grep -qE 'ansible-playbook|ansible-lint|\bap |run_playbook|release' "$f" || DOSYALAR+=("$f"); done
else
    DOSYALAR=(test/test_*.sh test/test_*.py)
fi
export LOG
bir() { # tek dosya; süreyi ve sonucu yazar
    local f="$1" ad b=$SECONDS; ad=$(basename "$f")
    if case "$f" in *.py) python3 -I "$f" ;; *) bash "$f" ;; esac >"$LOG/$ad" 2>&1 </dev/null; then echo "geçti $ad ($((SECONDS - b)) sn)"
    else echo "::step::✖ $ad"; { grep -nE 'FAIL|rror' "$LOG/$ad" || true; } | head -20; tail -25 "$LOG/$ad"; return 1; fi
}
export -f bir
N=$(( $(getconf _NPROCESSORS_ONLN) / 2 )); [ "$N" -ge 2 ] || N=2
echo "::step::linux-hardening $KIP testi: ${#DOSYALAR[@]} dosya, aynı anda $N"
# Yerel hedef için geçici vars/<dağıtım>.yml açıp silen testler birbirinin dosyasını siler: kendi aralarında SIRAYLA (tek zincir), kalanlar paralel.
ZINCIR=(); KALAN=()
for f in "${DOSYALAR[@]}"; do if grep -q 'macosx\.yml' "$f"; then ZINCIR+=("$f"); else KALAN+=("$f"); fi; done
zincir() { local f rc=0; for f in "$@"; do bir "$f" || rc=1; done; return "$rc"; }
zincir ${ZINCIR[@]+"${ZINCIR[@]}"} & Z=$!
# shellcheck disable=SC2016 # $1 içteki bash'e aittir
rc=0; printf '%s\n' "${KALAN[@]}" | xargs -P "$N" -n 1 bash -c 'bir "$1"' _ || rc=1
wait "$Z" || rc=1
[ "$rc" = 0 ] || die "düşen test var (yukarıda ✖)"
echo "✓ Hepsi geçti (${SECONDS} sn)"
