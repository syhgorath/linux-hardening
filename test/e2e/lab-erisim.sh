#!/usr/bin/env bash
# GERÇEK sistem davranışı: ssh + sudo + PAM (faillock) rolleri systemd'li Ubuntu 26.04 konteynerinde uygulanır; gerçek sshd/sudo/PAM'in
# yapılandırmayı kabul ettiği, ERİŞİMİN korunduğu ve kilitlemenin gerçekten çalıştığı doğrulanır. Mock'lu testler (test/test_*.py) sahte
# sshd/PAM kullanır; burası gerçeğidir. CI'da KOŞMAZ (--privileged konteyner ister) ve test/run-all.sh bunu çalıştırmaz.
#
# Gerekenler: docker (macOS'ta Colima), imaj `sshpocket-lab:ubuntu26` (utility deposu: test/e2e/lab/Dockerfile), PATH'te ansible-playbook ve ssh.
# Kullanım:   PATH=$PWD/.venv/bin:$PATH test/e2e/lab-erisim.sh        (KEEP=1: konteyner kalsın, LAB_PORT=2262: yerel port)
# Konteyner TEK KULLANIMLIKTIR (ad: hlab-erisim-<pid>), sonunda silinir. Parolalar yalnız bu konteynerin sahte kullanıcısı içindir.
# shellcheck source=test/lib.sh
. "$(dirname "$0")/../lib.sh"

IMAGE="${LAB_IMAGE:-sshpocket-lab:ubuntu26}"
PORT="${LAB_PORT:-2262}"
NAME="hlab-erisim-$$"
if ! command -v docker >/dev/null 2>&1 || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "  atlandı: docker ya da imaj ($IMAGE) yok; konteyner denemesi yapılamadı"
  exit 0
fi

# shellcheck disable=SC2329  # trap ile çağrılır
cleanup() {
  [ "${KEEP:-0}" = "1" ] || docker rm -f "$NAME" >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$TMP/key"
docker run -d --name "$NAME" --privileged --cgroupns=host -p "127.0.0.1:$PORT:22" -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock "$IMAGE" >/dev/null || { bad "konteyner başlamadı"; finish; }
docker exec "$NAME" sh -c 'mkdir -p /home/tester/.ssh && chmod 700 /home/tester/.ssh && chown tester:tester /home/tester/.ssh'
docker cp "$TMP/key.pub" "$NAME:/home/tester/.ssh/authorized_keys"
docker exec "$NAME" sh -c 'chown tester:tester /home/tester/.ssh/authorized_keys && chmod 600 /home/tester/.ssh/authorized_keys
  useradd -m -s /bin/bash victim && echo "victim:Deneme-Parolasi-1" | chpasswd'

SSHOPTS=(-i "$TMP/key" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=10)
# shellcheck disable=SC2029  # uzak komut bilerek istemci tarafında genişler
R() { ssh "${SSHOPTS[@]}" tester@127.0.0.1 "$@"; }   # konteynerde tester olarak komut
# kabul/ret: komut başarılıysa ok (kabul) ya da bad (ret) — A && B || C kalıbının yanlış dalına düşmez
kabul() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
ret() { local n="$1"; shift; if "$@"; then bad "$n"; else ok "$n"; fi; }

for _ in $(seq 1 30); do R true 2>/dev/null && break; sleep 1; done
R true 2>/dev/null || { bad "konteynere ssh ile girilemedi"; finish; }

cat > "$TMP/inv.yml" <<E2
all:
  children:
    hardening:
      hosts:
        lab:
          ansible_host: 127.0.0.1
          ansible_port: $PORT
          ansible_user: tester
          ansible_ssh_private_key_file: $TMP/key
          ansible_ssh_common_args: "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes"
E2

# harden.yml'i yalnız ssh, sudo ve PAM alanlarıyla koşturur; çıktı APOUT, çıkış kodu APRC. $1: ek değişkenler (JSON), sonrası: ek bayraklar
APTAGS="ssh,sudo,pam"
apply() {
  local extra="$1"; shift
  APOUT=$(ANSIBLE_CONFIG="$ROOT/ansible.cfg" \
    ansible-playbook -i "$TMP/inv.yml" "$ROOT/playbooks/harden.yml" --tags "$APTAGS" -e "$extra" "$@" 2>&1 </dev/null)
  APRC=$?
}
BASE='{"hardening_ssh_allow_from":["172.17.0.0/16"],"hardening_pam_faillock":true}'

# pty gerektiren komutu (su, ssh parola istemi) konteynerde tester olarak koşturur: $1 parola, kalanı komut; çıkış 0 = girdi. Çıktı atılır.
pty_try() {
  local pw="$1" cmd
  shift
  cmd=$(printf '%q ' "$@")
  R "python3 - $(printf '%q' "$pw") $cmd" >/dev/null 2>&1 <<'PY'
import os, pty, sys, time
pw = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
buf = b''
end = time.time() + 20
sent = False
while time.time() < end:
    try:
        d = os.read(fd, 1024)
    except OSError:
        break
    if not d:
        break
    buf += d
    if not sent and b'assword' in buf:
        os.write(fd, (pw + '\n').encode())
        sent = True
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
PY
}
su_try() { pty_try "$1" su victim -c true; }
SSHPW=(ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR victim@127.0.0.1 true)

# 1) uygulama
apply "$BASE"
expect_eq "uygulama: çıkış kodu 0, failed=0" "0 failed=0" "$APRC $(printf '%s' "$APOUT" | grep -o 'failed=[0-9]*' | tail -1)"
# uygulama düştüyse sonraki denetimler anlamsız (yanlış geçebilir): nedeni göster ve dur
[ "$FAILS" -eq 0 ] || { printf '%s\n' "$APOUT" | tail -40; finish; }
kabul "uygulamadan SONRA anahtarla YENİ giriş çalışıyor" R true

# 2) gerçek sshd
kabul "gerçek sshd -t yapılandırmayı kabul ediyor" R 'sudo sshd -t'
T=$(R 'sudo sshd -T')
for kv in "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" "maxauthtries 3" "x11forwarding no" "clientaliveinterval 300"; do
  expect_contains "sshd -T: $kv" "$T" "$kv"
done
R 'sudo mkdir -p /root/.ssh && sudo cp /home/tester/.ssh/authorized_keys /root/.ssh/authorized_keys' >/dev/null 2>&1
ret "root ile (anahtar yetkili olsa da) giriş REDDEDİLİYOR" ssh "${SSHOPTS[@]}" root@127.0.0.1 true
ret "DOĞRU parolayla bile ssh girişi REDDEDİLİYOR (gerçek parola denemesi)" pty_try 'Deneme-Parolasi-1' "${SSHPW[@]}"
expect_contains "güvenlik ağı: uygulamadan sonra disarm (armed=no)" "$(R 'sudo hardening-rollback status')" "armed=no"

# 3) gerçek sudo
kabul "gerçek visudo -c sudoers'ı kabul ediyor" R 'sudo visudo -c'
expect_contains "sudoers drop-in: use_pty" "$(R 'sudo cat /etc/sudoers.d/60-hardening')" "use_pty"
kabul "sudo hâlâ çalışıyor" R 'sudo -n true'

# 4) gerçek PAM yığını
CA=$(R 'cat /etc/pam.d/common-auth')
pre=$(printf '%s\n' "$CA" | grep -n 'pam_faillock.so preauth' | head -1 | cut -d: -f1)
unix=$(printf '%s\n' "$CA" | grep -n 'pam_unix.so' | head -1 | cut -d: -f1)
fail=$(printf '%s\n' "$CA" | grep -n 'pam_faillock.so authfail' | head -1 | cut -d: -f1)
if [ -n "$pre" ] && [ -n "$unix" ] && [ -n "$fail" ] && [ "$pre" -lt "$unix" ] && [ "$unix" -lt "$fail" ]; then ok "common-auth sırası: preauth < pam_unix < authfail"; else bad "common-auth sırası bozuk (preauth=$pre unix=$unix authfail=$fail)"; fi
expect_contains "common-account'ta faillock var" "$(R 'cat /etc/pam.d/common-account')" "pam_faillock.so"
expect_contains "faillock.conf: deny = 5" "$(R 'grep -E "^deny" /etc/security/faillock.conf')" "deny = 5"

# 5) kilitleme GERÇEKTEN çalışıyor
ret "yanlış parola reddedildi (1)" su_try 'Yanlis-1'
for i in 2 3 4 5; do su_try "Yanlis-$i" >/dev/null 2>&1; done
n=$(R 'sudo faillock --user victim' | grep -c 'V$')
expect_eq "faillock: 5 başarısız deneme KAYITLI" "5" "$n"
ret "5 hatadan sonra DOĞRU parola da reddedildi (hesap kilitli)" su_try 'Deneme-Parolasi-1'
R 'sudo faillock --user victim --reset' >/dev/null
kabul "elle açıldıktan sonra doğru parola çalışıyor" su_try 'Deneme-Parolasi-1'
kabul "kilitleme denemesi tester'ın erişimini ETKİLEMEDİ" R true

# 6) idempotent
apply "$BASE"
expect_contains "ikinci koşu: changed=0" "$APOUT" "changed=0"

# 7) değer değişimi gerçekten uygulanır
apply '{"hardening_ssh_allow_from":["172.17.0.0/16"],"hardening_pam_faillock":true,"hardening_ssh_max_auth_tries":2}'
expect_contains "değer değişimi: sshd -T maxauthtries 2" "$(R 'sudo sshd -T')" "maxauthtries 2"
kabul "değer değişiminden sonra giriş çalışıyor" R true

# 8) --check hiçbir şeyi değiştirmez
h1=$(R 'sudo sha256sum /etc/ssh/sshd_config.d/00-hardening.conf')
apply '{"hardening_ssh_allow_from":["172.17.0.0/16"],"hardening_pam_faillock":true,"hardening_ssh_max_auth_tries":4}' --check
expect_eq "--check: sshd drop-in DEĞİŞMEDİ" "$h1" "$(R 'sudo sha256sum /etc/ssh/sshd_config.d/00-hardening.conf')"

# 9) erişimi keseceği için REDDEDİLEN değişiklik: yazmadan durur, giriş sürer
before=$(R 'sudo sshd -T | sha256sum')
apply '{"hardening_ssh_allow_from":["172.17.0.0/16"],"hardening_pam_faillock":true,"hardening_ssh_allow_users":["nobody"]}'
expect_eq "giriş kullanıcısını dışarıda bırakan AllowUsers: rol DURDU (çıkış kodu 0 değil)" "1" "$([ "$APRC" -ne 0 ] && echo 1 || echo 0)"
expect_eq "reddedilen değişiklik: etkin sshd yapılandırması AYNI" "$before" "$(R 'sudo sshd -T | sha256sum')"
kabul "reddedilen değişiklikten sonra giriş sürüyor" R true

finish
