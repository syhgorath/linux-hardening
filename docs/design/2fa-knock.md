# Tasarım: SSH'ta anahtar + TOTP ve port knocking (tek kart, iki aşama)

> **Durum (2026-12-01):** aşama 1'in 1.1 (geri alma genişletmesi, #185) ve 1.2 (sıradan apply korumaları, #186) dilimleri `main`'de; 1.3 (`status`, `prepare`, `preview`; yalnız playbook, manifestte değil, gerçek sunucuda denenmedi) yazıldı; 1.4 (kayıt ve `off` betikleri; testlerde sahte araçlarla, ayrıca Ubuntu 26.04 konteynerinde gerçek `google-authenticator`, `sshd` ve geri alma betiğiyle denendi) yazıldı; 1.5 (`apply`, `confirm`, `disable`; aynı konteynerde gerçek Ansible ile: onay, eski bağlantıdan ret, süre dolunca kendiliğinden geri dönüş) yazıldı; 1.6 (manifest: eylemler, değişkenler, kart, akış) yazıldı, KeyLab uygulamasında denenmedi,
> menüde 2FA eylemi henüz yok. KeyLab'ın aşama 1 parçaları KeyLab `main`'inde (90dd17e), **yayımlanmadı** (son yayın `v4.0.16`; §7.0).
> **Aşama 1 (yalnız TOTP) yerel LAB konteynerlerinde denendi (§9)**; gerçek VM ve KeyLab uygulamasıyla denenmedi. Aşama 2 (knock): 2.0-2.3 yazıldı ve yerel VM'lerde denendi (§10); kapıyı `access2fa_apply` kurar (`hardening_access2fa_knock=true`), menüye dilim 2.4 ile girdi (§10.3).

## 1. Kararlar, varsayımlar, açık konular
**Kullanıcı kararları** (koordinatör aracılığıyla):
- Giriş SSH anahtarı **ve** TOTP kodu; giriş parolası yok. Kurulum bu pakette, varsayılan **kapalı**. Arayüzde tek "Erişim koruması" kartı.
- Knock ve 2FA her yerden istenir.
- **V1: yalnız konsol.** knockd bozulursa SSH hiçbir ağa kendiliğinden açılmaz; koruyucu servis ve acil durum listesi yok.
- **V4: uygulama onayı sunucu adı.**
- **V5: ayrı ayrı.** Önce yalnız 2FA kurulur ve onaylanır; knock sonra ikinci bir Kur ile. Knock 2FA'sız reddedilir.

**Varsayımlar** (kullanıcıya açıklandı; açık onay ya da itiraz **gelmedi**):

| # | Konu | Varsayım |
|---|---|---|
| V2 | TOTP kaydı olmayan / otomasyon hesabı | Önizleme durur, istisna listesi yok |
| V6 | Parola | Giriş parolası yok; Ansible'ın `sudo` parolası zincirde bir kez sorulur |
| V7 | Kapı kuralı açılışta yüklenemezse (**yeni, V1'den türetildi**) | sshd de başlamaz (kapalı kalır, konsoldan kurtarılır); SSH knock'suz açılmaz |

- **V3: IPv6 kapalı** (kullanıcı kararı, 2026-12-26). Knock açıkken SSH'a IPv6'dan **bağlanılamaz**; knock yalnız IPv4'tür, istemci IPv6 ise önizleme
  reddeder. Aşama 1 (yalnız TOTP) adres ailesinden bağımsızdır.

## 2. Kullanıcının gördüğü akış
- **Aşama 1 (2FA):** `totp` açılır, karttaki **Kur**: konsol parolası doğrulanır, terminalde QR çıkar, telefonla okutulur, kod yazılır,
  sudo parolası ve sunucu adı yazılır; KeyLab yeni giriş açar (kod); onay koşar.
- **Aşama 2 (knock):** `knock` açılır, dizi KeyLab'a bir kez yazılır ya da KeyLab üretir, **Kur**: KeyLab yeni giriş açar (knock + kod); onay.
- Sunucuda elle dosya ya da komut yoktur (kurtarma hariç, §5).

| Adım | Eylem | Aşama | Nasıl koşar | Tekrar koşuda | Erişim değişir mi |
|---|---|---|---|---|---|
| 1 | `access2fa_prepare` | 1 | Ansible: `libpam-google-authenticator`, `libqrencode`; knock açıksa ayrıca `knockd`, `nftables` (knockd başlatılmaz) | Değişiklik yok | Hayır |
| 2 | `access2fa_knock` | **2** | Betik, root, **dizi stdin'den** → `/etc/linux-hardening/knock.seq` (0600). `knock` kapalıyken adım yoktur | Aynıysa değişiklik yok | Hayır |
| 3 | `access2fa_enroll` | 1 | Betik, giriş kullanıcısı, `ssh -t`, **günlüksüz** | Doğrulanmış kayıt: geçer. Doğrulanmamış: "yeniden QR üretilsin mi?" | Hayır |
| 4 | `access2fa_preview` | 1 | Ansible, salt okunur | Her koşuda | Hayır |
| 5 | `access2fa_apply` | 1 | Ansible: kurtarma komutu → arm → aşamanın değişikliği. **Disarm yok**; `pending=yes` | Değişiklik yoksa `pending=no` | Evet |
| 6 | `access2fa_confirm` | 1 | Ansible, **yeni** bağlantıda; kanıtlanırsa disarm | `pending=no` ise KeyLab atlar | Hayır (yalnız sayaç) |

`knock` açık ama 2FA henüz **onaylanmış** değilse önizleme durur: "önce yalnız 2FA'yı kurup onaylayın". Aşama 2'de geri alma, arm anındaki
duruma, yani **yalnız 2FA'lı** hale döner; 2FA kalır.

## 3. Tam hardening apply olmadan kullanım
Kart tek başına çalışır; `ufw`, `harden.yml` ve `hardening_ssh_allow_from` **gerekmez**. Önizleme denetler, biri tutmazsa durur.

**Aşama 1:**
- Ubuntu 26.04 ya da Debian 13, systemd; Proxmox ve Raspberry Pi v1'de reddedilir.
- Giriş kullanıcısı root değil, sudo yetkili, `authorized_keys` dolu.
- Giriş kullanıcısının **kullanılabilir parolası** var (`passwd -S` durumu `P`): konsoldan kurtarma için şart (§5).
- `sshd_config`, `sshd_config.d/*.conf` dosyalarını içeriyor.
- SSH anahtarı olan tek hesap giriş kullanıcısı ya da diğerleri de kayıtlı (V2).
- Saat eşzamanlı (`NTPSynchronized`). Paket indirmek için apt erişimi.

**Aşama 2 ek olarak:** 2FA onaylanmış; istemci IPv4 (V3); SSH portu dinleyen sokette okunur; `nftables.service` etkin değil ya da
yapılandırmasında `flush ruleset` yok; üst/bulut firewall knock portlarını geçiriyor; sağlayıcı konsoluna erişim var (paket denetleyemez, uyarır).

## 4. Sunucu tarafı

### 4.1 İlke: sıradan apply 2FA/knock'u ne açar ne kapatır
Sunucudaki durum dosyası (`/etc/linux-hardening/access2fa.state`, 0644, **sır içermez**; 2FA açıkken `totp=yes` satırı) tek gerçektir. Vars'ta `false` olması korumayı
kaldırmaz; kapatma yalnız `access2fa_disable` / `access2fa_knock_disable` eylemleriyle ya da konsol komutuyla.

### 4.2 TOTP (aşama 1)
- Ayrı drop-in `00-access-2fa.conf`: `KbdInteractiveAuthentication yes`, `AuthenticationMethods publickey,keyboard-interactive`,
  `ExposeAuthInfo yes`. Adı `00-hardening.conf`'tan önce sıralanır, sshd'de ilk değer geçerlidir; `hardening_ssh` şablonu değişmez.
- `/etc/pam.d/sshd`: `@include common-auth` yerine `auth required pam_google_authenticator.so` (`nullok` yok). `sudo` ve konsol etkilenmez;
  SSH'ta `pam_faillock` uygulanmaz (fail2ban kalır).
- Kayıt betiği: `google-authenticator -t -d -f -r 3 -R 30 -w 3`, geçici dosyaya; kullanıcı kodu doğruladıktan sonra yerine taşınır.
  Araçtaki "kodu gir" adımı atlanabiliyorsa, kayıt **yalnız onay başarılı olunca** "doğrulanmış" sayılır.
- PAM satırı işaretli yazılır (`auth required pam_google_authenticator.so # access2fa`); kapatma yalnız bu satırı `@include common-auth`'a
  geri çevirir, dosyanın başka değişikliklerini (paket güncellemesi) korur.
- **2FA açıkken yeniden kayıt yapılmaz** (dilim 1.4): doğrulanmadan yerine konan bir kayıt yeni girişleri keserdi. Telefon değişimi:
  önce 2FA kapatılır (telefon yoksa kurtarma koduyla girilir ya da konsoldan `off`).
- **Konsol parolası denetimi** (**LAB sonucu değişti**): kayıt betiği parolayı yankısız okur ve
  `unix_chkpwd <kullanıcı> nonull`'a (stdin, NUL sonlu, giriş kullanıcısı olarak) verir. `su "$USER"` kullanılmaz:
  `hardening_su_restrict=true` iken doğru parolayı da reddediyor. `unix_chkpwd` PAM'ın iç yardımcısıdır (kararlı arayüz sözü yok); iki
  dağıtımda denendi. Parola betikte yalnız bellekte durur. `sudo` `NOPASSWD` ise bu adım tek bilgi kanıtıdır.

### 4.3 Knock kapısı (aşama 2): ufw'den bağımsız
- Pakete ait ayrı tablo `inet access2fa` ve onu yükleyen systemd birimi. Yalnız bağlantı **açan** paket (SYN) süzülür; `ct state` kullanılmaz:
  bağlantı izleme kapı yüklenirken yeni başlarsa açık bir oturumun paketi "yeni" sayılıp düşebilirdi. SSH portuna yeni bağlantı yalnız `lo`'dan ve süreli
  `knocked` kümesindeki adreslerden kabul edilir; gerisi düşer. Kalıcı izin listesi **yoktur**. Kurulu bağlantılar etkilenmez.
- knockd yalnız kümeye süreli eleman ekler (ekle-sil-ekle, tek işlem): yalnız `add` kümede olan adresin **eski** süresini bırakır, ikinci vuruştan
  hemen sonra kapı kapanabilirdi (iki dağıtımda ölçüldü). Süre `hardening_access2fa_knock_open_seconds`.
- **knockd bozulursa** küme boş kalır: SSH kapalıdır, hiçbir ağa açılmaz (V1). `Restart=always`, `After=network-online.target`.
- **Kapı birimi yüklenemezse** sshd başlamaz (V7): `ssh.socket`/`ssh.service` drop-in'i `Requires=` + `After=`. Açılış sırasında döngü
  riski vardır (soket birimleri erken başlar); LAB ve gerçek VM'de doğrulanmadan yayımlanmaz.
- ufw etkinse kart `allow <port>/tcp` ekler (etiketli): kısıtlayan kapıdır. Kullanıcının ufw kuralları silinmez.
- **Kalan bedel:** root biri tabloyu elle silerse (`nft flush ruleset`) ve ufw izni açıksa SSH portu görünür; anahtar + kod yine gerekir.
  `status` bunu bildirir; kendiliğinden bir şey yapılmaz.
- Dosya ve servis adları pakete aittir: `/etc/linux-hardening/access2fa-gate.nft`, `access2fa-knockd.conf` (0600), `access2fa-gate.service`,
  `access2fa-knockd.service`, `ssh.service.d/access2fa.conf`, `ssh.socket.d/access2fa.conf`. Dağıtımın `knockd.service`'ine ve `/etc/knockd.conf`'una
  dokunulmaz. Durum dosyasına `knock=yes` satırı eklenir. Geri alma ve kurtarma betikleri bu adları bilir.
- knockd tek arayüz dinler: `SSH_CONNECTION` sunucu adresinin arayüzü. Başka yoldan gelen bağlantı kapalı kalır.

### 4.4 Bugünkü kodla çatışan yerler

| # | Aşama | Yer | Sorun | Çözüm (durum dosyası varken) |
|---|---|---|---|---|
| B1 | 1 | `verify_access`, `kbdinteractive=false` | `BatchMode` yeni bağlantı: her apply geri alınır | Yeni bağlantı denenmez; erişim dosyaları arm yedeğiyle **aynıysa** disarm, **farklıysa** `pending=yes` |
| B2 | 1 | Aynı rol, `kbdinteractive=true` | Yalnız banner: bozuk PAM'ı onaylar (paketin 2FA'sı açıkken 1.2'de kapandı; durum dosyası olmadan kendi PAM'ını kuranlarda **hâlâ açık**); knock'ta geri alır | Aynı |
| B3 | 1 | Aynı rol, güvenlik ağı yok | drop-in siler, `ufw disable` | Bu yol çalışmaz |
| B4 | 2 | `hardening_ufw` | İlk kez ufw açılırsa SSH yalnız `allow_from`'a açılır; "her yerden" bozulur | `allow <port>/tcp` korunur/eklenir (kapı kısıtlar) |
| B5 | 2 | `preflight/access.yml` | `allow_from` dışından apply durur | Adres denetimi atlanır |
| B6 | 1 ve 2 | `hardening-rollback` | Aşama 1: PAM `sshd`, drop-in, durum dosyası. Aşama 2: knockd, kapı birimi/tablosu, sshd birim drop-in'i yedekte yok | Aşamasıyla genişletilir |
| B7 | 1 | `rollback_disarm` | Onay kanıtını atlatır | `pending` 2FA değişikliğinde reddeder; `rollback_now` serbest |

Onay beklerken yeni `apply` ya da `access2fa_apply` reddedilir (geri sayım yenilenmesin). Sunucudaki betik eski sürümse (`pending`
komutu yok) ret yalnız sayaç kurulu iken uygulanır; yoksa betik hiç güncellenemez ve sunucu kalıcı olarak reddedilirdi (LAB'da bulundu).

### 4.5 Onayın kanıtı
Root olarak; biri eksikse reddedilir:
1. Eylemi taşıyan `sshd-session` süreci apply işaretinden **sonra** başlamış (aynı `boot_id`, `/proc/<pid>/stat` başlangıç tiki).
2. Günlükte işaretten sonra aynı adres ve **port** için `Accepted keyboard-interactive/pam`.
3. Yalnız aşama 2: işaretten sonra o adres için knockd kaydı **ve** kapı tablosu yerinde; tabloda `lo` ile süreli küme dışında SSH portunu
   kabul eden kural ya da kalıcı eleman yok.

**Dilim 1.5 uygulaması:** 2. maddede adres ve port yerine, kabul satırını yazan `sshd-session` sürecinin **PID'i** eşleştirilir
(`journalctl _PID=`); aynı bağlantıyı daha kesin gösterir ve `sudo` altında ortam değişkeni gerektirmez.

Yanlışlıkla onayı önleyen denetimdir; sudo yetkili kullanıcıya karşı güvenlik sınırı değildir. Portun dışarıdan kapalı olduğu sunucudan kanıtlanamaz.

### 4.6 Geri alma
Aşama 1 yedeğine: `/etc/pam.d/sshd`, `00-access-2fa.conf`, durum dosyası. Sıra: PAM → sshd → (ufw bugünkü gibi). LAB'da (prototip) bu üç
dosya `ufw` varken ve yokken birebir geri döndü. Yeniden başlatmada sayaç **baştan** kurulur; açılış kimliği değiştiyse `status` kalan süreyi
`unknown` yazar (dilim 1.1). `/etc/pam.d/sshd` yalnız 2FA söz konusuysa geri yazılır; geri alma boş `/etc/linux-hardening/` klasörünü bırakabilir.
Karşılaştırma komutu `changed` ve ayrıntılar: [rollback-timer.md](rollback-timer.md) §4.5.
Aşama 2 ek: knockd dosyaları ve servis durumu, kapı birimi/tablosu, sshd birim drop-in'i. Sıra: PAM → sshd birim drop-in'i → kapı tablosu →
knockd → ufw. ufw kurulu olmayan sunucuda da çalışmalı.

### 4.7 Sır hijyeni
- TOTP dosyasını paket okumaz (`stat`: `get_checksum`, `get_mime`, `get_attributes` kapalı).
- Dizi Ansible'a hiç girmez: 2. adım stdin'den dosyaya yazar, `knockd.conf` **sunucuda** üretilir. Üreten betik yalnız `changed`/`same` ve hatada
  hatanın **türünü** yazar; bu yüzden `no_log` kullanılmaz (hatanın nedenini de gizlerdi), yerine kanarya testi vardır.
- Kayıt betiğinin çıktısı hiçbir dosyaya yazılmaz.
- Test: kanarya sır (aşama 2'de ayrıca dizi) ile bütün adımlar `--diff -vvv` koşulur, çıktı ve günlüklerde kanarya aranır.

## 5. Konsoldan kurtarma ve kilitlenme senaryoları

### 5.1 Tek komut
`access2fa_apply`, **hiçbir erişim değişikliğinden önce** sunucuya paketin sabit betiğini koyar. Sağlayıcı ya da fiziksel konsoldan
kullanıcı adı ve **parolayla** girilip:

```bash
sudo /usr/local/sbin/hardening-access2fa off
```

- `off`: kartı bütünüyle kapatır: knockd durur, kapı tablosu/birimi ve sshd birim drop-in'i kalkar, `00-access-2fa.conf` silinir,
  `/etc/pam.d/sshd` içindeki işaretli satır `@include common-auth`'a döner, `sshd -t` + reload, etiketli ufw kuralı silinir, durum "kapalı" yazılır.
- `off knock` (aşama 2): yalnız knock'u kaldırır, 2FA kalır.
- Bekleyen geri alma sayacını **iptal eder** (yoksa sayaç eski yedeği geri yazabilir). TOTP kayıt dosyasına dokunmaz. İkinci kez çalışınca
  değişiklik yoktur. Ağa ve Ansible'a ihtiyaç duymaz.

**Parolanın bilinmesi şart:** konsol girişi ve `sudo` parola ister; yalnız anahtarla kullanılan bulut hesaplarında parola çoğu zaman
kilitlidir. Kurulumdan önce: `passwd -S` ile parola var mı (önizleme), kayıt adımında parolayı yazdırarak biliniyor mu (§4.2). Kart uyarısı:
"Konsol erişiminizi ve parolanızı şimdi deneyin; knock ya da telefon sorununda tek yol budur."

### 5.2 Senaryolar

| Senaryo | Onaydan önce | Onaydan sonra | Önlem / kurtarma |
|---|---|---|---|
| Yanlış PAM / QR okutulmamış | Geri alınır; sonraki Kur yeniden QR sorar | - | Onay kanıtı |
| knockd başlamaz ya da durur | Geri alınır | **SSH kapalı** | Konsol: `off knock` |
| Kapı birimi yüklenemez | Geri alınır | **sshd başlamaz** (V7) | Konsol: `off knock` |
| Arayüz yanlış / sonradan adı değişir | Geri alınır | **SSH kapalı** | Konsol |
| Saat kayması | Önizleme durur | Kod reddedilir | `-w 3`, kurtarma kodları, konsol |
| Onay beklerken yeniden başlatma | Açılıştan N sn sonra geri alınır | - | Mevcut zamanlayıcı |
| Başka yönetici / otomasyon hesabı | Önizleme durur | Sonradan eklenen giremez | V2 |
| Üst firewall knock portunu keser | Geri alınır | Kural sonradan değişirse **SSH kapalı** | Konsol |
| Knock ve SSH farklı adresten çıkar | Geri alınır | Ara ara girilemez | Belgede uyarı |
| Aynı kod penceresinde ikinci giriş | Kod reddedilir | Aynı | "Yeni kodu bekleyin" |
| TOTP cihazı kaybı | - | Kurtarma kodu | Yoksa konsol: `off` |
| Konsol parolası yok / unutulmuş | Önizleme ve kayıt adımı durur | **Kurtarılamayabilir** | Sağlayıcının kurtarma kipi |
| Knock dinlenip tekrar oynatılır | - | - | Gizlenme katmanı; anahtar + kod yine gerekir |

`MaxSessions`: KeyLab LAB'ında 4 iken aynı bağlantıda 5 eşzamanlı komutun 4'ü geçti (KeyLab bildirdi); motor ve Ansible sırayla koştuğundan değişiklik yok.

## 6. Değişkenler, eylemler, kart

| Değişken | Aşama | Tür / varsayılan |
|---|---|---|
| `hardening_access2fa_totp` | 1 | bool / `false`, `warn_if` |
| `hardening_access2fa_rollback_timeout` | 1 | int / 600 (120-3600) |
| `hardening_access2fa_knock` | 2 | bool / `false`, `warn_if` (onaylı 2FA olmadan reddedilir) |
| `hardening_access2fa_interface` | 2 | string / boş (otomatik) |
| `hardening_access2fa_knock_open_seconds` | 2 | int / 30 (10-300) |

| Eylem (`platforms: [generic]`) | Aşama | effects | confirm | requires | Yeni alan |
|---|---|---|---|---|---|
| `access2fa_status` (sudo'suz) | 1 | `[]` | none | - | - |
| `access2fa_prepare` | 1 | installs-package | yes-no | - | - |
| `access2fa_enroll` | 1 | changes-config | yes-no | - | `terminal: true` |
| `access2fa_preview` | 1 | `[]` | none | - | - |
| `access2fa_apply` | 1 | changes-config | type-server-name | `access2fa_preview` | - |
| `access2fa_confirm` | 1 | changes-config | yes-no | - | `fresh_login: true` |
| `access2fa_disable` | 1 | changes-config | type-server-name | - | - |
| `access2fa_knock` | 2 | changes-config | yes-no | - | `secret_input: "knock_sequence"` |
| `access2fa_knock_disable` | 2 | changes-config | type-server-name | - | - |

`access2fa_enroll` `requires_sudo` taşımaz (§7.0). `rollback_status` / `rollback_now` mevcut eylemlerdir. Durum anahtarları: aşama 1 `totp` (`yes`/`no`, KeyLab ayar karşılaştırması),
`pending`; aşama 2 ek `knock` (`yes`/`no`), `gate` ve `knockd` (systemd birim durumu; root olmadan kuralların kendisi okunamaz, elle silinen tablo burada görünmez). Kart: aşama 1'de tek ayar (`totp`), aşama 2'de `knock` ayarı eklenir;
`apply_via: ["access2fa_apply"]`, durum `access2fa_status`. `hardening_rollback_enabled=false` iken uygulama reddedilir.
`hardening_ssh_kbdinteractive` anlamı değişmez.

## 7. KeyLab sözleşmesi

### 7.0 Gerçekleşen sözleşme (2026-12-01; KeyLab `docs/package-standard.md` ve doğrulayıcısı salt okunarak)
KeyLab `main`'inde birleşik, yayımlanmadı; `v4.0.16` bu alanların hiçbirini okumuyor. Aşağıdaki §7.1-7.3 bundan **önceki** inceleme ve isteklerdir.
- **`terminal: true`:** `cmd` = `scripts/<ad>.sh [argümanlar]`; `requires_sudo: true` ve `outputs` **yasak** (root gerekiyorsa betik kendisi `sudo`
  çağırır). Giriş kullanıcısıyla `ssh -tt`; girdi gerçek terminal değilse bağlanmaz; çıktı dosyaya kopyalanmaz, görev bitince uygulama belleğinden
  silinir, **açık sekmedeki metin sekme kapanana dek tarayıcı penceresinde kalır**. Zincire yalnız kart akışıyla girer.
- **`fresh_login: true`:** eylemden önce ikinci ortak bağlantı (tek istem, 30 sn arayla en çok 3 deneme); eski bağlantı kapatılmaz; `terminal` ile
  birlikte olamaz. Eski KeyLab alanı **yok sayıp eylemi eski bağlantıda koşar**: paket bunu sunucuda reddetmelidir (§4.5).
- **`setting_cards[].flow`:** 2-8 farklı eylem; kartın bir `apply_via` eylemini içerir; en çok bir `fresh_login` adımı ve uygulamadan sonra. Kur
  düğmesi `yes-no` adımların onayıdır, sunucu adı terminalde sorulur. Alanı `settings` desteğiyle **aynı ilk yayın** tanıyacağı belgelenmiş: §7.2'deki
  "kart içine yazılamaz" itirazı bu koşulla kalkar (1.6'da o yayında doğrulanacak).
- **Sonuç satırı anahtarları:** `pending=no` sonraki `fresh_login` adımını atlatır; `pending=yes` ile `totp=yes` birlikte → KeyLab `TWOFA=yes` yazar ve
  kendiliğinden geri almaz; `remaining_seconds=N` gösterilir. Bu yüzden `access2fa_apply` bu üç anahtarı `outputs.keys`'te bildirir.
- Akışta `sudo` isteyen betik runner adımı kullanılmaz (koordinatör bildirdi; belgede doğrulanmadı).


### 7.1 Okunan kodun söyledikleri
- Eylem düzeyinde **bilinmeyen alan reddedilmiyor** (`v4.0.16` ve `main`): `terminal`, `secret_input`, `fresh_login` yok sayılır.
- `setting_cards` ve `settings` içinde bilinmeyen alan **reddediliyor** (`main`). `v4.0.16` iki alanı da hiç okumuyor.
- `runner` paket düzeyinde (`ansible`). Ansible runner `cmd` ilk sözcüğünde `/` varsa "program bulunamadı" ile **çalıştırmıyor**.
- Zincir tek değiştiren eylem içerir; `requires` değiştiren eylem olamaz.
- Zincirde Ansible'ın stdin'i kapalı, sudo parolası bir kez sorulup `/dev/fd/3` ile veriliyor.
- Betik runner'ı `sudo` ile `ssh -t` kullanıyor ve çıktıyı `last-run.log`'a da yazıyor.
- Misafir modda knock dizisi yalnız **uygulama sürecindeki** kasada; `keylab session-open` / `run -chain` alt süreci okuyamıyor.

### 7.2 Alanlar için istenen davranış ve itirazlar

| Alan | Aşama | Öneri | İtiraz / eksik |
|---|---|---|---|
| `terminal: true` | 1 | `cmd` = `scripts/…`, Ansible paketinde eylem düzeyi betik yolu; özet doğrulamalı kopya, `ssh -t`, **tee yok** | Arayüz terminali de çıktıyı diske/görev kaydına yazmamalı, bitince temizlemeli (bakılmadı). Eski sürüm çalıştırmayı reddeder: güvenli |
| `fresh_login: true` | 1 (knock'suz), 2 (knock'lu) | **İkinci** bir ortak oturum aç (ayrı `ControlPath`), eylemi onda koş, başarıda eskisinin yerine koy; aşama 2'de önce knock | Eski oturumu **önceden kapatma**: yeni giriş başarısızsa `rollback_now` için tek yol odur. Aşama 2'de zincirin ortasında knock uygulama sürecini gerektirir |
| `flow` | 1 | Sıralı adımlar, ilk hatada dur; `pending=no` ise `confirm` ve yeni giriş atlanır; düğme `yes-no` adımların onayı, sunucu adı terminalde | (**çözüldü, §7.0**) İlk itiraz: `setting_cards[].flow` **yazılamaz**: `flow` bilmeyen ama `settings` bilen sürüm paketi tümden reddeder. Üst düzey `flows: [{card, steps}]` (gezen denetim görülmedi, test edilecek) ya da `flow` desteği `settings` ile **aynı ilk yayında**. Birden çok değiştiren adımlı yeni zincir türü gerekir |
| `flow` adım koşulu | 2 | Adım yalnız `knock=true` iken koşar (`access2fa_knock`) | Yoksa 2FA aşamasında dizi boşuna sorulur/üretilir |
| `secret_input` | 2 | Betik yolu; `ssh` (tty'siz) → `sudo -S -k -p ''`, stdin: parola satırı, sonra `KNOCK_PORTS=`, `KNOCK_PROTO=`, `KNOCK_DELAY_MS=` | Ansible üzerinden verme (disk/ayrıntılı çıktı riski). `NOPASSWD`'de parola satırı betiğe düşer: betik sessizce atar. Misafir modda diziyi uygulama süreci vermeli |
| Knock dizisi | 2 | KeyLab 1-10 port, tcp/udp, gecikme | Paket en az 3, farklı, SSH portu olmayan port ister; gecikme sunucudaki `seq_timeout` hesabına girer |
| `server.env` | 1 ve 2 | `confirm` öncesi `TWOFA=yes` (aşama 2'de knock) açılır | Başarısızlıkta **hemen geri çevirme**: `access2fa_status` kapalı diyene kadar tut |
| Uyumluluk | - | `required_features` kullanılmasın | Dolu olursa eski KeyLab paketi **tamamen** reddeder |

**Aşama 1'in KeyLab ihtiyacı:** K1 (`terminal`), K2 (`fresh_login`, knock'suz), K3 (`flow` zinciri). `secret_input`, knock gönderimi ve
misafir mod dizisi **gerekmez**. Mevcut ortak oturum (`TWOFA=yes`, #365) kullanılır.
**Aşama 2 ek:** K4 (`secret_input`, misafir mod dahil), K5 (`fresh_login`'de knock, `flow` adım koşulu).

### 7.3 Aşama 1: LAB bulgularıyla KeyLab'ın yapacakları

| Konu | Gereken |
|---|---|
| K1 `terminal` | Betik `ssh -tt` ile giriş kullanıcısında, etkileşimli stdin; **hiçbir günlük/görev kaydı yok**. Çıktıda QR (UTF-8 blok + ANSI renk, 19-21 satır), **sır düz metin olarak**, kod sorusu ve sonra 5 kurtarma kodu var: kaydırma geçmişi saklanmamalı, pencere kullanıcı kapatana kadar açık kalmalı. Sıfır dışı çıkış zinciri durdurur |
| K2 `fresh_login` | `apply` **bittikten sonra** ayrı `ControlPath` ile yeni oturum (`PreferredAuthentications=publickey,keyboard-interactive`); tek istem `Verification code: `. `confirm` bu oturumda koşar. Eski oturum kapatılmaz; başarıda yerine geçer |
| Kod bekleme | Kayıtta ya da önceki girişte kullanılan kod **reddedilir**: "yeni kodu bekleyin". 30 sn'de en çok 3 deneme (yanlışlardan sonra doğru kod da reddedilir): başarısızlıkta 30 sn bekletin |
| Eski oturum | Kurulumdan önce açılmış oturum kurulumdan sonra da bütün eylemleri taşır; `confirm` onu kullanırsa paket **reddeder**. Geri alma sırasında da açık kalır (`rollback_now` yolu) |
| Oturum yoksa | Ansible kod sormadan `UNREACHABLE` (çıkış 4) ile biter: KeyLab "oturum açın" demeli |
| K3 `flow` | `prepare` → `enroll` → `preview` → `apply` → `confirm`; `pending=no` ise `confirm` ve yeni giriş atlanır; geri sayım gösterilir (yeniden başlatma sonrası değer güvenilmez) |
| `server.env` | `confirm`'den önce `TWOFA=yes`; sunucu "kapalı" diyene kadar geri alınmaz |

## 8. Dilimler

| Sıra | Paket (bu depo) | KeyLab | Risk |
|---|---|---|---|
| **Aşama 1: yalnız TOTP** | | | |
| 1.0 | LAB denemesi (§9) ✅ | - | Kod yok |
| 1.1 | Geri alma genişletmesi (PAM `sshd`, drop-in, durum) + `changed` (**`main`'de, #185**) | - | Kilit |
| 1.2 | Sıradan apply korumaları (B1-B3, B7) (**`main`'de, #186**) | - | Kilit |
| 1.3 | `status`, `prepare`, `preview` (parola denetimi dahil) | - | Düşük |
| 1.4 | `enroll` betiği + `hardening-access2fa off` kurtarma betiği | K1 (birleşik, yayımsız) | Sır |
| 1.5 | `apply`, `confirm`, `disable` | K2 (birleşik, yayımsız) | Kilit |
| 1.6 | Manifest: eylemler + kart (tek ayar) + akış; **aşama 1 sürümü** | K3 (birleşik, yayımsız) | |
| **Aşama 2: knock** | | | |
| 2.0 | LAB denemesi (nft kapısı, knockd, birim sırası) ✅ (§10) | Vuruş bekleme süresi 0,5 sn (2.4'te 20 ms, §10.3) | Kod yok |
| 2.1 | Geri alma ve kurtarma betiği knock genişletmesi; B4, B5 ✅ (gerçek sunucuda denenmedi) | - | Kilit |
| 2.2 | `access2fa_knock` betiği ✅ (iki yerel VM'de, §10; menü eylemi 2.4'te, o zamana dek pakete girmez) | K4 ✅ | Sır |
| 2.3 | Kapı tablosu, knockd, birimler, `knock_disable` ✅ (iki yerel VM'de, §10.2; değişken ve eylem menüye 2.4'te girer) | - | Kilit |
| 2.4 | Manifest: knock ayarı, iki eylem, koşullu akış adımı ✅ (§10.3); **aşama 2 sürümü ayrı karar** | K5 ✅ (`when_var`, girişten önce vuruş, onaya dek eski dizi) | |

Eylemler manifeste her aşamanın son diliminde girer; aşama sürümü ilgili KeyLab yayınından önce çıkmaz. Kilit riskli dilimler otomatik
birleşmez ve gerçek VM'de (snapshot + konsol) doğrulanmadan yayımlanmaz. Aşama 1 gerçek kullanımda doğrulanmadan aşama 2'ye başlanmaz (öneri).

## 9. Aşama 1 LAB denemesi: sonuçlar (2026-11-30)

**Ortam:** yerel Colima (arm64), atılabilir iki konteyner: Ubuntu 26.04.1 (OpenSSH 10.2p1, sudo 1.9.17p2, systemd 259; sertleştirme
`sshd` şablonunun varsayılan çıktısı ve pasif `ufw` ile) ve Debian 13 (OpenSSH 10.0p1, sudo 1.9.16p2, systemd 257; `ufw` yok, "çıplak"
sunucu). Mevcut LAB imajları kullanıldı; indirilen yalnız paket listeleri ve `libpam-google-authenticator` (Ubuntu `20250213-1.11-0.1build1`,
Debian `20191231-2.1+b1`) ile `libqrencode4`. Sır, parola ve anahtar LAB'da üretildi; sonda konteynerler ve sır dosyaları silindi, Colima
durduruldu. Deneme betikleri geçici klasörde (depoda değil); geri alma ve kurtarma betikleri **prototiptir**.

| # | Konu | Sonuç (iki dağıtımda aynı, aksi yazılmadıkça) |
|---|---|---|
| L1 | Ortam | ✅ `sshd` + journald çalışıyor. Ubuntu'da `ssh.socket` ve `ssh.service` birlikte etkindi; yalnız soketle açılış **denenmedi** |
| L2 | Kayıt aracı | ✅ Kod doğrulama soruyor; soruda kesilirse ya da kod yanlışsa dosya **yazılmıyor**; `-1` ile **atlanabiliyor** (dosya yazılır): "yalnız onayda doğrulanmış sayılır" kuralı gerekli. Dosya `0400`; geçici dosyadan taşıma PAM'ce kabul ediliyor. QR UTF-8 19-21 satır; sır düz metin de basılıyor; kurtarma kodları doğrulamadan sonra |
| L3 | PAM + sshd | ✅ Anahtar + kod girer, parola istenmez; yalnız anahtar, anahtarsız, yanlış kod, aynı kod ikinci kez reddedilir; kurtarma kodu bir kez çalışır; 30 sn'de 3 denemeden sonra doğru kod da reddedilir; kayıtsız kullanıcı reddedilir (kod sorulur ama geçemez; `nullok` tek modülken de geçemiyor). `00-access-2fa.conf`, `00-hardening.conf`'taki `KbdInteractiveAuthentication no`'yu yeniyor |
| L4 | `sudo`, `su`, konsol | ✅ Parolayla önceki gibi; konsol `login` kod sormuyor. **`sudo-rs` denenmedi** (LAB imajında klasik `sudo`) |
| L5 | Onay kanıtı | ✅ Eski ortak oturum reddedildi (süreç eski, günlük yok); işaretten sonra ama kodsuz açılan oturum reddedildi (günlük koşulu); yeni kodlu giriş kabul edildi. Süreç zinciri `… < sudo < sshd-session < sshd-session < sshd`; satır `Accepted keyboard-interactive/pam for <kullanıcı> from <adres> port <port> ssh2` (`_COMM=sshd-session`). `ExposeAuthInfo` yeni oturumda iki yöntemi listeliyor |
| L6 | Ortak oturumda Ansible | ✅ `become`, `--check --diff` kod sormadan koşuyor; oturum kapalıyken `UNREACHABLE` (çıkış 4), istemde takılmıyor |
| L7 | Geri alma (deponun betiği + 3 dosyalık prototip) | ✅ Süre dolunca birebir önceki hâl, açık oturum kopmadı, geç `disarm` çıkış 3; `disarm` sonrası 2FA kalıcı; onay beklerken konteyner yeniden başlatılınca sayaç açılışta yeniden etkin ve ~45 sn sonra geri aldı |
| L8 | Konsoldan kurtarma | ✅ Konsol parolasıyla giriş + tek komut: anahtarla giriş döndü, sayaç iptal oldu ve 2FA'yı geri getirmedi, ikinci koşu değişiklik yapmadı, dosyalar kurulum öncesiyle aynı. `passwd -S` parolasız hesapta `L`. `su` kısıtı açıkken `su` yolu **çalışmıyor**; `unix_chkpwd` çalışıyor |
| L9 | Debian 13 | ✅ L2-L8 ve L10 aynı sonuç |
| L10 | Sır sızıntısı | ✅ `-vvv --diff` çıktısında sır, kurtarma kodu ve dosya özeti yok; journal, `/var/log`, `/tmp`, `/etc`, geri alma klasöründe yok; sır yalnız kullanıcının dosyasında. Karşıt deneme: varsayılan `stat` dosyanın **özetini** yazıyor (`get_checksum: false` şart) |

Son koşularda 152 denetim geçti. Düşen 2 denetim (L7 yeniden başlatma, iki dağıtım) ölçüm zamanlaması hatasıydı (açılış bitmeden okundu);
açılış beklenerek tekrarlanan 6 denetim geçti. Daha erken koşulardaki başarısızlıklar deneme betiği hatalarıydı (parola aktarımı, QR kalıbı,
`--check`'te atlanan görev, aynı TOTP kodunun yeniden kullanılması); düzeltilip tekrarlandı.

**Denenmedi:** gerçek VM, sağlayıcı konsolu, gerçek yeniden başlatma ve açılış sırası, saat kayması, `sudo-rs`, yalnız `ssh.socket`,
amd64, gerçek yeniden başlatmada açılış kimliğinin değişmesi (konteyner çekirdeği ortak), telefonla QR okutma (kod, basılan sırdan hesaplandı), KeyLab uygulaması / `keylab` ikilisi / `fresh_login` / akış zinciri, sıradan
`harden.yml` korumaları (B1-B3, B7 o sırada kod değildi; 1.2'de yazıldı ve ayrıca LAB'da denendi), `fail2ban` etkileşimi, birden çok yönetici.

## 10. Aşama 2 LAB denemesi: sonuçlar (2026-12-26)
**Ortam:** atılabilir iki yerel VM (arm64, gerçek systemd ve yeniden başlatma): Ubuntu 26.04.1 (`ssh.socket`) ve Debian 13 (`ssh.service`), knockd 0.8.
İstemci aynı VM'de ayrı ağ alanı; vuruşu KeyLab'ın gerçek kodu gönderdi. Kapı ve knockd ayarı **prototip**, geri alma ve kurtarma betikleri bu deponun kodu.

| Konu | Sonuç (iki dağıtımda aynı) |
|---|---|
| Kapı | ✅ Vuruşsuz kapalı; doğru dizi 30 sn açar; açık bağlantı küme boşalınca kopmaz; yanlış sıra, eksik dizi, yanlış protokol kapalı |
| knockd | ✅ Öldürülünce geri gelir; durmuşken SSH kapalı (V1); arayüz sonradan gelirse yeniden dener |
| ufw | ✅ `allow 22/tcp` ile birlikte ve `ufw reload` sonrası kapı durur |
| Açılış | ✅ Kapı sshd'den önce, birim döngüsü yok; kapı bozuksa sshd başlamaz (V7) |
| Geri alma | ✅ Süre dolunca knock kalkar, 2FA kalır, sshd çalışır; sıradan apply geri alınırken çalışan knock'a dokunulmaz |
| Bozuk kapıyla yeniden başlatma | ✅ `off knock` SSH'ı geri açar; onay bekliyorsa sayaç da kendiliğinden açar |
| `nftables.service` | ⚠ Varsayılan yapılandırması (`flush ruleset`) başlatılınca **kapıyı siler**: önizleme denetimi şart (§3) |
| Vuruş portları sessizce düşürülürse | ⚠ 1 sn'lik bekleme TCP'nin yeniden gönderimine denk gelip sırayı bozuyor (0-2/10 kaçırma; 1,1 sn'de 10/10); 0,5 sn'de kaçırma yok. **Eksik ölçüm:** Mac'ten 0,5 sn de bozuyor, §10.3 |

**Denenmedi:** gerçek ağdan vuruş, bulut firewall'u, gerçek sunucu, PAM/TOTP gerçekten açıkken knock, amd64, arayüz adının değişmesi.

### 10.1 Diziyi yazma (dilim 2.2)
Gerçek `keylab run` ikilisiyle, sahte uçbirimden; Ubuntu 26.04.1 (`sudo.ws`) ve Debian 13. İki dağıtımda aynı: parolalı ve parolasız sudo ile yazılır
(0600 root), ikinci koşu değişiklik yapmaz, SSH portu içeren dizi reddedilir. KeyLab sudo parolasını önce tek başına doğrular: yanlış parolada sudo
yeniden sorar ve sonraki satırı (diziyi) parola denemesi sayardı; ayrı doğrulamada dizi hiç gönderilmez. Dizi ve parola ekranda, KeyLab günlüğünde,
sunucu günlüğünde (`journalctl`, `/var/log`) ve geçici klasörlerde arandı: yalnız `knock.seq` içinde bulundu.

**Karar:** knock açıkken yeni dizi yazılabilir, ama çalışan kapı uygulama adımına kadar **önceki** diziyi bekler; betik bunu söyler.

**Denenmedi:** uygulama penceresinden misafir modla uçtan uca (boru ve kasa birim testiyle sınandı), bütün akışın `--diff -vvv` kanaryası (dilim 2.4), amd64.

### 10.2 Kapıyı kurma, onay ve kapatma (dilim 2.3)
Deponun gerçek playbook'ları, Mac'ten sanal ağ üzerinden, **TOTP gerçekten açıkken**; vuruşu KeyLab'ın gerçek kodu gönderdi. Ubuntu 26.04.1 (`ssh.socket`, etkin
`ufw`) ve Debian 13 (`ssh.service`, `ufw` yok).

| Konu | Sonuç (iki dağıtımda aynı) |
|---|---|
| Önizleme | ✅ 2FA yokken, 2FA onay beklerken, dizi yokken ve `nftables.service` açıkken durur |
| Kurulum ve onay | ✅ Vuruşsuz ve yanlış diziyle kapalı, doğru diziyle açık; eski oturum yaşar ama onaylayamaz; vuruş + anahtar + kodla açılan oturum onaylar |
| Tekrar koşu | ✅ Değişiklik yok, sayaç kurulmaz; `knock=false` açık kapıyı kaldırmaz |
| Dizi değişimi | ✅ Yeni dizi (udp) uygulanınca eskisi açmaz; onaylanmazsa süre dolunca **eski dizi** geri gelir |
| Onaylanmayan ilk kurulum | ✅ Süre dolunca knock iz bırakmadan kalkar, 2FA kalır; o sırada ikinci `apply` reddedilir |
| Yarıda kalan kurulum | ✅ knockd çöküyorsa `apply` hata verir ve hemen önceki hâle döner |
| Yeniden başlatma | ✅ Vuruşsuz kapalı, vuruş + kodla girilir; birim döngüsü yok |
| `knock_disable` | ✅ Vuruşsuz açık, kod yine sorulur, iz ve `failed` birim kalmaz, ikinci koşu değişiklik yapmaz |
| Sızıntı | ✅ Dizi `--diff -vvv` çıktısında ve sunucuda iki 0600 dosya dışında yok; **ufw günlüğü hariç** (aşağıda) |

- **ufw günlüğü (kalan bedel):** ufw etkinken varsayılan günlük düzeyi, düşürülen vuruş paketlerini **portlarıyla** `/var/log/ufw.log`, `kern.log`, `syslog` ve
  sistem günlüğüne yazar (0640, `adm` grubu okur). Önizleme bunu söyler ve ufw günlüğünü kapatma komutunu verir; paket kendiliğinden kapatmaz.
- **Dilim 2.4'e not:** geri alma `knock.seq` dosyasına dokunmaz: onaylanmayan bir dizi değişiminden sonra kapı eski diziyi bekler, dosyada (ve KeyLab'da) yeni dizi
  durur. KeyLab eski diziyi onaya kadar atmamalıdır (2.4'te yapıldı, §10.3).

**Denenmedi:** gerçek sunucu ve bulut firewall'u, KeyLab penceresinden uçtan uca akış, amd64, birden çok SSH portu (birim testiyle sınandı), arayüz adının değişmesi.

### 10.3 Menü, kart ve Kur akışı (dilim 2.4)
Gerçek `keylab run -chain` ikilisi, imzalı yerel paket, sahte uçbirim; yeni açılmış iki VM (Ubuntu 26.04 ve Debian 13), parolalı `sudo`, gerçek TOTP.

| Konu | Sonuç (iki dağıtımda aynı) |
|---|---|
| Yalnız iki adımlı giriş | ✅ Dizi adımı atlanır, dizi istenmez |
| Knock ikinci Kur ile | ✅ KeyLab'da dizi yoksa sunucuya yazmadan durur; varsa dizi yazılır, vuruş + kodla yeni giriş onaylar |
| Yineleme | ✅ Değişiklik yok, yeni giriş istenmez |
| Dizi değişimi, onaylandı | ✅ KeyLab sakladığı eski diziyi siler |
| Dizi değişimi, onaylanmadı (yanlış kod) | ✅ Süre dolunca kapı eski diziye döner; KeyLab önce yenisini, açılmazsa eskisini gönderip girer ve onaylar |
| `access2fa_knock_disable` | ✅ Vuruşsuz açık, kod yine sorulur |
| Sızıntı | ✅ `-vvv --diff` ekranında, KeyLab günlüklerinde, durumunda ve `server.env`'de dizi ve sudo parolası yok |

- **KeyLab sözleşmesi (K5):** `when_var` (akış adımı yalnız o bool değişken `true` iken), `fresh_login` öncesi her denemede vuruş, onaya dek eski dizi: bağlanırken önce
  yenisi, SSH portu açılmazsa eskisi gönderilir.

- **Bulundu ve düzeltildi (KeyLab):** ilk koşuda TCP dizisi tutmadı. macOS, gidiş dönüş süresini bildiği sunucuya yanıtsız ya da reddedilen SYN'i 50-115 ms sonra yineliyor;
  knockd yinelenen vuruşta sırayı sıfırlıyor. Ölçüm (açılan dizi): 0,5 sn beklemeyle 0/28; 20 ms ile 123/130. Kalan 7 kayıp beklemeden değil ağdan:
  5, 20, 30 ve 40 ms'de ve UDP'de paketlerin %1-3'ü VM'e hiç ulaşmadı, yinelenen SYN olmadı. KeyLab artık vuruşu gönderip 20 ms sonra bırakır.
- Tek bir vuruş kaybolursa dizi tutmaz: yeni girişle adım her denemede yeniden vurur; terminalde bağlantıyı yinelemek gerekir.

**Denenmedi:** KeyLab penceresinden akış (uygulamanın diziyi göreve vermesi birim testiyle sınandı), misafir modun gerçek kasası, gerçek sunucu ve bulut firewall'u, amd64.
