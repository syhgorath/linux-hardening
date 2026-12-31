# Hesaplar: `kullanicilar.tsv` şeması ve `users_change`

`users_status` ve `users_change` eylemleri sonunda sunucudaki hesapları kontrolcüde `<hardening_scan_dir>/<host>/kullanicilar.tsv` dosyasına yazar (0600; her okuma öncekinin yerine geçer).

UTF-8, sekmeyle ayrılmış, ilk satır başlık: `tur ad deger sinif sudo kaynak parola kilitli son isaret metin`. Kullanılmayan alan boştur.

| `tur` | Anlamı |
|---|---|
| `meta` | `ad` = ad, `deger` = değer: `okundu` (epoch), `ben` (bağlanan hesap), `kesildi` (0/1; 300 hesap sınırı), `sudo_kurulu`, `ssh_sinirli` (`AllowUsers`/`AllowGroups` var), `iki_adim` (SSH doğrulama kodu da istiyor) |
| `hesap` | `deger` = uid; `sinif`: `kisi`, `root`, `sistem` (yalnız kabuğu olanlar); `sudo`: `tam`, `sinirli`, `bilinmiyor`, boş; `kaynak`: `grup` (sudo grubu), `kural` (sudoers dosyası), `root`; `parola`: `var`, `yok` (boş parola), `kapali`; `kilitli` 0/1; `son` = son başarılı giriş (epoch; bilinmiyorsa boş); `metin` = ev klasörü |
| `anahtar` | `ad` = hesap, `deger` = `SHA256:` parmak izi, `sinif` = anahtar türü, `metin` = açıklaması. Anahtarın kendisi yazılmaz |

`isaret` (virgüllü): `ben`, `son_yonetici`, `anahtar_okunamadi`; anahtarda `korumali` (KeyLab bununla bağlanıyor) ve `secenekli` (`command=`, `from=` gibi).

## Değişiklik

| `hardening_user_op` | Gereken | Yapılan |
|---|---|---|
| `ekle` | `hardening_user_name`, `hardening_user_key`; isteğe bağlı `hardening_user_sudo` | ev klasörüyle hesap açar, anahtarı yazar. Parola konmaz |
| `anahtar_ekle` | ad, `hardening_user_key` | `~/.ssh/authorized_keys` sonuna ekler |
| `anahtar_sil` | ad, `hardening_user_key_id` (parmak izi) | o anahtarın satırlarını siler |
| `sudo_ver`, `sudo_al` | ad | `sudo` grubuna ekler, gruptan çıkarır |
| `kilitle`, `ac` | ad | hesabın süresini doldurur (`usermod -e`) ve oturumlarını kapatır; `ac` süreyi kaldırır |
| `sil` | ad; hesap kilitli olmalı | hesabı siler; ev klasörü kalır ve yalnız root'a açılır |

Kilit parolayla ilgili değildir: parola kilidi (`usermod -L`) SSH anahtarıyla girişi durdurmaz. Süresi dolan hesap ise anahtarla, `su` ile ve `sudo` ile kullanılamaz.

## Reddedilenler

- Bağlanılan hesap kilitlenemez, silinemez, yönetici yetkisi alınamaz; bağlanılan anahtar silinemez. Anahtarın hangisi olduğu bulunamazsa o hesabın bütün anahtarları korunur.
- Son yönetici hesap kilitlenemez ve yetkisi alınamaz. root ve sistem hesapları değiştirilmez.
- Özel anahtar, seçenekli anahtar satırı ve 2048 bitten kısa RSA kabul edilmez.
- Yetki `sudoers` dosyasındaki bir kuraldan geliyorsa alınmaz: neden söylenir, dosya elle düzenlenir.

## Bilinen sınırlar

- Değerler sunucudan gelir ve güvenilmezdir; gösteren uygulama kaçışlamalıdır.
- Yeni yönetici hesabın parolası yoktur, `sudo` ise parola ister: hesap sunucuda `sudo passwd <ad>` ile parola alana kadar yetkisini kullanamaz.
- Kilidi açmak hesabın süre sınırını kaldırır: önceden konmuş bir bitiş tarihi geri gelmez.
- Silinen hesabın zamanlanmış görevleri (`crontab`) ve sudoers'taki satırları kalır. Aynı adla yeni hesap, eski ev klasörü dururken açılamaz.
- `iki_adim` açıkken yeni hesap doğrulama kodunu kaydetmeden SSH ile giremez.
- Yalnız yerel hesaplar değiştirilir (LDAP vb. değil); anahtarlar yalnız `~/.ssh/authorized_keys` dosyasından okunur.
