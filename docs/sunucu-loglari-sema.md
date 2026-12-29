# `sunucu-loglari.tsv` şeması

`logs` eylemi sunucunun günlüğünü (systemd journal ve `/var/log/fail2ban.log*`) sunucuda özetler ve kontrolcüde `<hardening_scan_dir>/<host>/sunucu-loglari.tsv` dosyasına yazar (0600; her okuma öncekinin yerine geçer). Sunucuya hiçbir şey yazılmaz. Kapsam `hardening_logs_days` (1-90, varsayılan 7).

UTF-8, sekmeyle ayrılmış, ilk satır başlık; başlık satırı şemanın kendisidir. Olaylar toplanmıştır: her satır aynı tür olayın sayısı ve ilk/son zamanıdır (epoch, saniye). Alan en çok 200 karakter, tür başına en çok 200 satır.

| `tur` | anlam | `ozne` | `kaynak` | `ayrinti` |
|---|---|---|---|---|
| `meta` | okuma bilgisi | `gun`, `okundu`, `eski` (günlükteki en eski kayıt), `kesildi` (1 = bir sınır aşıldı) | | değer |
| `giris` | başarılı SSH girişi | kullanıcı | IP | yöntem ve anahtar parmak izi |
| `red` | reddedilen SSH denemesi (adres başına) | denenen adlar (en çok 5; ada benzemeyen değer `?`) | IP | |
| `sudo` | sudo kullanımı | kullanıcı | | program yolu; `ansible` = Ansible/KeyLab adımları |
| `sudo_red` | reddedilen sudo | kullanıcı | | neden |
| `hesap` | kullanıcı/grup/parola değişikliği | değiştiren program | | ileti |
| `engel` | fail2ban engeli | jail | IP | `active` (son olay engelleme) ya da `ended` |
| `duvar` | ufw'nin düşürdüğü paketler (adres başına) | hedef portlar (en çok 5) | IP | |
| `hata` | `err` ve üstü günlük iletileri (benzerleri tek satır) | servis | | son ileti |
| `birim` | şu an başarısız systemd birimi | birim | | açıklama |

## Bilinen sınırlar

- sudo komutlarının **argümanları alınmaz** (parola içerebilir). Servis hata iletileri olduğu gibi kısaltılır; uygulamanın kendi iletisine yazdığı gizli bilgi burada da görünür.
- Dosyadaki değerler sunucudan gelir ve güvenilmezdir; gösteren uygulama kaçışlamalıdır.
- Uygulamaların kendi log dosyaları (nginx, Docker konteynerleri, Proxmox güvenlik duvarı) okunmaz.
