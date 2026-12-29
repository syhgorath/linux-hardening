# `fail2ban.tsv` şeması

`fail2ban_status`, `fail2ban_apply` ve `fail2ban_unban` eylemleri sonunda fail2ban'ın o anki durumunu kontrolcüde `<hardening_scan_dir>/<host>/fail2ban.tsv` dosyasına yazar (0600; her okuma öncekinin yerine geçer).

UTF-8, sekmeyle ayrılmış, ilk satır başlık: `tur ad deger s1 s2 s3`. Zamanlar epoch (saniye).

| `tur` | `ad` | `deger` | `s1` | `s2` | `s3` |
|---|---|---|---|---|---|
| `meta` | `okundu` | | okuma zamanı | | |
| `meta` | `kurulu`, `calisiyor`, `kesildi` | | 0 ya da 1 (`kesildi`: 500 adres sınırı aşıldı) | | |
| `meta` | `kaldirilan` (yalnız `fail2ban_unban`) | adres | kaldırılan engel sayısı; 0 = zaten engelli değildi | | |
| `jail` | jail adı | engelli adres sayısı | maxretry | findtime (sn) | bantime (sn; negatif = süresiz) |
| `engel` | jail adı | adres | başlangıç | bitiş; 0 = süresiz | |
| `servis` | `nginx`, `apache`, `postfix`, `dovecot`, `tekrar` | | 1 = bu sunucuda korunabilir | | |

## Bilinen sınırlar

- Değerler sunucudan gelir ve güvenilmezdir; gösteren uygulama kaçışlamalıdır.
- Kademeli düzeyde `bantime` ilk engelin süresidir; gerçek bitiş `engel` satırındadır.
- WireGuard başarısız denemeyi günlüğe yazmaz, bu yüzden fail2ban ile korunamaz. OpenVPN için fail2ban hazır süzgeç getirmez.
