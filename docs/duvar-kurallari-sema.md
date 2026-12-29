# Güvenlik duvarı kuralları: `duvar.tsv` şeması ve `firewall_change`

`firewall_status` ve `firewall_change` eylemleri sonunda ufw kurallarını kontrolcüde `<hardening_scan_dir>/<host>/duvar.tsv` dosyasına yazar (0600; her okuma öncekinin yerine geçer).

UTF-8, sekmeyle ayrılmış, ilk satır başlık: `tur id eylem yon kaynak hedef port proto aciklama isaret metin`. Kullanılmayan alan boştur.

| `tur` | Anlamı |
|---|---|
| `meta` | `id` = ad, `eylem` = değer: `okundu` (epoch), `kurulu`, `acik`, `kesildi` (0/1; 400 kural sınırı), `gelen`, `giden` (varsayılan ilke: `deny`, `allow`, `reject`). `ssh`: değer = SSH portu, `kaynak` = bağlanan adres |
| `kural` | Bir ufw kuralı, ufw'nin gösterdiği sırayla. `eylem`: `allow`, `deny`, `reject`, `limit`; `yon`: `in`, `out`; adresler `any` ya da CIDR; `port`: `any`, `443`, `8000:8010`, `80,443`; `proto`: `any`, `tcp`, `udp` |
| `dinleyen` | Dinlenen port: `kaynak` = dinlediği adres, `port`, `proto`, `aciklama` = program adı |

`isaret` (virgüllü): `korumali` = silinirse bu bağlantının SSH erişimi kesilir ya da kural port knocking'e aittir; `ayar` = değişkenlerden gelir, silinse bile sonraki `apply` geri ekler; `ozel` = arayüz, yönlendirme, uygulama profili ya da kaynak portu içerir: silinebilir, düzenlenemez.

## Kural değiştirme

| Değişken | Değer |
|---|---|
| `hardening_ufw_rule_add` | `allow\|deny\|reject\|limit in\|out from <adres\|any> to <adres\|any> port <port\|baş:son\|any> proto <tcp\|udp\|any>` |
| `hardening_ufw_rule_comment` | eklenecek kuralın açıklaması; en çok 60 karakter, tırnaksız |
| `hardening_ufw_rule_delete` | silinecek kuralın `id` alanı; `hardening_ufw_rule_add` ile birlikte verilirse kural değiştirilir |

Sıra: denetim (hiçbir şey yazılmaz) → geri alma sayacı → yazma → yeni SSH bağlantısı → sayacın kapatılması. Bağlanan adresin SSH erişimini kesecek değişiklik denetimde reddedilir. Yeni bağlantı açılamazsa önceki kurallar geri yüklenir.
Engelleme kuralları listenin başına, izinler sonuna eklenir (ufw'de ilk eşleşen kural geçerlidir).

## Bilinen sınırlar

- Değerler sunucudan gelir ve güvenilmezdir; gösteren uygulama kaçışlamalıdır.
- Yalnız ufw kuralları görünür. Docker'ın yayımladığı portlar ufw'den geçmez; elle yazılmış iptables/nftables kuralları ve `/etc/ufw/before.rules` listede yoktur.
- NAT, port yönlendirme ve VPN yönetilmez. Proxmox hostunda ufw çalışmaz.
- İki adımlı giriş açıkken yeni bağlantı kendiliğinden denenemez: sayaç çalışmaya devam eder, değişiklik yeni bir girişle onaylanmazsa geri alınır.
