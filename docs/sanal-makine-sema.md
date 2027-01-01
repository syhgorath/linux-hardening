# Sanal makine: `sanal-makineler.tsv` şeması ve `vm_create`, `vm_finish`

Yalnız `proxmox-host` platformunda. `vm_status`, `vm_create` ve `vm_finish` eylemleri sonunda sunucudaki VM'leri kontrolcüde `<hardening_scan_dir>/<host>/sanal-makineler.tsv` dosyasına yazar (0600; her okuma öncekinin yerine geçer).

UTF-8, sekmeyle ayrılmış, ilk satır başlık: `tur ad deger ek durum asama metin`. Kullanılmayan alan boştur.

| `tur` | Anlamı |
|---|---|
| `meta` | `ad` = ad, `deger` = değer: `okundu` (epoch), `kvm` (0/1), `kume` (0/1), `cekirdek`, `bellek` (GB), `sonraki` (boş ilk VM numarası) |
| `depo` | VM diski tutabilen etkin depo: `deger` = boş GB, `ek` = toplam GB |
| `iso` | Ubuntu Server (amd64) ISO'su: `ad` = birim adı |
| `ag` | ağ köprüsü |
| `vm` | `deger` = numara, `ek` = kullanıcı, `durum` = `running`/`stopped`, `metin` = IPv4 adresi. `asama`: `yabanci` (KeyLab açmadı), `kuruluyor`, `tamamla` (kurulum ISO'ları takılı, `vm_finish` bekliyor), `hazir` |
| `anahtar` | `ad` = VM numarası, `deger` = VM'e konan SSH anahtarının `SHA256:` parmak izi |
| `parmakizi` | `ad` = VM numarası, `deger` = SSH sunucu anahtarının `SHA256:` parmak izi (ed25519) |
| `kontrol` | `ad` = VM numarası, `deger` = `bolumler`, `ssh_parola`, `servisler`; `ek` = `tamam`, `sorun`, `okunamadi`; `metin` = ayrıntı |

## Açma (`vm_create`)

`hardening_vm_spec`, boşlukla ayrılmış `alan=değer` çiftleridir; hepsi gereklidir:

`no ad kullanici tur cekirdek bellek disk depo iso ag root var log audit vartmp home swap`

`bellek`, `disk` ve bölümler GB'dir. `/boot/efi` (1 GB) ve `/boot` (2 GB) sabittir, kalan yer LVM'de boş durur (en az 1 GB). `tur` (`docker`, `sunucu`) yalnız kayıt içindir; Docker kurulmaz, sertleştirme kendiliğinden başlamaz. `hardening_vm_key` yalnız tür ve gövdeden oluşur.

1. İstek denetlenir; hiçbir şey yazılmaz.
2. Parola terminalde sorulur (iki kez). Sunucuda yalnız `openssl passwd -6` özeti kullanılır.
3. Özetle birlikte küçük bir ayar ISO'su (`keylab-ayar-<no>.iso`, 0600) Ubuntu ISO'sunun deposuna yazılır; resmi Ubuntu ISO'su değişmez.
4. VM `keylab-vm` etiketiyle açılır ve başlar. Kurulum programı Proxmox konsolunda bir kez `yes` bekler, bitince VM kapanır.

## Tamamlama (`vm_finish`)

VM açılır, konuk aracısının yanıtı ve kurulan bölümler görülür, ancak ondan sonra ISO'lar çıkarılır ve ayar ISO'su silinir. Yanıt gelmezse ISO'lar yerinde kalır: kurulum yeniden denenebilir.

## Reddedilenler

- `keylab-vm` etiketi olmayan VM'e dokunulmaz. Hiçbir VM silinmez; istenmeyen VM Proxmox ekranından silinir.
- Dolu VM numarası, var olan VM adı, var olan ayar ISO'su, küme (çok sunuculu Proxmox), kapalı KVM, yetersiz disk, bellek ya da çekirdek.

## Bilinen sınırlar

- Yalnız Ubuntu Server amd64, UEFI, tek disk, DHCP.
- Ayar ISO'su `vm_finish` koşana kadar depoda durur ve parola özetini içerir (yalnız root okur).
- Değerler sunucudan ve VM'in içinden gelir, güvenilmezdir; gösteren uygulama kaçışlamalıdır.
- Gerçek bir Proxmox'ta henüz denenmedi: testler sahte Proxmox komutlarıyla koşar.
