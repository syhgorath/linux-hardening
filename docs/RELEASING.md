# Sürüm paketi üretimi

Bu belge bakımcının makinesinde yapılacak adımları anlatır. **İmza için kullanılan özel anahtar repoda ve CI'da
bulunmaz**; yalnızca bakımcının makinesindedir.

## Adlandırma
- Paket: `linux-hardening-<sürüm>.tar.gz`
- İmza: `linux-hardening-<sürüm>.tar.gz.sig`
- Paket içindeki kök dizin: `linux-hardening-<sürüm>/`
- Git etiketi: `v<sürüm>` (etiketi bakımcı atar)

## Adımlar
1. **Sürümü yükselt:** `VERSION`, `component.yml` içindeki `version` ve `CHANGELOG.md`'ye yeni başlık
   (`## [x.y.z] - YYYY-AA-GG`). Üçü aynı olmalı.
   **`component.json`'u üret ve commit et:** `python3 -I scripts/make-component-json.py`. Bu dosya `component.yml`'den
   türetilir, git'te tutulur ve **imzalı pakete o girer** (sshpocket bildirimi YAML ayrıştırmadan `python3 -I` + stdlib
   `json` ile okur). Elle düzenlemeyin; `check-consistency.py` ve `release.sh` güncel değilse durur.
2. **Tutarlılığı denetle** (PyYAML'ın kurulu olduğu ortamda, örn. `.venv`):
   ```bash
   python3 -I scripts/check-consistency.py     # "OK: ..." görmelisin
   ```
   Bu betik VERSION/CHANGELOG/component.yml, profiller ↔ `hardening_supported_os` ↔ `docs/SUPPORT.md` ve `vars`
   tutarlılığını kontrol eder.
3. **Etiketle** (bakımcı): `git tag -a v<sürüm> -m "linux-hardening <sürüm>"` ve `git push origin v<sürüm>`.
   Etiket **açıklamalıdır (annotated) ama gpg ile imzalı değildir** (`-s` bu makinelerde gpg gerektirir ve kullanılmaz); paketin güvenliği etiketin değil,
   adım 4'teki **SSH imzasının** işidir (`sshpocket-component` ad alanı). `release.sh` yalnızca etiketin var olmasını ve HEAD'i göstermesini ister.
> **Ön koşul:** betik `scripts/check-consistency.py`'yi çalıştırır, bunun için PyYAML'lı bir Python gerekir. En kolayı:
> `python3.13 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.txt` (betik `.venv`'i kendiliğinden
> kullanır; `.venv/` git'te ignore'dadır). Başka bir Python için `LH_PYTHON=/yol/python3`.

4. **Paketi üret, imzala ve doğrula** (tek komut; etiketten üretir, `.gitattributes` `export-ignore` dosyaları pakete girmez):
   ```bash
   LH_SIGNING_KEY=~/.ssh/<ozel_anahtar> scripts/release.sh
   ```
   Betik şunları denetler ve **herhangi biri tutmazsa durur**: çalışma alanı temiz mi, etiket HEAD'i gösteriyor mu,
   `CHANGELOG.md` başlığı var mı, `scripts/check-consistency.py` OK mi, paket içindeki `VERSION` etiketle aynı mı,
   tek kök dizin (`linux-hardening-<sürüm>/`), geliştirme dosyaları pakette yok mu. Sonra `ssh-keygen -Y sign -n sshpocket-component`
   ile imzalar, **yayından önce** aynı principal/ad alanıyla kendisi doğrular ve doğrulayıcının kullanacağı
   `allowed_signers` satırını yazdırır. Çıktı: `dist/linux-hardening-<sürüm>.tar.gz` ve `.tar.gz.sig`.

   `LH_SIGNER_ID` (varsayılan `sshpocket-component`) allowed_signers satırındaki principal'dır; **doğrulayıcının
   `-I` değeriyle aynı olmalıdır**, yoksa doğrulama anahtar doğru olsa bile genel bir "Could not verify signature."
   ile başarısız olur.

   <details><summary>Elle (betiği kullanmadan)</summary>

   ```bash
   V=0.1.0
   git archive --format=tar.gz --prefix=linux-hardening-$V/ -o linux-hardening-$V.tar.gz v$V
   ssh-keygen -Y sign -f ~/.ssh/<ozel_anahtar> -n sshpocket-component linux-hardening-$V.tar.gz
   # allowed_signers satırı: sshpocket-component namespaces="sshpocket-component" ssh-ed25519 AAAA...
   ssh-keygen -Y verify -f allowed_signers -I sshpocket-component -n sshpocket-component \
     -s linux-hardening-$V.tar.gz.sig < linux-hardening-$V.tar.gz
   ```
   </details>
5. **Yerelde doğrulanır:** betik bunu zaten yapar (yukarıda).
6. (Betik kullanılmıyorsa) paket içeriğini `tar -tzf linux-hardening-<sürüm>.tar.gz | head` ile kontrol edin.
7. **Yayımla:** GitHub Release'e `.tar.gz` ve `.tar.gz.sig` dosyalarını ekle.

## sshpocket tarafında gerekenler (bu repoda YAPILMAZ)
İmza ad alanı bilerek **`sshpocket-component`**'tir; sshpocket çekirdeğinin `sshpocket-release` ad alanından ayrıdır
(bileşen anahtarı ele geçirilse çekirdek güncellemesi imzalanamasın). Bunun için sshpocket'te ayrı bir değişiklik gerekir:
bileşen imzalayıcıları için ayrı bir `allowed_signers` dosyası ve doğrulayıcının `-n sshpocket-component` ile
çağrılması. Bu repo yalnızca paketi ve imzayı üretir.

## Bağımlılıkları güncelleme
`requirements.in` değiştiğinde hash'li dosyayı yeniden üretin ve temiz bir ortamda deneyin:
```bash
pip-compile --generate-hashes --strip-extras -o requirements.txt requirements.in
python3.13 -m venv /tmp/denemevenv && /tmp/denemevenv/bin/pip install --require-hashes -r requirements.txt
```

## Tek komutla yayın (isteğe bağlı): `scripts/release-publish.sh`
Yukarıdaki adım 3-5'i (etiket, paket+imza, GitHub Release, yüklenen dosyaların özet doğrulaması) ve ardından **6) imzalı paket indeksi** adımını tek betikte toplar. `components.lock` sshpocket reposunda olduğundan ona **dokunmaz**;
SHA-256 ve imzalayıcı satırını yalnızca bilgi olarak yazdırır: normal sürümde `components.lock` güncellemesi GEREKMEZ, indeks halleder. Özel imza anahtarı yalnızca `LH_SIGNING_KEY` ile `release.sh`'e aktarılır.
İndeks adımı (Release ve özet doğrulaması geçtikten sonra) `syhgorath/sshpocket-index` deposundaki `scripts/index-publish.sh`'ı çağırır (`SSHPOCKET_INDEX_DIR`, varsayılan `~/Developer/sshpocket-index`): yerel commit üretir, **push sizdedir**. Baştaki y/N zaten yayın onayı olduğundan çağrıya `--yes` eklenir (indeksin ikinci onayı etkileşimsiz pencerede düşerdi).
İndeks imza anahtarı için `INDEX_SIGNING_KEY` (yoksa `PAKET_SIGNING_KEY`, yoksa `LH_SIGNING_KEY`) yolu aktarılır; betik anahtarı okumaz. İndeks betiği yoksa betik **etiketten önce** durur (indekssiz yayın için `--no-index`).
İndeks adımı hata verirse Release geçerli kalır, geri alınmaz; çıkış kodu ≠ 0 olur ve `index-publish.sh <id> <sürüm> <depo>` tek başına yeniden çalıştırılabilir.
```bash
LH_SIGNING_KEY=~/.ssh/<anahtar> scripts/release-publish.sh --dry-run   # ne yapacağını gösterir, HİÇBİR ŞEY yapmaz
LH_SIGNING_KEY=~/.ssh/<anahtar> scripts/release-publish.sh              # onay ister, sonra etiketler, imzalar, Release açar
```
Önce şunları denetler ve **herhangi biri tutmazsa durur** (etiket atılmadan ÖNCE): `main` dalında ve temiz mi, `HEAD` `origin/main` ile aynı mı, `CHANGELOG.md` başlığı var mı, Release zaten var mı,
etiket başka bir commit'i mi gösteriyor, tutarlılık betiği ve `component.json` güncel mi (PyYAML'lı Python: `LH_PYTHON` ya da `.venv`), `main` CI'ı bu commit için yeşil mi (`gh`).
Sonra etiketi atıp iter, `release.sh`'i çalıştırır, Release'i CHANGELOG'daki `[sürüm]` bölümüyle açar ve GitHub'ın verdiği özetleri yerel dosyalarla karşılaştırır (uyuşmazsa hata verir).

### GitArc düğmeleriyle
Depodaki `.gitarc.json`, GitArc'ın iki bölümünü bu depoya bağlar:

- **Test:** `scripts/local-test.sh` (`quick` ya da `full`). Elle de koşar. CI'ın yerini tutmaz.
- **Release > özel betik:** `scripts/release-gitarc.sh`. Önce "Deneme" açık koşun (varsayılan), sonra kapatıp yayımlayın. Passphrase macOS penceresinde bir kez sorulur. Sürüm, `VERSION` ile aynı yazılmalıdır; `VERSION` ve `CHANGELOG.md` önce sürüm PR'ıyla yükselir.

GitArc'ın **"Tag & GitHub Release"** eylemini bu depoda kullanmayın: imzalı dosyaları yüklemeden Release açar, paket indeksi de güncellenmez. GitArc koşuyu 120 saniyede keser; vakit azaldıysa betik etiket atmadan durur, o zaman terminaldeki komutu kullanın.
