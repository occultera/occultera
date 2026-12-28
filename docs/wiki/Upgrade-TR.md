# Yükseltme ve geri dönüş

**Kimin için:** operatörler. Aşağıdaki adımlar **önerilen işletim prosedürüdür**. Uygulamanın yerleşik bir
yükseltme ya da sürüm düşürme komutu yoktur: yükseltme, aynı yapılandırma ve aynı veriyle yeni bir imajdır.

## Yükseltme neye dokunur

| | Nerede durur | Yükseltmeyle değişir mi? |
|---|---|---|
| Uygulama | konteyner imajı | evet: yükseltme budur |
| Yapılandırma | `.env`, `config/environments.yaml` ya da Helm değerleri | yalnız sürüm notları bir anahtarın değiştiğini söylüyorsa |
| Raporlar, bilgi tabanı, nöbet olayları, ayarlar | Wazuh Indexer'ınızdaki `<storage_prefix>-*` indeksleri | geçiş adımı yok; yeni sürüm yeni bir indeks ekleyebilir |
| Denetim izi | `audit` birimi ya da log gönderiminiz | hayır |

Durum Indexer'da olduğu için konteyneri değiştirmek hiçbir şey kaybettirmez. Yükseltmedeki risk, değişen bir
varsayılan ya da yeni bir gerekliliktir; bu yüzden önce sürüm notları okunur.

## Yükseltmeden önce

1. Kendi sürümünüzden hedef sürüme kadar
   [CHANGELOG.md](https://github.com/occultera/occultera/blob/main/CHANGELOG.md) dosyasını ve
   aşağıdaki sürüm notlarını okuyun.
2. Çalışan sürümü (**Hakkında** sayfası) ve kullanılan imaj etiketini ya da digest'ini not edin.
3. Yedek alın: **Ayarlar → Yedekleme** bölümünden oluşturup indirin ve parolayı bulabileceğiniz bir yerde
   saklayın. Yeni sürüm eskisinin okuyamadığı bir şey yazarsa geri dönüş yolunuz bu yedektir. Bkz.
   [Yedekleme](Backup-TR).
4. Süren bir koşu olmadığından emin olun.

## Yükseltme

Sürümleri sabitleyin. `:latest` ile ne çalıştırdığınızı söyleyemez, ona geri dönemezsiniz.

```sh
# Docker Compose: docker-compose.yml içinde imaj etiketini ayarlayın, sonra
docker compose pull
docker compose up -d
docker compose exec occultera python -m app.check
```

```sh
# Helm
helm upgrade occultera occultera/occultera \
  --namespace occultera --version <chart sürümü> -f my-values.yaml
```

Kustomize'da overlay'inizdeki uzak base'in `?ref=` değerini ve imaj etiketini değiştirip `kubectl apply -k .`
çalıştırın.

## Yükseltmeden sonra

- Konteyner logu ortamları ve zamanlamayı gösterir, yeni bir güvenlik uyarısı yoktur.
- `python -m app.check` geçer.
- **Ayarlar → Depolama güvenliği** sorunsuzdur.
- Bir koşu başlatın ve raporu açın.
- Eski raporlar ve bilgi tabanı yerinde durur.

## Geri dönüş

Önceki imaj etiketini ya da digest'ini önceki yapılandırmayla kurun:

```sh
# Helm
helm -n occultera history occultera
helm -n occultera rollback occultera <revizyon>
```

Compose'da önceki etiketi yazıp `docker compose up -d` çalıştırın.

**Geri dönüşün sınırları.** Proje sürüm düşürmeyi test etmez. Yeni sürümün yazdığı belgeler indekslerde kalır
ve eski sürüm bilmediği alanları yok sayabilir. Yalnız yeni sürümde bulunan ayarlar geri dönüşten sonra
etkisizdir. Eski sürüm yeni veriyle düzgün çalışmazsa yükseltmeden önce aldığınız yedeği içe aktarın.

## Sürüm notları

### 1.4.4 (1.4.3'ten)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (`?ref=v1.4.4`, Helm chart 0.16.4).
- Güncelleme denetimi açılıştan hemen sonra ve yönetici giriş yaptığında da çalışır; başarısız denetim 15 dakika sonra
  yeniden denenir ve Hakkında sayfasında görünür.

### 1.4.3 (1.4.2'den)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (`?ref=v1.4.3`, Helm chart 0.16.3).
- **Wazuh 5.x:** nöbet, daha önce kaçırdığı başarısız denemelerden sonra girişi ve parola saldırılarını artık bildirir.
  İnternete açık bir sunucunuz varsa yeni mesajlar bekleyin. Yüksek önemdeki zafiyetler artık tek tek bildirilmez.
- Denetim raporundaki SCA satırı `wazuh-states-*` okuma yetkisi ister (belgelenen 5.x rolünde vardır).

### 1.4.2 (1.4.1'den)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (`?ref=v1.4.2`, Helm chart 0.16.2).
- Yöneticiler için yeni: Hakkında sayfasında **Güncelleme var mı?** düğmesi. Demo artık bütün entegrasyonları gösterir.

### 1.4.1 (1.4.0'dan)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (`?ref=v1.4.1`, Helm chart 0.16.1).
- Zafiyet sayıları düşebilir: artık kurulu olmayan bir Windows sürümüne ait kayıtlar sayılmıyor. Sonraki DefectDojo
  gönderimi onları orada da kapatır.

### 1.4.0 (1.3.0'dan)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (Kustomize `newTag` / `?ref=v1.4.0`, Helm chart 0.16.0).
- Yeni sayfa **Yönetim → Bağlantılar**: ne geliyor, ne gidiyor, her bağlantının durumu
  ([Kullanıcı rehberi](User-Guide-TR#bağlantılar)).
- İsteğe bağlı: `llm.fallback`, kesintiler için ikinci model ([Yapılandırma](Configuration-TR)). Yeni: **Tespit testi**
  ([Kullanıcı rehberi](User-Guide-TR#tespit-testi)).
- DefectDojo ayarlıysa **Analiz → Açıklıklar** oradaki açık bulguları gösterir. İsteğe bağlı: bağlantılar için
  `defectdojo.ui_url`.
- **Bugün** artık bekleyen bütün işleri tek sayfada gösterir; *İş listesi* sekmesi kalktı. Denetim raporu **Raporlar**
  altında.
- Analiz sekmelerinin adları değişti: Genel bakış → Alarm özeti, ATT&CK → Saldırı teknikleri, Gürültü haritası →
  Gürültülü kurallar, Küme nabzı → Küme durumu, Etki → Occultera'nın katkısı. Adresler aynı.

### 1.3.0 (1.2.0'dan)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (Kustomize `newTag` / `?ref=v1.3.0`, Helm chart 0.15.0).
- **Yeni, varsayılan açık:** günde bir kez yeni sürüm denetimi; yöneticiler sürüm notlarıyla birlikte görür
  ([Telemetri](Telemetry-TR)). `UPDATE_CHECK=off` kapatır, `TELEMETRY=off` da kapatır.
- Yavaşlayan indexer ya da yanlış model adresi artık günlük turu bitirmiyor. Hiç kaydedilemeyen turdan haberdar olmak
  için `notify.on_run_error: true` (`NOTIFY_ON_RUN_ERROR=true`) ayarlayın.

### 1.2.0 (1.1.0'dan)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (Kustomize `newTag` / `?ref=v1.2.0`, Helm chart 0.14.0).
- **Yeni, varsayılan kapalı:** açık zafiyetleri DefectDojo'ya gönderme
  ([docs/defectdojo.md](https://github.com/occultera/occultera/blob/main/docs/defectdojo.md)). Önce kuru çalıştırma:
  `python -m app.dojo --env <id>`. NetworkPolicy açıksa pod'dan DefectDojo'ya çıkış izni verin.

### 1.1.0 (1.0.x'ten)

- **Yapılandırma değişikliği yok.** İmajı değiştirin (Kustomize `newTag` / `?ref=v1.1.0`, Helm chart 0.13.0).
- **Kural dağıtımı açık Wazuh 5.x ortamları:** 5.0.0 GA'da dağıtım rolüne `cluster:admin/wazuh/securityanalytics/*`
  gerekiyor. Bir kez `python -m app.setup deploy-user --env <id>` çalıştırın (indexer admin
  `OCCULTERA_INDEXER_ADMIN_USER` / `OCCULTERA_INDEXER_ADMIN_PASSWORD` ortam değişkenlerinde) ya da yetkiyi elle
  ekleyin; bağlantı testi eksik olanı adıyla söyler.
- **Yeni:** özel 5.x kurallarına istisna ve **Kurallar** sayfası. İsteğe bağlı `rule_deploy.package_dir` (Sigma
  paketleriniz, salt okunur bağlanmış) dosyalarla karşılaştırmayı ekler.

### 1.0.2 (0.21.x, 1.0.0 ya da 1.0.1'den)

- **Wazuh 4.x ortamları için yapılandırma değişikliği yok.** İmajı değiştirin (Kustomize `newTag` / `?ref=v1.0.2`,
  Helm chart 0.12.2). 1.0.0 ya da 1.0.1 yerine 1.0.2 kullanın: bir MCP token'ının sunucu açıldıktan sonraki ilk
  kullanımının kaydedilmemesini düzeltir ve üst bardaki "Wazuh 5.x" etiketini geri getirir.
- **Wazuh 5.x artık önizleme değil.** Mevcut 5.x ortamları olduğu gibi çalışır. Yeni ortam: `wazuh_version: auto` ile
  bir kayıt ([kurulum](https://github.com/occultera/occultera/blob/main/docs/wazuh5-setup.md)).
- **5.x'te kendi decoder ve kurallarınız:** içerik paketleri (`python -m app.wazuh.v5.package`). Wazuh 5.0.0 GA custom
  alanı için detector oluşturmuyor; `promote … test --live` (1.0.1'den beri) bunu yapıyor. Özel kuralları 1.0.0 ile
  ya da elle terfi ettiyseniz bir kez `python -m app.wazuh.v5.package detectors <paket>` çalıştırın.
- **Sigma taslakları:** sayısal alanda `|re` kullanan taslak artık dağıtımdan önce reddediliyor; sabitlenmiş
  regexp'ler için uyarı veriliyor. Canlıdaki taslaklara dokunulmuyor.

### 0.21.1

- **Açılış sayfası artık Bugün**; eski genel bakış **Analiz → Genel bakış** altında (`/overview`). `/?env=…&period=…`
  yer imleri açılmaya devam eder (Bugün dönemi kullanmaz); `/overview?…` bağlantıları dönemi korur.
- Sol menünün yerini iki satırlı üst çubuk aldı. Yapılandırma gerekmez: imajı değiştirin (Kustomize `newTag` /
  `?ref=v0.21.1`, Helm chart 0.11.0). Tema seçimi (açık / koyu / sistem) tarayıcı başına saklanır.

### 0.20.0

- **İndexer rolünü kontrol edin.** Raporlar 403 ile kaydedilemiyorsa Occultera'nın indexer rolüne
  `indices:data/write/bulk` cluster yetkisini ekleyin ([yetkiler](https://github.com/occultera/occultera/blob/main/docs/permissions.md)).
- Bunun dışında yapılandırma değişikliği gerekmez: imajı değiştirin (Kustomize `newTag` / `?ref=v0.21.1`, Helm chart 0.10.0).
  İndexer sağlık eşikleri artık ortam bazında `indexer_health` altında ayarlanabilir; varsayılanlar 0.19 davranışını korur.

### 0.19.0

- **Indexer rolü:** bağlantı testi "Sonuç indeksleri yazılabilir" adımını başarısız (403) gösteriyorsa Occultera'nın
  indexer rolüne küme yetkisi `indices:data/write/bulk` ekleyin — `docs/permissions.md`'nin önceki sürümlerindeki rolde
  bu yoktu. Wazuh 5.x'te rolün ayrıca `wazuh-findings-v5-*`, `wazuh-events-v5-*`, `wazuh-states-*` ve `.ds-wazuh-*`
  üzerinde okuma yetkisi olmalı (güncel rehbere bakın).
- **Wazuh 4.x için yapılandırma değişikliği gerekmez.** İmajı değiştirin (Kustomize `newTag` / `?ref=v0.21.1`,
  Helm chart 0.9.0). 4.x eskisi gibi çalışır; altın rapor değişmedi.
- **Wazuh 5.x test modunda (önizleme).** `wazuh_version: auto` (varsayılan) 5.x'i ortam bazında algılar; `5`
  sabitler. Wazuh 5.0.0-rc2'ye karşı test edildi — test sistemlerinde kullanın; Wazuh 5.0 genel kullanıma çıkınca
  yeniden doğrulanır. 5.x'te kural dağıtımı Content Manager rolü olan bir **indexer** kullanıcısı ister
  ([kural dağıtımı](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md)).
- **Alan politikası** (ayarlar → kişisel veri maskeleme) yeni ve varsayılan olarak **kapalı**.
- **Kişisel MCP token'ları varsayılan olarak açık:** `MCP_TOKEN` yokken `/mcp` artık `404` yerine `401` döner ve
  giriş yapan her kullanıcı **MCP erişimi** sayfasından token oluşturabilir. MCP'yi eskisi gibi kapalı tutmak için
  `MCP_USER_TOKENS=false` yapın. Arayüzü bir SSO proxy koruyorsa `POST /mcp`'yi ondan geçirin (bkz. [MCP](MCP-TR)).
- **Demo:** `WDT_DEMO=true` artık iki kaynakla açılır (Wazuh 4.x ve 5.0); `WDT_PUBLIC_DEMO=full` herkese açık
  demonun her ziyaretçisini admin yapar (`true` salt okunur kalır).

### 0.18.1

- **Yapılandırma değişikliği gerekmez.** İmajı değiştirin (Kustomize `newTag` / `?ref=v0.18.1`, Helm chart 0.8.3).
- **Telemetri kurulum kimliği artık kalıcı:** `PRIVACY_SALT` ve `APP_SECRET` tanımlı değilse kimlik süreç başına
  üretilen salt'tan türetilmiyor; rastgele bir kimlik settings indeksinde saklanıyor. Her kurulum yeniden başlatma
  başına değil, bir kez sayılır. `TELEMETRY_ID` hâlâ önceliklidir.
- **Indexer kesintisi liveness kontrolünde artık hataya yol açmıyor;** kesintiyi probe raporlar, indexer dönünce
  durum yeniden okunur.

### 0.18.0

- **Yapılandırma değişikliği gerekmez.** İmajı değiştirin (Kustomize `newTag` / `?ref=v0.18.0`, Helm chart 0.8.2).
- **Hata bildirimi ve kullanım verisi varsayılan olarak açık** (yalnız yapısal veri — bkz. [Telemetri](Telemetry-TR)).
  Politikanız gerektiriyorsa yükseltmeden önce `TELEMETRY=off` (ya da `errors`) yapın; `telemetry.occultera.dev`'e
  HTTPS çıkışı isteğe bağlıdır — kapalıysa yalnız hiçbir şey gönderilmez.
- **Yeni, isteğe bağlı:** `LLM_PROVIDER=none` ve AI turunun MCP istemcisinde ya da başka asistanda yapılması
  ([MCP](MCP-TR#api-anahtarı-olmadan-ai-turu)); Annex A tablosu için `compliance:` ([Özellikler](Features-TR)).
- **MCP:** `start_review`, `submit_review` ve `daily_review` komutu yeni; `propose_knowledge` gibi yazma işlemidir,
  denetim kaydına geçer.

### 0.17.0

- **Container ve Compose servisinin adı artık `occultera`** (önce `triage`). Compose: eski `triage` servisinin
  kaldırılması için bir kez `docker compose up -d --remove-orphans` çalıştırın. Kubernetes + Kustomize: `kubectl apply -k`
  container'ı değiştirir. `kubectl set image` kullanıyorsanız manifest uygulanana kadar container adı hâlâ `triage`dır.
- **Yapılandırma değişikliği gerekmez.** Aynı indeksler, aynı değişkenler, aynı raporlar; imajı değiştirin
  (Kustomize `newTag` / `?ref=v0.17.0`, Helm chart 0.8.1). Sürüm, Wazuh 5.x desteğinin iç hazırlığıdır; Wazuh 4.x'te
  davranış 0.16.0 ile birebir aynıdır.

### 0.16.0

- **Yapılandırma değişikliği gerekmiyor.** İndeksler ve değişkenler aynı; yalnız imajı değiştirin (Kustomize
  `newTag` / `?ref=v0.16.0`, Helm chart 0.8.0).
- **İmaj sabitlenmiş, hash'li bağımlılıklarla kurulur** (`requirements.lock`). Bizim imajın üstüne `pip install`
  yapan özel imajlar çalışmaya devam eder; `requirements.txt` değiştiren bir fork kilidi `tools/update-lock.sh` ile
  yeniden üretmelidir.
- **Ters proxy arkasında** `X-Forwarded-For` güvenilmeyen bir eşten gelirse bağlantı testi *Reverse proxy* satırını
  başarısız gösterir. `FORWARDED_ALLOW_IPS` (ingress controller pod CIDR'ı) ya da `TRUSTED_PROXIES` verin; SSO
  modunda `PROXY_SECRET` de. Verilene kadar tüm kullanıcılar tek bir hız sınırını paylaşır.
- **İsteğe bağlı:** sohbet kanalları için `notify.mask`, adlandırılmış MCP istemcileri için `MCP_TOKENS`, haftalık
  özet için `notify.on_weekly`, `APP_LANGUAGE=fr`.

### 0.15.0

- **Kustomize: kaynakların adı artık `occultera`** (Deployment, Service, ServiceAccount, ClusterRole
  `occultera-readonly`, etiketler) ve örnek overlay `occultera` namespace'ini kullanıyor. Overlay'inizde
  üreteçlerin adını `occultera-config`, `occultera-env`, `occultera-secret` yapın; kendi kaynaklarınızı yeni adlara
  yönlendirin (ingress arka ucu `occultera`, oauth2-proxy upstream `http://occultera:8080`, NetworkPolicy
  seçicileri `app.kubernetes.io/name: occultera`). Yeni namespace'e de geçmek için `namespace: occultera` yazın,
  uygulayın, kontrol edin, sonra eskisini silin:
  ```sh
  kubectl apply -k .
  kubectl -n occultera rollout status deploy/occultera
  kubectl -n occultera exec deploy/occultera -- python -m app.check
  kubectl delete namespace wazuh-daily-triage
  ```
  Hiçbir şey kaybolmaz: durum Wazuh Indexer'daki `daily-triage-*` indekslerinde. Eski namespace'te kalırsanız
  bunun yerine eski Deployment ve Service'i silin
  (`kubectl -n wazuh-daily-triage delete deploy/wazuh-daily-triage svc/wazuh-daily-triage`).
- Docker Compose: konteynerin adı artık `occultera` (`docker compose up -d` değiştirir).
- Helm: değişiklik yok.

### 0.14.0

- Küme alarmları: küme nabzında panel ve **AI ile yorumla**, günlük raporda `cluster_alerts`, `prom_alerts` nöbet
  tetikleyicisi (açılana kadar kapalı) ve aracı. Var olan Prometheus kaynaklarının dışında ayar gerekmez. Bkz.
  [Küme nabzı](Cluster-Pulse-TR#ateşlenen-alarmlar).

### 0.13.0

- `sources.prometheus_extra` ile **ortam başına birden çok küme** (ad zorunlu). Tek Prometheus'lu ortamlarda hiçbir
  şey değişmez. Bkz. [Özellikler](Features-TR#tek-wazuh-arkasında-birden-çok-küme).
- `openshift-*` namespace'leri dışarı aktarım panellerinde ve tetikleyicide varsayılan olarak dışarıda kalır.

### 0.12.3

- Düzeltme: Prometheus'a ulaşılamadığında küme nabzı sayfası artık HTTP 500 vermiyor. Yapılacak bir şey yok.

### 0.12.2

- **Yeni nöbet tetikleyicisi: olağan dışı dışarı aktarım** (olası veri sızıntısı). Varsayılan olarak kapalı;
  Prometheus kaynağı gerekir. Ayarlar → Nöbet bölümünden açılana kadar hiçbir şey değişmez. Bkz.
  [Nöbet](Watch-TR#olağan-dışı-dışarı-aktarım).
- **Yeni sayfa: küme nabzı** (Prometheus). Dışarı aktarım, girişte 401/403/5xx, secret okumaları, DNS, CPU
  sapmaları, yeniden başlatmalar, sertifikalar ve düşük izleme hedefleri. Yalnız `sources.prometheus` tanımlı
  ortamlarda görünür. Bkz. [Küme nabzı](Cluster-Pulse-TR).
- Hakkında sayfası: ad ve logonun hikâyesini anlatan kısa bir satır.

### 0.12.1

- **Ani artış** yalnız seviye 7 ve üstü alarmları sayar, tarama gruplarını dışarıda bırakır, 7 günlük ortalamayla
  karşılaştırır ve artışı yapan kuralları adıyla verir. Tekrarlayan bir patlama bildirim göndermez. Varsayılan en
  az değer artık 50; eski sürümden kayıtlı 500, 50'ye çekilir. Bkz. [Nöbet](Watch-TR#ani-artış-neden-böyle-çalışıyor).

### 0.12.0

- **Projenin adı artık Occultera.** Başka hiçbir şey değişmedi: yeni ayar yok, veri taşıma yok.
- **Yeni imaj adresi:** `ghcr.io/occultera/occultera:0.12.0`. Yükseltirken `image:` (Compose), `images.newName`
  (Kustomize) ya da `image.repository` (Helm değerleri) satırını değiştirin. Eski etiketler
  `ghcr.io/dururustem68/wazuh-daily-triage` adresinde kalır.
- **Kustomize uzak tabanları:** `https://github.com/occultera/occultera//deploy/kubernetes/base?ref=v0.12.0`. Eski
  adres yönlendirilmeye devam eder.
- **Helm:** chart'ın adı artık `occultera` (chart 0.4.0), adresi `https://occultera.github.io/occultera`
  (`helm repo add occultera …`, `helm install occultera occultera/occultera`). Kaynak adları release adını izler.
  Eski `wazuh-daily-triage` chart'ıyla kurulmuş bir release yenisine yükseltilmez: yeni chart'ı yeni bir release
  olarak kurun, sonra eskisini kaldırın.
- **Yedek arşivleri** artık `occultera-<ortam>-<zaman>.occbak` adında ve yeni bir biçim işaretiyle yazılıyor;
  0.11.x'in yazdığı arşivler içe aktarılamaz. Varsayılan S3 anahtar öneki `occultera`. Yükseltmeden sonra yeni
  bir yedek alın.
- **Maskeleme profili dışa aktarımı** `format: occultera-mask-profile` taşıyor.
- **Bildirim başlıkları** artık `[Occultera]` ile başlıyor. Eski konuya göre süzen e-posta kurallarını güncelleyin.
- Yapılandırmanızda `title: Wazuh Daily Triage` varsa değiştirin ya da satırı silin, yeni ad görünsün.

### 0.11.1

- **Uzun işlemler arka planda çalışır.** Kural dağıtma ve kaldırma, bağlantı testi, olay kaydı taslakları ve
  *Ne yapardı?* bir iş ile `202` yanıtı verir; sayfa `GET /api/e/<env>/jobs/<id>` adresini yoklar ve dağıtım
  adımlarını canlı gösterir. Hiçbir vekil zaman aşımı (oauth2-proxy'nin 30 sn'si) bunları artık kesemez. Bu
  rotaları çağırıp sonucu yanıtta bekleyen betikler `?wait=true` ekler.
- **Durum tutan kurallar doğru logtest edilir.** Frekans / `if_matched_*` kuralları logtest adımında her seferinde
  başarısız olup geri alınıyordu (tek olay yalnız üst kurala ulaşır). Örnekler artık tek logtest oturumunda tekrar
  oynatılır.
- **Yarıda kalan dağıtımlar görünür.** Dağıtım ortasında yeniden başlatma, *Uygulanıyor*'da takılı kayıt yerine
  *Yarıda kaldı — yöneticiyi kontrol edin* bırakır.
- **Kubernetes:** `terminationGracePeriodSeconds: 420` (temel manifest ve chart değeri); böylece süren bir dağıtım
  rollout sırasında bitebilir; `JOB_DRAIN_SECONDS` (varsayılan 400) uygulamanın bekleme süresidir.

### 0.11.0

- **SSO rolleri (SSO vekili arkasında işlem gerekir).** 0.11 öncesinde her SSO kullanıcısı yöneticiydi. Artık rol,
  vekilin grup başlığından gelir: `SSO_ADMIN_GROUPS` (isteğe bağlı olarak `SSO_VIEWER_GROUPS`) ayarlayın ve vekilin
  grupları iletmesini sağlayın (`X-authentik-groups`, `X-Auth-Request-Groups`). Bunlar olmadan her SSO kullanıcısı
  salt okunur görüntüleyicidir. Geçiş için `SSO_DEFAULT_ROLE=admin` eski davranışı korur; açılışta uyarı verilir.
  Ayrıntı: [SSO proxy kimlik doğrulama](SSO-Proxy-Auth-TR).
- **Yeni arayüz.** Kenar çubuğu menüsü, grafikli pano ve ATT&CK sayfası. Yapılandırma gerekmez; yer imleri
  çalışmaya devam eder. Pano `?env=` ve `?period=24h|7d|30d` parametrelerini alır.
- **Bulgularda ATT&CK etiketleri.** Yeni koşular bulgulara `mitre` ve `mitre_tactics` yazar; eski raporlar etiketsiz
  görünür.
- Pano açıldığında ortam başına iki toplama sorgusu daha (bir dakika önbellekli). Indexer rolüne yeni yetki
  gerekmez.

### 0.10.1

- **Kişisel veri maskeleme varsayılan olarak açık.** `privacy:` bloğu olmayan kurulum artık maskeler. Önceki
  davranışı korumak için açıkça `privacy.mode: off` yazın.
- Docker Compose: denetim izi `audit` adlı birimdedir (önceden `./logs`). Saklamak istiyorsanız mevcut
  `./logs/audit.jsonl` dosyasını birime taşıyın.
- Demonun kendi `.env.demo` dosyası var; `.env.example` artık `WDT_DEMO` ayarlamaz.

### 0.10.0

- İlk açılışta iki yeni indeks oluşturulur: `<önek>-events` ve `<önek>-settings`. `<önek>-*` desenli bir
  Indexer rolü bunları kapsar; `-runs` ve `-knowledge` adlarını tek tek sayan bir rol kapsamaz.
- **Ayarlar**'dan nöbet açılana kadar davranış değişmez.
- SSO modu (`AUTH_DISABLED=true`): kullanıcı başlığı taşımayan istekler `401` alır. Proxy, `USER_HEADER`
  başlıklarından birini iletmelidir.
- Helm: `networkPolicy.enabled` artık `true`; `networkPolicy.ingressNamespace` değerini ayarlayın.
- Eksik depolama indeksi artık sessizce yeniden oluşturulmaz; bkz. [Yedekleme](Backup-TR).
- İlk yedeği alın; hatırlatma yükseltmeden itibaren sayar.

### 0.9.2

- Tarayıcının kökeni uygulamanın gördüğü sunucu adı değilse düğmeler `403` "cross-origin request refused"
  döner: `WDT_TRUSTED_ORIGINS` ayarlayın.
- Üretim modunda, denetim izi yazılamadığı sürece durum değiştiren istekler `503` döner.

Daha eski sürümler: değişiklik günlüğü.

Ayrıca: [Yedekleme](Backup-TR) · [Uyumluluk](Compatibility-TR) · [Sorun giderme](Troubleshooting-TR)

*0.11.1 için geçerlidir · gözden geçirme: 2026-11-12*

---

[English](Upgrade) · [Türkçe](Upgrade-TR)
