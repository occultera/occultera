# Özellikler ve günlük işletim

Aşağıdakilerin hepsi `environments.yaml` içinde ortam bazında ayarlanır (bkz. [Yapılandırma](Configuration-TR)).
Gösterilen değerler varsayılandır; bir anahtarı yazmazsanız varsayılan geçerli olur.

**Yönetim → Hakkında** sayfası, bu özelliklerden hangisinin hangi ortamda açık olduğunu buraya bağlantılarla gösterir.

![Hakkında sayfası: ortamlara göre özellikler](images/about.png)

## Kural taslakları: onayla ve dağıt

Yapay zekâ gürültü ya da tespit boşluğu gördüğünde kural taslağı (`rule_draft`) önerir. `rule_deploy` açıksa
**Approve and deploy**, taslağı **ayrı** bir Wazuh API kullanıcısıyla tek bir kural dosyasına yazar. Ardından
manager yapılandırmasını doğrular ve manager'ı ya da cluster'ı yeniden başlatır. Yeniden başlatmadan sonra
logtest örnekleri tekrar oynatılır; bir örnek artık eşleşmiyorsa değişiklik geri alınır. `rule_deploy` kapalıyken
taslaklar yalnızca kopyala-yapıştır komutları gösterir; **Deploy** düğmesi pasif görünür ve bu bölüme bağlantı verir.

```yaml
rule_deploy:
  enabled: false
  username: ${PROD_DEPLOY_USER:-}     # salt okunur kullanıcı OLMAMALI — ortak hesapta açılışta uyarı verilir; boş ya da örnek parolayla uygulama açılmaz
  password: ${PROD_DEPLOY_PASSWORD:-}
  file: wdt_rules.xml                 # etc/rules altındaki dosya adı; başka hiçbir şey yazılmaz
  id_min: 100000                      # aralık dışındaki taslaklar reddedilir
  id_max: 119999
  restart_timeout: 180
  require_tests: false                # true: her taslak logtest örneği ister
  allow_inconclusive: false           # true: yeniden üretilemeyen örnekte de dağıt (uyarıyla)
```

Dağıtım kullanıcısının tam RBAC politikası
[docs/rule-deployment.md](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md)
belgesindedir. Her dağıtım ve geri alma denetim kaydına yazılır; `notify.on_rule_deploy: true` ise bildirim de
gider. **Verify**, dağıtılan kuralın canlı alarmlarda gerçekten tetiklendiğini sonradan kontrol eder.

### Wazuh 5.x: özel kurallara istisna (1.1)

**Kurallar → İstisna ekle**: kural bulgularının ortak alanları, filtrenin 14 günde neyi düşüreceği, canlı kurala
`filter_<ad>` ekleyen bir `rule_exception` önerisi, gerçek olaylarla logtest, detector kontrolü, geri alma ve
**Doğrula**. Aynı sayfa draft, test, custom ve paket dosyalarınız arasındaki sapmayı da gösterir.
[Kural yaşam döngüsü](Rule-Lifecycle-TR)

## Ne olurdu? (taslağı geçmişe karşı denemek)

Her kural taslağında **Ne olurdu? (14 gün)** düğmesi vardır. Taslağı, üst kurallarının (`if_sid`) son 14 gündeki
gerçek alarmları üzerinde dener ve dağıtmadan önce şunları gösterir:

- kaç alarmı devralacağını (toplam, günlük, üst kuralın alarmlarına oranı) ve yeni seviyeyi,
- bunlardan kaçının yüksek seviyede olduğunu, önce → sonra — gerçek bir alarmın seviyesi düşecekse burada görünür,
- başlıca ajanları, kaynak IP'leri ve log kaynaklarını, eşleşen örnekleri ve **eşleşmeyecek** üst kural alarmlarını.

`<match>` / `<regex>` (OS_Match, OS_Regex ya da `type="pcre2"`), `<field>`, `<srcip>`, `<user>`, `<url>`,
`<location>`, `<decoded_as>` gibi koşullar en fazla 2.000 alarmlık rastgele bir örneklem üzerinde değerlendirilir
(daha azsa birebir). CDB listeleri, zaman pencereleri ve frekans kuralları *değerlendirilmedi* olarak listelenir;
sayılar o zaman üst sınırdır. Yapay zekâ da bir taslak önermeden önce aynı kontrolü (`simulate_rule`, MCP'den de
erişilebilir) çalıştırır ve sayıları öneriye yazar.

## MITRE ATT&CK görünümü

*0.11'den beri.* Ortam menüsündeki **ATT&CK**, son 1, 7, 14 ya da 30 günün alarmlarını kuralların `<mitre>`
bloklarındaki taktik ve tekniklere göre gruplar (`rule.mitre.id`, `rule.mitre.tactic`, `rule.mitre.technique`).
Yapay zekâ kullanılmaz. Isı renkli bir taktik × teknik matrisi, önceki döneme göre değişimi, 30 gün içinde ilk kez
görülen teknikleri, kaybolan teknikleri ve hiç alarmı olmayan taktikleri gösterir — sonuncusu ölçülmüş bir kapsam
değil, bir tespit boşluğu ipucudur. Pano aynı 14 taktiği bir şerit olarak gösterir.

Rapor bulguları, kurallarının teknik kimliklerini (ve kanıt desteklediğinde modelin kendi eşlemesini)
attack.mitre.org bağlantıları olarak taşır. Ayrıntı: [Kullanıcı rehberi](User-Guide-TR).

## Tespit testi

*1.4'ten beri.* **Analiz → Saldırı teknikleri → Tespit testi**, "bu saldırı olsa Wazuh haber verir miydi?" sorusunu cevaplar.
Linux ve Windows için, her biri benzersiz işaretli sekiz zararsız komut gösterir; sızma testi bulgusu gibi kendi denemenizi
de alır. Komutu siz çalıştırırsınız, Occultera işareti alarmlarda arar. Sonuç *yakalandı*, *kayıtlı, seviyesi düşük* ya da
*alarm yok* olur; Wazuh 4.x'te boşluğun sebebi de görünür (kural yok ya da log gelmiyor). Boşluklar **Bugün** sayfasına
düşer. → [Kullanıcı rehberi](User-Guide-TR#tespit-testi)

## Açıklıklar

*1.4'ten beri, DefectDojo ile.* **Analiz → Açıklıklar**, DefectDojo'ya yazan bütün tarayıcıların açık bulgularını listeler.
Artık kurulu olmayan Windows sürümüne ait kayıtlar sayılmaz (1.4.1). → [DefectDojo](DefectDojo-TR)

## Bağlantılar

*1.4'ten beri.* **Yönetim → Bağlantılar**: ne geliyor, ne gidiyor, her bağlantı çalışıyor mu?
→ [Kullanıcı rehberi](User-Guide-TR#bağlantılar)

## Yedek model

*1.4'ten beri.* `llm.fallback` ikinci bir model tanımlar. İlki hata verince turu o sürdürür, rapor da bunu yazar.
→ [Sağlayıcılar](https://github.com/occultera/occultera/blob/main/docs/providers.tr.md)

## Küme durumu

Prometheus kaynağı olan her ortam için bir sayfa, son 24 saati önceki altı günün günlük ortalamasıyla gösterir:
iş yükü başına dışarı aktarım, girişte 401/403/404/5xx ve arkasındaki rotalar, Kubernetes API'de secret okumaları,
DNS, CPU sapmaları, yeniden başlatmalar, sertifikalar ve düşük izleme hedefleri — ayrıca kümenin kendi
Prometheus'unun ateşlediği alarmlar ve **AI ile yorumla** düğmesi. Birden çok küme için seçici gelir. Nöbet olağan
dışı dışarı aktarımı ve yeni küme alarmlarını bildirebilir. → [Küme durumu](Cluster-Pulse-TR)

## Gürültülü kurallar

**Analiz → Gürültülü kurallar** sayfası (yapay zekâsız) "hacim nereden geliyor?" sorusunu cevaplar:

- son 1 / 7 / 14 / 30 günün en çok alarm üreten kuralları: günlük alarm, tüm alarmlar ve yüksek seviyeli
  alarmlar içindeki payı, önceki döneme göre değişim, baskın ajan ve log kaynağı;
- 28 günlük günlük grafik: tüm alarmlar ve yüksek seviyeli alarmlar — yüksek seviye temizleniyor mu?
- seviye düşürme **adayları**: yüksek seviyede ve yüksek seviyeli alarmların ≥%5'i ya da günde ≥100.

Bir kural için **Yapay zekâdan taslak iste** bir istek bırakır: sonraki koşu rutin kısmı bulur, 3–5 seviyeli bir
çocuk kural yazar, `simulate_rule` ile ölçer ve önerir. **İskelet taslak** hemen düzenlenebilir bir çocuk kural
oluşturur (`rule_deploy` aralığındaki ilk boş numara); daraltıp *Ne olurdu?* ile deneyin.

## Terfi paketi (promotion)

Dağıtılmış bir taslak uygulamanın kendi dosyasında yaşar. **Terfi paketi** onu sizin yapılandırma yönetiminize
taşır. Taslak için şunları üretir:

- kaynak bilgisiyle kural bloğu,
- isteğe bağlı bir alarm kataloğu bölümü,
- bir betik: kural dosyasını yedekler, `wazuh-analysisd -t` çalıştırır, dağıtımı yapar (`kubectl apply -k` ya
  da host'ta yeniden başlatma) ve taslak hâlâ `rule_deploy.file` üzerinden dağıtılmışsa çalışmayı reddeder.

```yaml
promote:
  mode: host                     # host | kubernetes
  repo_dir: ""                   # kubernetes: operatör makinesindeki depo kökü
  rules_file: /var/ossec/etc/rules/local_rules.xml   # kubernetes: repo_dir'e göreli
  catalog_file: ""               # isteğe bağlı markdown katalog
  kubeconfig: ""
  namespace: wazuh
  master_pod: wazuh-manager-master-0
  kustomize_dir: ""              # ör. k8s/wazuh
  manager_label: app=wazuh-manager
```

Paketi görmek yalnızca `read`, taslağı "terfi edildi" diye işaretlemek ise `deploy` yetkisi ister.

## Olay kayıtları, Zammad ve Jira

Herhangi bir bulgudaki **Incident draft** ile yapay zekâ ISO 27001 A.5.24–A.5.28 tarzında bir olay kaydı
doldurur. Kesin saat, ajan ve sayılar için salt okunur araçları kullanır; doğrulayamadığı her şeyi "…" olarak
bırakır. Kayıt bulguyla birlikte saklanır; dahili Zammad bileti ya da Jira kaydı olarak açılabilir.

```yaml
incident:
  id_prefix: INC-
  template_file: null            # kendi markdown şablonunuz; yer tutucular {id} {title} {by}
  zammad: {url: "", token: "", group: Users, customer: "", verify_tls: true}
  jira: {url: "", email: "", token: "", project: "", issue_type: Task, verify_tls: true}
```

## Açık zafiyetleri DefectDojo'ya gönderme

Bir ortamın açık zafiyetlerini Wazuh 4.x ve 5.x'te DefectDojo'ya gönderir: ajan, CVE ve paket başına bir bulgu.
Düzelenler orada kapanır. `python -m app.dojo --env <id>` kuru çalıştırmadır; `--send` ya da günlük `time` gönderir.
Liste eksikse, boşsa ya da öncekinden çok kısaysa hiçbir şey göndermeden durur.
Adım adım kurulum: [DefectDojo](DefectDojo-TR).

```yaml
defectdojo:
  enabled: false
  url: ""
  token: ""
  product_type: ""               # DefectDojo'da önceden var olmalı
  product: ""                    # varsayılan: "Wazuh - <ortam adı>"
  engagement: Wazuh vulnerabilities
  min_severity: High             # Critical | High | Medium | Low
  time: ""                       # HH:MM, günde bir kez; boş = yalnız komutla
  max_drop_percent: 30
```

DefectDojo gerçek sunucu adlarını alır; `privacy.mode` bu gönderimi değil, yapay zekâya gideni maskeler.

## Ek kaynaklar: Prometheus, Loki, Kubernetes

Yapay zekâ, Wazuh'un tek başına açıklayamadığı şeyleri açıklayabilir: pod yeniden başlatmaları, OOM, node baskısı
ve alarm anındaki servis logları gibi.

```yaml
sources:
  prometheus: {url: "", username: "", password: "", bearer_token: "", verify_tls: true, ca_file: null, timeout: 30}
  loki:       {url: "", org_id: ""}          # prometheus ile aynı anahtarlar; org_id = X-Scope-OrgID
  kubernetes:
    enabled: false
    in_cluster: true            # rbac-readonly bileşeni (ya da Helm rbac.create) gerekir
    namespaces: []              # izin listesi; boş = tümü
    pod_logs: true              # k8s_logs aracı
```

Secret ve configmap asla okunmaz. NetworkPolicy'de çıkış izni vermeyi unutmayın. Bkz.
[docs/sources.md](https://github.com/occultera/occultera/blob/main/docs/sources.md).

### Tek Wazuh arkasında birden çok küme

Bir Wazuh birden çok Kubernetes ya da OpenShift kümesini izliyorsa her ek kümeye bir ad verin.
[Küme durumu](Cluster-Pulse-TR) sayfasına bir seçici gelir, nöbetin dışarı aktarım tetikleyicisi her kümeye bakar
(olay anahtarı `egress:<küme>:<namespace>/<iş yükü>`) ve yapay zekânın `prom_query` / `prom_range` araçları bir
`cluster` parametresi alır (adları `list_environments` verir).

```yaml
sources:
  prometheus: {name: main, url: "http://prometheus.monitoring:9090"}
  prometheus_extra:
    - name: ocp-prod                # a-z, 0-9, -; benzersiz
      url: https://thanos-querier-openshift-monitoring.apps.ocp-prod.example.com
      bearer_token: ${OCP_PROD_THANOS_TOKEN}
      ca_file: /app/config/ocp-prod-ingress-ca.pem   # ya da denerken verify_tls: false
```

**OpenShift.** Thanos Querier route'u, `cluster-monitoring-view` cluster rolüne sahip bir service account'un
bearer token'ını ister. Her kümede:

```sh
oc create serviceaccount occultera-reader -n openshift-monitoring
oc adm policy add-cluster-role-to-user cluster-monitoring-view -z occultera-reader -n openshift-monitoring
oc apply -n openshift-monitoring -f - <<'YAML'
apiVersion: v1
kind: Secret
metadata:
  name: occultera-reader-token
  annotations: {kubernetes.io/service-account.name: occultera-reader}
type: kubernetes.io/service-account-token
YAML
oc -n openshift-monitoring get secret occultera-reader-token -o jsonpath='{.data.token}' | base64 -d
```

OpenShift router yanıtları yalnız sınıf olarak sayar; bu yüzden Küme durumu sayfası orada 401/403 yerine 4xx gösterir.
`openshift-*` namespace'leri iş yükü panellerinde varsayılan olarak dışarıda kalır.

## Yapay zekâsız sağlık kontrolleri

- **Canlılık (liveness).** LLM kullanmadan birkaç dakikada bir çalışan kontrol. Yeni bir sorunda bildirim
  gönderir (alarm gelmiyor, indexer red ya da erişilemiyor, disk ≥ %90, daemon durmuş, API erişilemiyor, cluster
  durmuş), sorun sürdükçe hatırlatır ve düzelince haber verir. Kesintiler denetim raporunda görünür.
  ```yaml
  liveness: {enabled: true, interval_minutes: 10, silence_minutes: null, repeat_hours: 2, notify_recovery: true}
  ```
- **Anomaliler** (`anomaly: true`). Sıçramalar, 14 günlük günlük ortalamanın çok üstüne çıkan kural × ajan
  sayılarıdır. Yeni eşleşmeler, 14 gündür hiç tetiklenmediği bir ajanda tetiklenen kurallardır.
- **Kapsama.** Wazuh API ile ajanları `inventory` / `inventory_file` (satır başına bir ad) listesiyle karşılaştırır;
  sürüm farkını ve uzun süredir pasif ajanları raporlar.
- **Mail kanalı doygunluğu** (`mail: {alert_level: 7, max_per_hour: 12}`, ayarlanmazsa kapalı). Alarm mail
  kanalının dolduğu saatleri ve hiç mail atılmamış olabilecek alarmları gösterir.
- **Zafiyet SLA'sı** (`vuln_sla: {critical: 15, high: 30, medium: 90, low: 0}` gün; 0 = izlenmez). Bayrak üretir
  ve denetim raporunu besler.
- **Loglarda kişisel veri**: bkz. [Gizlilik (KVKK / GDPR)](Privacy-TR).
- **Bekleyen kararlar.** Hafta içi `notify.pending_time` (varsayılan 09:30) sonrasında her ortam için bir mesaj,
  `notify.pending_days` (varsayılan 7) günden uzun süredir karar bekleyen önerileri yaşı ve kaç koşuda görüldüğüyle
  listeler. Teams kartında önerileri ve en eski üç kaydı doğrudan açan düğmeler vardır. Öneriler sayfası 7 günü
  geçen kayıtları işaretler. Kapatmak için `notify.on_pending: false` (`NOTIFY_ON_PENDING=false`).

Diğer ortam anahtarları:

| Anahtar | Varsayılan |
|---|---|
| `disk_warn_percent` | `75` |
| `indexer_health` | heap %85/%95, GB heap başına 20 shard, disk kritik %90, yavaş arama 1000 ms (1000 aramadan sonra; 0 = kapalı) |
| `required_daemons` | beş temel daemon |
| `max_silence_minutes` | `60` |
| `watch_rules` / `watch_groups` | — |
| `language` | — |
| `run_retention_days` | `0` (sonsuza kadar sakla; bilgi tabanı hiç silinmez) |

## Nöbet: yapay zekâsız acil uyarılar

Varsayılan olarak kapalıdır; **Ayarlar → Nöbet** bölümünden açılır. Yerel kurallar alarmları birkaç dakikada
bir denetler — kritik seviyede alarm, izlenen kural ya da grup, Active Response, aynı kaynaktan başarısız
denemelerden sonra başarılı giriş, ani artış, veri göndermeyi kesen ajanlar — ve hemen "kural tabanlı uyarı —
yapay zekâ incelemedi" diye bildirir. Model çağrılmaz. Sıradaki planlı **AI turu** (günde bir ya da iki kez,
saatler Ayarlar'dan) tüm olayları tek istekte alır; olay başına hüküm ve eşik önerisi döner. Öneri, yönetici
kabul edene kadar hiçbir şeyi değiştirmez. Kanallar tanımlı olanlar arasından seçilir; sessiz saatlerde kritik
olaylar dışındakiler bekletilir. Ayrıntı: [Nöbet](Watch-TR).

## Ayarlar, maskeleme profili, yedekleme

`/e/<ortam>/settings` (yalnızca yönetici) yeniden kurulum gerektirmeyen ayarları tutar: nöbet, AI turu
saatleri, maskeleme profili (kendi `x_…` algılayıcılarınız, istisnalar, önizleme, YAML içe/dışa aktarım; sır
algılayıcıları kapatılamaz) ve yedekleme. **Yedekleme**, bilgi tabanı, raporlar, nöbet olayları ve ayarların
şifreli arşivini indirir, isterseniz S3'e de gönderir; içe aktarımda önce önizleme gösterir. **Depolama
güvenliği**, bir indeks silme politikasının uygulamanın kendi indekslerini silip silmeyeceğini gösterir ve
bir indeks kaybolduğunda kritik bayrak kaldırır. Ayrıntı: [Yedekleme](Backup-TR).

## Gürültü paketi

**Bilgi tabanı → Gürültü paketi**, rutin olarak gürültülü olan standart Wazuh 4.x kurallarını listeler (SSH
denemeleri, web tarayıcıları, sudo, PAM oturumları, paket kurulumları, netstat, yoğun FIM yolları, rootcheck,
Windows oturumları ve uygulama hataları, zafiyet algılayıcı hacmi). Her birinde neden gürültülü olduğu, hangi
durumda yeniden bakmaya değeceği ve ortamınızda son 7 günde kaç kez tetiklendiği yazar. Sizde olağan olanları
işaretleyin: bilgi tabanına **öneri** olarak eklenir ve orada onaylanana kadar hiçbir şeyi değiştirmez. Paket
uygulamayla gelir (`app/noisepack`); dışarı hiçbir şey gönderilmez. Wazuh 5 için 5.0 genel kullanıma çıktıktan sonra
gelecek.

## Etki

**Analiz → Occultera'nın katkısı**, Occultera'nın bir ortam için 7, 30 ya da 90 günde yaptıklarını yalnız ölçülmüş sayılarla gösterir;
tahmin ve yapay zekâ yoktur: yapay zekâ turlarının incelediği alarmlar ve önceki döneme göre alarm hacmi; canlılık
denetiminin fark ettiği SIEM kesintileri; bir kişi gerektiren bulgular, kaçının karara bağlandığı ve rapordan karara
ortanca süre; acil nöbet olayları, kaçının bildirildiği ve alarmdan mesaja ortanca dakika; bilinen gürültü kayıtları
ve ölçülen etkileriyle kural değişiklikleri (değişiklikten önce ve sonra günlük seviye N+ alarm); bilgi tabanının
kazandıkları. Kararlar 0.19.0'dan itibaren zamanlanır.

## Aylık denetim raporu

`/e/<ortam>/audit` LLM kullanmadan deterministik bir rapor üretir: hacim, koşular, bulgular ve kararlar, kural
değişiklikleri, canlılık kesintileri, kapsama ve zafiyet SLA'sı. Rapor Markdown (`/api/e/<ortam>/audit.md`),
PDF (`audit.pdf`) ve MCP (`audit_report`, `month: YYYY-MM`) olarak alınabilir.

### ISO 27001 Annex A kanıtı *(0.18)*

Rapor, bir SIEM incelemesinin gerçekten kanıt ürettiği on kontrol için (A.5.9, A.5.25–A.5.28, A.8.8, A.8.9, A.8.15,
A.8.16, A.8.32) bir **Annex A kanıtı** tablosuyla biter: *kanıt var*, *boşluk*, *veri yok* ya da *kapsam dışı*, her
birinin arkasındaki sayıyla ("30 günde 19 tamamlanmış tur, en az 24 bekleniyordu"). Model yok, puan yok —
destekleyici izleme kanıtıdır, uygunluk beyanı değildir. Raporun SHA-256 parmak izi basılır ve denetim kaydına
(`audit.generated`) yazılır. Ortam başına:

```yaml
compliance:
  max_outage_minutes: 60      # A.8.15
  min_run_ratio: 0.8          # A.8.16: gün başına tamamlanmış tur
  exclude: {A.5.9: "Envanter CMDB'de tutuluyor (SoA)"}
  isms_refs: {A.8.16: "ISMS-23 §4", A.5.25: "ISMS-18"}
```

## Bilgi tabanı içe / dışa aktarma

- Arayüz: bilgi sayfası → **İçe / dışa aktar**. Şablonu indirin (**TXT**, **Excel CSV** ya da YAML), Not Defteri
  ya da Excel ile doldurun, yükleyin, önizleyin ve içe aktarın. TXT'de her kayıt bir bloktur:
  ```text
  [gürültü] 31101 web tarayıcı gürültüsü, günde ~6.000
  kurallar: 31101, 100211
  Neden normal olduğu ve neyin anormal sayılacağı.
  ---
  [karar] Jenkins'in internete kapatılması önerilmesin
  Kabul edilmiş risk; bulgular telafi edici kontrollere göre değerlendirilsin.
  ```
  Türler: `bağlam`, `gürültü`, `karar`, `açık`, `istek`, `ders` (İngilizce adlar da geçer). CSV sütunları:
  `kind;title;body;rule_ids`. Dışa aktarma YAML'dır (`?kind=&status=`).
- Komut satırı:
  ```sh
  python -m app.kb import seed.yaml -e prod --dry-run      # sonra --dry-run olmadan; --update üzerine yazar
  python -m app.kb export -e prod --kind decision --status active > kararlar.yaml
  ```
- `seed_file` yalnızca bir kez içe aktarılır (bir işaret belgesi ikinci kez aktarılmasını engeller).

## Değerlendirme (eval): model ve prompt karşılaştırma

```sh
python -m app.eval cases.yaml --model deepseek-v4-pro --repeat 2 --out eval.json
kubectl exec -i deploy/occultera -- python -m app.eval - < cases.yaml
```

Eval geçmiş pencereleri yeniden oynatır; `expect` vakalarına göre yakalama oranını (recall), `forbid` vakalarına
göre gürültüyü puanlar. Hiçbir şey yazılmaz. Çalışan bir örnek `config/eval/demo.yaml` dosyasındadır. Bkz.
[docs/eval.md](https://github.com/occultera/occultera/blob/main/docs/eval.md).

## Sorgu koruması

Yapay zekânın ya da bir MCP istemcisinin tetiklediği her sorgu sınırlıdır:

| Sınır | Varsayılan |
|---|---|
| `max_range_hours` | 336 |
| `max_buckets` | 200 |
| `max_terms_size` | 50 |
| `max_size` | 25 |
| `min_interval` | `1m` |
| `max_concurrent` | 8 |

Alanlar yerleşik bir izin listesine göre denetlenir. Kendi decoder'larınızın alanlarını `query.extra_fields` ile
ekleyin, örneğin `data.remote_addr` ya da `data.objectRef.namespace`.

---

[English](Features) · [Türkçe](Features-TR)

## Haftalık özet ve ölçülen etki *(yayımlanmadı)*

```yaml
notify:
  on_weekly: true
  weekly_day: mon        # mon … sun
  weekly_time: "09:00"   # app.timezone
```

Tanımlı kanallara haftada bir mesaj: önceki haftaya göre alarm ve 7+ seviye alarm sayısı, sağlık durumuna göre AI
turları, bulgular (gerçek olay, incelenecek, tespit boşluğu), karar bekleyen öneriler ve son 60 günde dağıtılan ya da
kalıcılaştırılan her kural taslağı **ölçülen etkisiyle**: kural ailesinin 7+ seviye alarmlarının değişiklikten önceki
ve sonraki günlük sayısı. Etki bilgi tabanındaki taslak kartında da görünür. Deterministiktir: model çağrılmaz.
