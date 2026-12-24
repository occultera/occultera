# Wazuh 5

**Kimin için:** Wazuh kullanan ve 5.x'e geçmeyi planlayan herkes. **Durum:** **Occultera 1.0'dan beri destekleniyor**;
sürüm adayları üzerinde geliştirildikten sonra, 4.x öncülüyle yan yana çalışan bir Kubernetes kurulumunda Wazuh
**5.0.0 GA**'ya karşı doğrulandı (Aralık 2026). Wazuh 4.x tam olarak desteklenmeye devam ediyor; 4.x ve 5.x ortamları
aynı kurulumda yan yana çalışır.

> Kurulum: [`docs/wazuh5-setup.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-setup.md). Kendi
> decoder ve kurallarınız: [`docs/wazuh5-content-packages.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-content-packages.md).
> Teknik ayrıntılar ve GA kontrolünün bulguları:
> [`docs/wazuh5-schema.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-schema.md).

## Wazuh 5.0'da neler değişiyor

| | Wazuh 4.x | Wazuh 5.0 | Occultera için anlamı |
|---|---|---|---|
| Alarmlar | `wazuh-alerts-4.x-*` | olaylar `wazuh-events-v5-*`, tespitler `wazuh-findings-v5-*`, durum `wazuh-states-*` | toplama, nöbet ve MCP araçları yeni indeksleri okur |
| Alan adları | `rule.level`, `rule.description`, `agent.name`, `data.srcip` | Wazuh Common Schema: `wazuh.rule.level`, `wazuh.rule.title`, `wazuh.agent.name`, `source.ip` | her sorgu bir alan eşlemesinden geçer |
| Önem | sayı, 0–16 | informational, low, medium, high, critical | eşikler ve grafikler kategori kullanır |
| Algılama | Manager'da XML kurallar | Indexer'da Security Analytics dedektörlerinin çalıştırdığı Sigma tarzı kurallar | kural taslakları Sigma tarzı YAML'dır, indexer Content Manager üzerinden dağıtılır |
| Özel XML kurallar | var | otomatik taşınmıyor | aşağıdaki geçiş aracına bakın |
| Kural testi | `wazuh-logtest`, API `/logtest` | indexer Content Manager (`/_plugins/_content_manager/logtest`) | iki sürümde de iki yönlü logtest: Occultera kural canlıya çıkmadan gerçek olayları oynatır |
| Kural kimliği | sayı (5710) | UUID (özel kurallarda alan başına bir Security Analytics kimliği) | Gürültülü kurallar sayfası ve bilgi tabanı kural kimliği ve başlığıyla eşleşir |
| Manager yolları | `/var/ossec`, `ossec.conf` | `/var/wazuh-manager`, `wazuh-manager.conf` | promotion betikleri |
| Indexer | OpenSearch 2.x | OpenSearch 3.x | sorgular ikisinde de test edilir |

## Durum (29 Kasım 2026)

| Parça | Durum | Nerede |
|---|---|---|
| Occultera ile Wazuh arasında şema katmanı (4.x sorguları değişmedi, altın rapor) | ✅ yayında | 0.18.0 |
| Tek sorgu dili: AI ve MCP istemcileri 4.x alan adlarını kullanır, sürüme göre çevrilir | ✅ yayında | 0.18.0 |
| Kural geçiş aracı, 4.x XML → Sigma (önizleme, alan adları 5.0 sürüm adaylarından) | 🚧 önizleme | 0.18.0 |
| 5.x şeması: findings / events / states, kategorik önem, kural UUID'leri; ortam bazında `wazuh_version: auto` | 🧪 test modu | 0.19.0 |
| 5.x'te araç sonuçlarının 4.x adlarına çevrilmesi; 5.x araştırma alanlarının sorgulanabilmesi | 🧪 test modu | 0.19.0 |
| Ayarlanabilir önem bantları | 🧪 test modu | 0.19.0 |
| 5.x'te Sigma tarzı kural taslakları ve tek tıkla dağıtım (draft → test → logtest → canlı) | 🧪 test modu | 0.19.0 |
| Maskelenmiş 5.0 lab verisiyle 4.x / 5.x test matrisi | ✅ | 0.19.0 |
| 4.x ve 5.0 kaynağı yan yana olan demo, tek tıkla kural dağıtımı dahil (`WDT_DEMO=true`) | ✅ | 0.19.0 |
| **Wazuh 5.x tam desteği** | ⬜ **Occultera 1.0**, Wazuh 5.0 genel kullanıma çıktıktan sonra | |

## Nasıl çalışır

1. **Ortam başına sürüm.** `wazuh_version: auto` (varsayılan) her ortamın 4.x mi 5.x mi olduğunu açılışta ve
   bağlantı testinde algılar; `4` ya da `5` sabitler. Bir 4.x ve bir 5.x ortamı yan yana çalışır.
2. **AI için tek dil.** Raporlar, nöbet, pano ve MCP araçları iki sürümde de 4.x alan adlarını gösterir. 5.x'te AI,
   4.x karşılığı olmayan alanları da sorgulayabilir (`process.command_line`, `event.action`, `user.effective.name`
   …). 5.x'te log metni tam metin indekslenmediği için arama bir alan belirtir.
3. **Önem eşlemesi.** Wazuh, 4.x seviyeleri ile 5.x önem kategorileri arasında bir eşleme yayımlamıyor.
   Occultera'nın varsayılanı, ortam bazında `severity_bands` ile ayarlanabilir; bir bulgu bandının üst değerini
   taşır:

   | 4.x seviyesi | 5.x önem |
   |---|---|
   | 0–3 | informational |
   | 4–6 | low |
   | 7–9 | medium |
   | 10–12 | high |
   | 13–16 | critical |

4. **5.x'te kural taslakları.** AI, gerçek olayları seçen test sorgularıyla Sigma tarzı YAML kurallar önerir.
   "Onayla ve dağıt", kuralı Content Manager'ın draft alanında oluşturur, test alanına alır, olayları logtest ile
   oynatır (eşleşmeli / eşleşmemeli), custom (canlı) alanına alır ve dedektörünü başlatır; her adımdan sonra
   indekslerde doğrulanır, hata olursa geri alınır. Standart Wazuh kuralları buradan değiştirilemez (5.0'da kural başına ayar yok):
   gürültülü bir standart kural için AI bilinen gürültü (onaylanınca raporların ve nöbetin dikkate aldığı bir
   baseline kaydı) ve Wazuh'ta yapılması gereken değişiklik için bir istek önerir. Bkz. [Kural dağıtımı](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md).
5. **5.x'te olmayanlar:** XML kuralların what-if oynatması ve 4.x logtest / kural sorgulama araçları (sunucu API'si
   bunları artık sunmuyor).

## Wazuh bir alanı değiştirirse

Occultera, okuduğu 5.x alanlarının listesini 5.0.0-rc2'deki hâliyle saklar ve indexer'ınızı buna göre denetler.
Sonraki bir Wazuh sürümü bir alanın adını değiştirir ya da onu kaldırırsa, bağlantı testi bunu **Wazuh 5 alanları**
adımında gösterir; günlük rapor da raporların sessizce boşalması yerine alanı ve muhtemel yeni adını söyleyen bir
sağlık bayrağı kaldırır (örneğin `wazuh.rule.title → wazuh.rule.name?`). Böyle bir durumda Occultera'yı güncelleyin;
düzeltme bir alan eşlemesi değişikliğidir.

## Özel 4.x kuralları için geçiş aracı

Occultera içinden ya da uygulamanın geri kalanı olmadan tek başına kullanılabilir.

| Girdi | Çıktı |
|---|---|
| `local_rules.xml` ve diğer özel kural dosyaları | temiz çevrilen kurallar için Sigma kuralları |
| özel decoder'lar, CDB listeleri | kural başına gerekçesiyle "insan gerekiyor" listesi |
| isteğe bağlı: örnek olaylar | kural başına eşleşme kontrolü: aynı olaylarda 4.x kuralı ve Sigma kuralı |
| nöbet kurallarınız | 4.x alan adları Wazuh Common Schema'ya eşlenmiş aynı kurallar |

Otomatik çevrilenler: alan eşleşmeleri, `match` / `regex`, gruplar, seviye → önem, MITRE ATT&CK.
İncelemeye ayrılanlar: `if_sid` / `if_matched_sid` zincirleri, `if_group` / `if_level` (5.x kuralları kural grubu ya da
seviyesi taşımayan olaylar üzerinde çalışır), `frequency` / `timeframe`, CDB listeleri,
`overwrite="yes"` kuralları, regex lehçe farkları. Özel decoder'lar ilk sürümde çevrilmez, raporlanır.

### Önizlemeyi deneyin (0.18)

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w ghcr.io/occultera/occultera:1.4.0 \
  python -m app.migrate /w/local_rules.xml --events /w/alerts.jsonl --out /w/migrate-out --json
```

`migrate-out/` içine çevrilebilen her kural için bir Sigma dosyası (`wazuh-<id>.yml`; `frequency` taşıyan kurallarda
ayrıca Sigma *correlation* taslağı), kural başına durum, inceleme gerekçeleri ve eşleşme kontrolünü içeren
`report.md` ve alan eşlemesi yazılır. `--events` satır başına bir JSON olarak 4.x alarm dokümanı alır — örneğin
`wazuh-alerts-4.x-*`'ten bir günlük dışa aktarım; her olay hem 4.x kuralından hem Sigma kuralından geçer, rapor nerede
uyuştuklarını gösterir. Üst kuralı (`if_sid`) aynı dosyada olan kurallarda üst kuralın koşulları içe alınır; stok üst
kural incelemeye listelenir. Alan adları 5.0 sürüm adaylarına göredir, GA'da yeniden kontrol edilir.

## Özel kurallar: istisna ve sapma (1.1)

Standart 5.x kuralları salt okunurdur; sizin özel kurallarınız değil. **Kurallar** sayfası her özel kuralı tüm
kimlikleriyle (bulguların taşıdığı Security Analytics id'si — space başına bir tane; Content Manager id'si; Sigma
id'si; integration; paket dosyası), draft / test / custom içeriğiyle ve filtreleriyle listeler. **İstisna ekle**
gürültülü bir rutini canlı kurala `filter_<ad>` olarak ekler; neyi düşüreceğini gösterir, gerçek olaylarla logtest
yapar, detector'ı kontrol eder, hata olursa geri alır ([Kural yaşam döngüsü](Rule-Lifecycle-TR)). Standart bir kural
için yapay zekâ baseline, onun yerine geçen sessiz bir kopya (`replaces`; asıl kuralı detector'da siz kapatırsınız)
ya da elle uygulanacak bir olay filtresi önerir.

## Şimdi ne yapabilirsiniz

- Üretimde Wazuh 4.x'te kalın; 5.0 yerinde bir yükseltme değil, bir geçiş. 5.x desteği, Wazuh 5.0 genel
  kullanıma çıkana kadar önizlemedir.
- Özel kurallarınızı `local_rules.xml` ya da kendi ID aralığınızla ayrı dosyalarda tutun; geçiş aracı onları böyle
  bulur.
- Bir 5.0 test sisteminiz var ve önizlemeyi denemek isterseniz hello@occultera.dev adresine yazın.
- [Sürümleri](https://github.com/occultera/occultera/releases) ve
  [CHANGELOG](https://github.com/occultera/occultera/blob/main/CHANGELOG.md)'u takip edin.

Ayrıca: [Uyumluluk](Compatibility-TR) · [Yükseltme](Upgrade-TR) · [English](Wazuh-5)
