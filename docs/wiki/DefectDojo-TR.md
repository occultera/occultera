# Açık zafiyetleri DefectDojo'ya gönderme

**Kimler için:** Düzeltmeleri ve kabul edilen riskleri [DefectDojo](https://www.defectdojo.com)'da izleyen ve Wazuh'un bulduğu
açık zafiyetleri de orada görmek isteyen ekipler. *(1.2)* · [English](DefectDojo)

Occultera bir ortamın zafiyet indeksini okur ve DefectDojo'ya gönderir; Wazuh 4.x ve 5.x'te aynı şekilde çalışır.
Varsayılan olarak kapalıdır. **Açıklıklar** sayfası DefectDojo'da ne olduğunu gösterir
([aşağıda](#açıklıklar-sayfası)).

## Kurulum

1. **Hesap.** DefectDojo'da ayrı bir kullanıcı açın, superuser olmasın. Kullanacağınız ürün tipine erişimi ve import yetkisi
   gerekir. Açık kaynak 3.x'te rol yok: *Staff* seçeneğini açın ve kullanıcıyı ürün tipine yetkilendirin; yetip yetmediğini ilk
   gönderim gösterir. API v2 anahtarını alın.
2. **Ürün tipi.** Önceden var olmalı. Occultera ürün tipi oluşturmaz, yani yazım hatası hata mesajı verir.
3. **Yapılandırma** (`environments.yaml`); anahtar gizli dosyanızda `DEFECTDOJO_TOKEN` adıyla durur:

   ```yaml
   environments:
     - id: prod
       defectdojo:
         enabled: false
         url: "https://defectdojo.example.com"
         token: "${DEFECTDOJO_TOKEN:-}"
         product_type: "Infrastructure"
         product: ""                 # varsayılan: "Wazuh - <ortam adı>", yoksa oluşturulur
         min_severity: Critical
         time: ""                    # SS:DD, günde bir kez; boş = yalnız komutla
         max_drop_percent: 30
   ```

4. **NetworkPolicy kullanan Kubernetes.** Occultera pod'undan DefectDojo'ya çıkış izni verin. Aynı kümedeyse kurala servis
   portunu değil **pod** portunu yazın (genellikle 8080):

   ```yaml
   - to:
       - namespaceSelector:
           matchLabels:
             kubernetes.io/metadata.name: defectdojo
     ports:
       - {port: 8080}
   ```

5. **Kuru çalıştırma.** Hiçbir şey göndermez; sayıyı, beş örneği ve ürün tipinin görünüp görünmediğini yazar:

   ```sh
   kubectl -n occultera exec deploy/occultera -- python -m app.dojo --env prod
   docker compose exec occultera python -m app.dojo --env prod
   ```

6. **Gönderim.** `enabled: true` yapın, yeniden başlatın, aynı komutu `--send` ile çalıştırın. Sonra bir kez daha çalıştırın:
   DefectDojo'daki bulgu sayısı değişmemeli.
7. **Zamanlama.** `time` değerini yazın, ör. `"06:30"`. O saat bugün geçtiyse gönderim yeniden başlatmanın hemen ardından yapılır.

## Ne bulgu oluyor?

Ajan, CVE ve paket başına bir bulgu. Ajan adıyla tanınır. Kurulu sürüm, puan ve CVE metni ayrı alanlardadır, çünkü DefectDojo bu
bulguları başlık ve açıklamaya göre eşleştirir: kabul ettiğiniz bir risk, CVE'yi düzeltmeyen bir paket güncellemesinden sonra da kalır.

`Critical` ile başlayın. `High` binlerce bulgu olabilir; çoğu, hem meta paket hem de kurulu her kernel için ayrı listelenen kernel
paketleridir.

## Ne zaman hiçbir şey göndermez?

Reimport, dosyada olmayan her bulguyu kapatır. Bu yüzden gönderim şu durumlarda durur:

| Mesaj | Anlamı |
|---|---|
| `shard(s) … failed`, `… of … vulnerabilities could be read` | liste eksik olurdu; indexer'a bakın |
| `no vulnerabilities found` | yanlış indeks, eksik okuma yetkisi ya da çok yüksek `min_severity` |
| `only N findings, M were sent last time` | `max_drop_percent` değerinden fazla düşüş. Düşüş gerçekse (yama çalışması, kaldırılan ajanlar) bir kez `--send --allow-drop` ile çalıştırın |
| `product type … does not exist` | yazım hatası ya da bu hesap ürün tipini göremiyor |
| `DefectDojo 403` | hesabın bu ürün tipine import yetkisi yok |
| `cannot reach DefectDojo` | adres, DNS ya da NetworkPolicy |

Başarısız olan zamanlanmış gönderim loga yazılır ve bildirim kanallarına iletilir.

## Açıklıklar sayfası

**Analiz → Açıklıklar**, `product_type` altındaki açık bulguları yalnız Wazuh'tan değil, DefectDojo'ya yazan bütün
tarayıcılardan listeler: önem, ürün, tarayıcı, yaş ve kalan süre. `url`, `token` ve `product_type` yazılınca görünür;
`enabled: false` iken de çalışır. Yalnız okur ve sayfayı bir dakika saklar. Çift kayıtlar, yanlış pozitifler ve kapsam
dışı bulgular gösterilmez; kabul edilen riskler ayrı sayılır. *(1.4)*

![Wazuh ve Trivy bulgularıyla Açıklıklar sayfası](images/vulnerabilities.png)

`url` küme içi bir adsa, tarayıcıda açtığınız adresi `ui_url` olarak yazın; bulgular o zaman DefectDojo'ya bağlanır.

## secureCodeBox ile birlikte

- Persistence hook'unda `No Product_Type matches the given query`: taramada ürün tipi yazmıyor, hook da ID'si 1 olan tipi arıyor.
  Taramalara `defectdojo.securecodebox.io/product-type-name` annotation'ını ekleyin.
- DefectDojo 3.6, secureCodeBox 5.9.0 hook'unun çağırdığı Tool Type ve Tool Configuration API'lerini kaldırıyor
  (`lowPrivilegedMode` açık değilse). DefectDojo'yu yükseltmeden önce ikisini birlikte test edin. Occultera'nın gönderimi bu API'leri
  kullanmaz.

## Gizlilik

DefectDojo gerçek sunucu adlarını, paket adlarını ve CVE'leri alır. `privacy.mode` bu gönderimi değil, yapay zekâya gideni maskeler.

Ayrıntı: [docs/defectdojo.md](https://github.com/occultera/occultera/blob/main/docs/defectdojo.md) · arka plan:
[Wazuh zafiyetlerini DefectDojo'ya aktarma](https://occultera.dev/tr/blog/wazuh-defectdojo-zafiyet-aktarimi/)
