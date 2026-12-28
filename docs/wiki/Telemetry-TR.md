# Hata bildirimi ve kullanım verisi

**Kimin için:** Occultera çalıştıran ve kurulumdan neyin dışarı çıktığını bilmek isteyen herkes. *(0.18)*

Occultera **çökme raporları** ve haftada bir **hangi sürüm ve özelliklerin kullanıldığını** gönderir. Varsayılan
olarak açıktır, tek bir ayarla kapatılır. Amaç: haberimiz olmayan çökmeleri düzeltmek ve kurulumların Wazuh 5.x'e ne
hızla geçtiğini görmek.

## Seviyeler

| `TELEMETRY` | Ne gönderilir |
|---|---|
| `errors+usage` (varsayılan) | çökme raporları ve haftalık kullanım bilgisi |
| `errors` | yalnız çökme raporları |
| `off` | hiçbir şey |

Herkese açık demo (`WDT_PUBLIC_DEMO`) hiçbir şey göndermez. Dışarıya HTTPS kapalıysa gönderim sessizce başarısız
olur, başka hiçbir şey etkilenmez. **Ayarlar → Hakkında → Hata bildirimi ve kullanım verisi** seviyeyi ve bir olayın
tam olarak neye benzediğini gösterir.

## Nasıl kapatılır ya da değiştirilir

`TELEMETRY` arayüzde bir ayar **değildir**; kurulumda verilen bir ortam değişkenidir. Değer pod ya da container
yeniden başlayınca geçerli olur. **Ayarlar → Hakkında** şu anki değeri gösterir.

| Kurulum | Yapılacak |
|---|---|
| Docker Compose | `docker-compose.yml` yanındaki `.env` dosyasına `TELEMETRY=off` ekleyin, sonra `docker compose up -d` |
| Kubernetes | Kustomize: overlay'deki env dosyasına (`configMapGenerator` ya da `secret.env`) `TELEMETRY=off` ekleyin, `kubectl apply -k .` |
| Helm | `--set env.TELEMETRY=off` ya da values içinde `env: {TELEMETRY: "off"}`, `helm upgrade` |

## Çökme raporunda ne var

| Alan | Örnek |
|---|---|
| istisna sınıfı | `KeyError` |
| hata kategorisi | `internal`, `timeout`, `auth` … (MCP istemcilerinin gördüğü kategoriler) |
| uygulama içindeki çerçeveler | `app.collector.core:collect`, `app.agent.tools:call` — yalnız modül ve fonksiyon |
| mesaj (1.0.3+) | yalnız `AttributeError` ve `TypeError` için; bu mesajlar koddaki tür ve öznitelik adlarını içerir: `'list' object has no attribute 'get'`. Tırnak içindeki kod adı olmayan kısım `'…'` olur; yol, rakam dizisi, `@` ya da ASCII dışı karakter içeren mesaj gönderilmez |
| parmak izi | sınıf ve son beş çerçevenin özeti; tekrarları gruplamak için |
| sürümler | Occultera, Python, kurulum türü (`helm`, `kustomize`, `compose`) |
| kurulum kimliği | gizli tuzunuzdan (`PRIVACY_SALT` ya da `APP_SECRET`) türetilen 16 karakter — geri çevrilemez; tuz yoksa settings indeksinde saklanan rastgele bir kimlik, yeniden başlatmada değişmez; `TELEMETRY_ID` ile değişir |

**Asla gönderilmez:** diğer istisnaların mesajı, log satırları, alarm ya da rapor içeriği, IP adresleri, host, ajan ya da
kullanıcı adları, dosya yolları, URL'ler, model adları, anahtar ya da token'lar. Olay gönderilmeden önce sabit bir
anahtar listesine göre kontrol edilir; başka anahtar taşıyan olay atılır. Aynı çökme günde en fazla bir kez, günde en
fazla 20 rapor gönderilir.

## Haftalık kullanım bilgisinde ne var

Occultera sürümü, ortamların Wazuh sürümleri (Wazuh API'den), ortam sayısı, LLM sağlayıcı *türü* (`anthropic`,
`openai`, `none` … — model ya da uç nokta asla), kurulum türü ve evet/hayır bayrakları: MCP, Prometheus, Loki,
Kubernetes, maskeleme, kural yayılımı, SSO.

## Nereye gider

`https://telemetry.occultera.dev/v1/events` — Cloudflare Worker ve D1 veritabanı. Yalnız bu iki olay biçimini kabul
eder, IP adresi ve istek başlığı saklamaz, kayıtları 90 gün sonra siler ve aynı çökmenin tekrarlarını gruplar. Geliştirici
bunları haftada bir inceler ([docs/telemetry-review.md](https://github.com/occultera/occultera/blob/main/docs/telemetry-review.md)) ve düzeltilmeye değer olanlar için GitHub issue'sunu (`crash` etiketi) elle açar; otomatik issue açılmaz. Kaynağı açıktır (`occultera/telemetry`). Kendi toplayıcınızı kullanmak için
`TELEMETRY_URL` ayarlayın.

## Sorunu kendiniz bildirin

**Ayarlar → Hakkında → Sorunu kendiniz bildirin** GitHub issue formunu (`crash`) açar. Yalnız maskelenmiş log satırı
yapıştırın.

## Güncelleme denetimi

Telemetriden ayrıdır: Occultera açılıştan hemen sonra, günde bir kez ve bir yönetici giriş yaptığında ya da **Bugün** veya
**Hakkında** sayfasını açtığında (en çok 10 dakikada bir) `https://occultera.dev/releases.json` dosyasını indirir. Bu, son sürümleri
ve sürüm notlarını içeren herkese açık bir dosyadır; kendi sürümüyle karşılaştırır. İstek kurulum kimliği, sürüm ya da
başka veri taşımaz; her web isteği gibi sunucuya çıkış IP adresinizi gösterir. Yeni sürüm varsa yöneticiler bunu üst
çubukta, **Bugün** ve **Hakkında** sayfalarında görür, bildirim kanallarına sürüm başına bir mesaj gider (`notify.on_update`).
Hiçbir şey indirilip kurulmaz. Başarısız denetim 15 dakika sonra, ardından seyrekleşerek yeniden denenir; **Hakkında**
sayfası son denetimin zamanını ve hatasını gösterir. *(1.4.4)*

`UPDATE_CHECK=off` kapatır. `TELEMETRY=off` ise bu da kapalıdır; açmak için `UPDATE_CHECK=on` yazın. *(1.3)*
