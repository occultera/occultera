# MCP sunucusu

`POST /mcp`, [Model Context Protocol](https://modelcontextprotocol.io) konuşur (Streamable HTTP, JSON yanıtlar).
**Yerleşik yapay zekânın kullandığı salt okunur araştırma araçlarının aynısını** sunar; böylece MCP destekleyen her ajan —
Claude Desktop, Claude Code, Cursor, VS Code ve diğerleri — aynı limitlerle Wazuh verilerinizi, raporlarınızı ve bilgi tabanınızı sorgulayabilir.

Uç nokta **varsayılan olarak kapalıdır**. `MCP_TOKEN` yoksa `404` döner.

## Neleri sunar?

| Grup | Araçlar | Gerekli |
|---|---|---|
| Keşif | `list_environments` | her zaman — önce bunu çağırın |
| Alarmlar | `search_alerts`, `aggregate_alerts`, `rule_timeline`, `ip_profile`, `correlate_around`, `vulnerabilities` | Indexer |
| Wazuh API | `agent_info`, `rule_info`, `logtest` | Wazuh API yapılandırılmış olmalı |
| Diğer kaynaklar | `prom_query`, `prom_range`, `loki_query`, `loki_labels`, `k8s_get`, `k8s_logs` | o kaynak yapılandırılmış olmalı; `k8s_logs` için ayrıca `sources.kubernetes.pod_logs: true` (varsayılan) |
| Bu uygulama | `list_reports`, `get_report`, `inbox`, `knowledge`, `audit_report` | her zaman |
| Kural taslakları | `validate_rule_xml`, `propose_knowledge` | her zaman |

- **Salt okunur.** Wazuh'u değiştiren, kural dağıtan veya bilgi tabanını düzenleyen araç yoktur.
- `propose_knowledge` yalnızca bir **öneri** ekler; siz arayüzde onaylayana kadar etkisi olmaz.
- `submit_report` (modelin kendi çıktı kanalı) bilinçli olarak sunulmaz.
- Ortamdaki `privacy.mode: mask` (ya da eski `redact: true`) ayarı MCP sonuçlarına da uygulanır: kişisel veri
  takma adla döner, takma adı araç argümanı olarak verdiğinizde yeniden çözülür. Bkz. [Gizlilik](Privacy-TR).
- `propose_knowledge` dışındaki tüm araçlar `readOnlyHint` taşır.

## Etkinleştirme

### Kolay yol: arayüzden kişisel token (0.19)

Giriş yapan her kullanıcı **Yönetim → MCP erişimi**'ni açar, token'a bir ad verir, geçerlilik süresini seçer
(30 / 90 / 365 gün ya da süresiz) ve **Token oluştur**'a basar. Sayfa token'ı **bir kez** gösterir; yanında
Claude Code (`claude mcp add …`), Cursor / Windsurf (JSON), VS Code (`.vscode/mcp.json`), Claude Desktop (köprü
betiği aynı sayfadan indirilir) için hazır yapılandırma ve bir `curl` denemesi vardır. Sunucuda hiçbir şey
değişmez, yeniden başlatma gerekmez.

- **Yetki role göre.** Viewer'ın token'ı salt okunurdur: yazma araçları (`start_review`, `submit_review`,
  `propose_knowledge`) listelenmez bile. Admin salt okunur ya da okuma ve yazma seçer.
- **Ortamlar kullanıcıya göre:** `MCP_ENVS`, viewer için ayrıca `VIEWER_ENVS`.
- **İptal** aynı sayfadan: kullanıcı kendi token'larını, admin herkesinkini iptal eder. İptal edilen token hemen
  durur (diğer kopyalarda en geç 30 saniyede). Sayfa her token'ın son kullanımını gösterir; MCP çağrıları denetim
  kaydında `mcp:<sahip>/<token adı>` olarak görünür.
- Her token'ın yalnızca SHA-256 özeti saklanır (ilk ortamın ayar indeksi); kullanıcı başına en fazla 10 etkin
  token.
- `MCP_USER_TOKENS=false` kişisel token'ları kapatır; herkese açık demo bunları hiç sunmaz. Kişisel token kapalı
  ve `MCP_TOKEN` yokken `/mcp` eskisi gibi 404 döner.

### Yönetici token'ı (sunucu yapılandırması)

Otomasyon için ya da kişisel token'lar kapalıyken:

1. Uzun ve rastgele bir token üretin:

   ```sh
   openssl rand -hex 32
   ```

2. `MCP_TOKEN` olarak süreç ortamına verin:

   | Kurulum | Nereye |
   |---|---|
   | Docker Compose | `.env` (`APP_PASSWORD`'ın yanına) |
   | Helm | values dosyanızda `secret.MCP_TOKEN` |
   | Kustomize | üretilen Secret (`secret.env`) |
   | Yerel Python | dışa aktarılan kabuk değişkeni |

3. Pod/konteyneri yeniden başlatın. `MCP_TOKEN` her istekte okunur, ancak süreç ortamı açılışta sabitlenir.

4. Test:

   ```sh
   curl -s https://occultera.example.com/mcp \
     -H "Authorization: Bearer $MCP_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -c 400
   ```

`GET /mcp` `405` döner (sunucu tarafından başlatılan akış yok) ve `DELETE /mcp` `204` döner (oturum kapatma).
İstemciler düz istek/yanıt moduna düşer.

## İstemci bağlama

**Tek dosyada rehber (1.0).** **MCP erişimi** (ve Hakkında) sayfasındaki **MCP rehberini indir (.md)** tek bir
Markdown dosyası verir: aşağıdaki her istemcinin ayarları, yapay zekâ için kullanım kuralları (alan adları, Wazuh 5
regexp kuralları, canlıya çıkmadan önce onay) ve kurulumunuzun araçları. Token yerine bir yer tutucu var; token'ınızı
yapıştırın ve dosyayı paylaşmayın. Her kurulum için hazır kopya:
[`docs/mcp-quickstart.md`](https://github.com/occultera/occultera/blob/main/docs/mcp-quickstart.md).

### Claude Desktop (stdio köprüsü)

Claude Desktop yerel MCP sunucularını stdio üzerinden başlatır; depo, stdio'yu `/mcp`'ye ileten standart
kütüphane tabanlı bir köprü içerir: [`tools/mcp_bridge.py`](https://github.com/occultera/occultera/blob/main/tools/mcp_bridge.py).

```sh
printf '%s' "$MCP_TOKEN" > ~/.wdt-mcp-token
chmod 600 ~/.wdt-mcp-token
```

`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "wazuh-prod": {
      "command": "python3",
      "args": [
        "/path/to/occultera/tools/mcp_bridge.py",
        "https://occultera.example.com/mcp",
        "--token-file", "/home/you/.wdt-mcp-token"
      ]
    }
  }
}
```

- Özel CA: `--ca-file /path/to/ca.pem` ekleyin.
- Yalnızca laboratuvar: `--insecure` TLS doğrulamasını kapatır.
- Windows + WSL: `"command": "wsl.exe"` ve `/mnt/c/...` yolları.
- Token dosya yerine `WDT_MCP_TOKEN` değişkeninden de gelebilir.

### Kurulum olmadan deneme (stdio, demo verisi)

Araçlar tek bir süreçte, stdio üzerinden ve sentetik demo verisiyle de çalışır: Wazuh, web sunucusu ve token
gerekmez. Herhangi bir MCP istemcisinden ilk bakış ve sunucuyu başlatıp araçlarını listeleyen MCP dizinleri
için kullanışlıdır.

```sh
docker run -i --rm -e WDT_DEMO=true ghcr.io/occultera/occultera:1.2.0 python -m app.mcp_stdio
```

Ya da kendiniz build edin: `docker build -t occultera .` ve imaj adı olarak `occultera` kullanın.

İstemci ayarı (Claude Desktop, Cursor, VS Code … — stdio sunucusu başlatabilen her istemci):

```json
{
  "mcpServers": {
    "wazuh-demo": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "WDT_DEMO=true", "ghcr.io/occultera/occultera:1.2.0", "python", "-m", "app.mcp_stdio"]
    }
  }
}
```

Docker olmadan: gereksinimleri kurulu bir kopyada `WDT_DEMO=true python -m app.mcp_stdio`.
`WDT_DEMO` olmadan `python -m app.mcp_stdio` normal yapılandırmanızı (`WDT_CONFIG` ve web uygulamasıyla aynı ortam
değişkenleri) başlatan kişinin kimlik bilgileriyle kullanır. Paylaşılan bir kurulumda aşağıdaki HTTP uç noktası
kullanılmalı: token, hız sınırı ve denetim kaydı orada.

### Herhangi bir Streamable HTTP istemcisi

URL'yi `Authorization: Bearer <token>` ve `Content-Type: application/json` ile kullanın.

```sh
# 1. el sıkışma
curl -s https://occultera.example.com/mcp \
  -H "Authorization: Bearer $MCP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize",
       "params":{"protocolVersion":"2025-06-18","capabilities":{},
                 "clientInfo":{"name":"curl","version":"1"}}}'

# 2. bu token'ın kullanabileceği ortamları görün
curl -s https://occultera.example.com/mcp \
  -H "Authorization: Bearer $MCP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"list_environments","arguments":{}}}'

# 3. sorgu çalıştırın
curl -s https://occultera.example.com/mcp \
  -H "Authorization: Bearer $MCP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"search_alerts",
                 "arguments":{"env":"prod","from":"now-24h","min_level":7}}}'
```

Araç sonuçları, JSON içeren tek bir `text` öğesi barındıran `content` dizisi olarak gelir; araç hatalarında
`isError` `true` olur. Desteklenen protokol sürümleri: `2025-06-18`, `2025-03-26`, `2024-11-05`.

## API anahtarı olmadan AI turu

Model API anahtarınız yok mu? Günlük raporu bir MCP istemcisine ya da herhangi bir sohbet asistanına yazdırın.
`LLM_PROVIDER=none` yapın: zamanlanmış turlar deterministik kısmını (bayraklar, sağlık, nöbet) korur, analiz iki
yoldan biriyle yapılır. *(0.18)*

**MCP istemcisinde** (Claude Desktop, Cursor, VS Code …) **daily_review** komutunu seçin (Claude Desktop'ta
**+** menüsü → *occultera'dan ekle*). İstemci `start_review` çağırır, brifingi okur (yöntem, bağlam, bilgi tabanı ve
dönemin verisi — kişisel veriler maskeli), her zamanki araçlarla inceler, yalnız bir kişinin bilebileceğini size
sorabilir, kural taslaklarını `propose_knowledge` ile önerir ve `submit_review` ile bitirir. Koşu, *MCP · istemci adı*
işaretiyle normal bir rapor olarak görünür. `start_review` ve `submit_review` yazma işlemidir; `propose_knowledge`
gibi denetim kaydına geçer.

**Herhangi bir sohbet asistanında** (Gemini, ChatGPT, Claude.ai …) ortam sayfasında **AI turunu başka asistanda yap**
düğmesine basın. Occultera dönemi toplar ve `occultera-<koşu>.md` dosyasını indirir. Dosyayı asistana verin, cevabını
rapor sayfasına yapıştırın (JSON bloğu yeterli) ya da kaydettiğiniz dosyayı seçin ve *Kontrol et ve raporu kaydet*'e
basın. Asistanın orada aracı olmadığı için brifing daha fazla veri taşır, analiz MCP'ye göre daha sığdır.

İki kanalda da takma adlar kurulumunuzun içinde gerçek değerlere çevrilir, kural taslakları aynı ID aralığı, XML ve
logtest denetiminden geçer, nöbet hükümleri ve ATT&CK eşlemesi uygulanır; cevaplanmayan tur 7 gün sonra kapanır.

## Ortam kapsamı ve limitler

### `MCP_ENVS`

```sh
MCP_ENVS=prod,staging        # boş = yapılandırılmış her ortam
```

- `list_environments` yalnızca izin verilen kimlikleri listeler.
- Her araç bir `env` argümanı alır; şeması izin verilen kimliklerin `enum`'udur.
- Tam olarak bir ortama izin veriliyorsa argüman isteğe bağlıdır; birden çoksa zorunludur.
- Bilinmeyen veya izin verilmeyen bir kimlik hata döner **ve araç çağrısı çalıştırılmaz**.

### Sorgu limitleri

MCP istemcileri de tıpkı model gibi `app/query_guard.py` üzerinden geçer:

```yaml
    query:
      max_range_hours: 336     # çağrı başına 14 gün
      max_buckets: 200
      max_terms_size: 50
      max_size: 25
      min_interval: 1m
      max_concurrent: 8
```

Bilinmeyen alan, tavanı aşan pencere veya ayrıştırılamayan zaman damgası, sorgu Indexer'a ulaşmadan reddedilir.
0.9.2'den beri aynı alan izin listesi serbest metin `query` içinde geçen alanlara da uygulanır (`secret.field:x`
reddedilir), baştaki joker reddedilir ve düzenli ifadeler sınırlıdır. Bir istemci MCP'yi pahalı bir sorgu
motoruna dönüştüremez.

### Hız sınırı (0.10)

| Değişken | Varsayılan | Etki |
|---|---|---|
| `MCP_RATE_PER_MINUTE` | `120` | İstemci adresi başına dakikalık istek; aşılırsa `Retry-After: 60` ile `429`. `0` = sınırsız. |
| — | 5 dk'da 10 yanlış belirteç | Adres 5 dakika kilitlenir (`429`), doğru belirteçle de. |

İstemci adresi, bağlanan adres ya da `TRUSTED_PROXIES` arkasındaki gerçek istemcidir. Reverse proxy ya da
ingress arkasında `FORWARDED_ALLOW_IPS` (uvicorn) ya da `TRUSTED_PROXIES` ayarlayın: aksi halde tüm istemciler proxy olarak görünür, tek bir sınırı ve
tek bir kilidi paylaşır — bir istemcinin on yanlış belirteci diğerlerini de kilitler. Sayaçlar süreç belleğindedir.

### İsimli token'lar (yayımlanmadı)

Her istemciye kendi token'ını verin: audit kaydı istemcinin adını yazar, her birinin kendi hız sınırı olur ve
biri diğerlerine dokunmadan iptal edilebilir:

```sh
MCP_TOKENS="claude-rustem=$(openssl rand -hex 32),cursor-soc=$(openssl rand -hex 32)"
# ya da bağlanmış bir dosya, her satırda bir ad=token (# yorumlara izin verilir):
MCP_TOKENS_FILE=/run/secrets/mcp-tokens
```

Adlar: harf, rakam, `.`, `_`, `-`, en çok 40 karakter; token'lar en az 16 karakter. Liste her istekte okunur: bir
satırı silmek o istemciyi hemen iptal eder. `MCP_TOKEN` `default` istemcisi olarak çalışmaya devam eder (audit
aktörü `mcp-client`, hız sınırı kaynak IP başına); isimli bir istemci `mcp:<ad>` olarak kaydedilir ve ad başına
sınırlanır. Değerler hiçbir zaman loglanmaz.

### Hatalar ve takma adlar

Başarısız bir araç `{"error", "kind", "ref"}` döner — `timeout`, `unreachable` gibi bir kategori ve bir referans;
istisna metni (adresler, indeks adları, ham yanıtlar) yalnızca o referansla uygulama loguna yazılır. Takma adlar
(`<email:…>`) yalnızca onları üreten ortamda çözülür: bir ortamda görülen belirteçle başka bir ortamdaki değer
sorgulanamaz.

## Proxy arkasında

Uygulama `/mcp` yolunu **herkese açık** sayar çünkü kendi bearer token'ını kendisi kontrol eder; önündeki SSO
vekilinin bu yolu geçirmesi gerekir, aksi halde `Authorization` başlığı uygulamaya ulaşmaz (veya kullanıcı HTML
giriş sayfasına yönlendirilir).

| Vekil | Ayar |
|---|---|
| oauth2-proxy | `--skip-auth-route=POST=^/mcp$` |
| Traefik + Authentik | `Path('/mcp')` için Authentik middleware **olmadan** ikinci bir `IngressRoute` kuralı (gönderilen bileşen bunu yapar) |
| ingress-nginx | `/mcp` için `auth-url` anotasyonları olmayan ayrı bir `Ingress` (anotasyonlar Ingress başına geçerlidir) |

**Ana makineyi iç ağda tutun.** Bu yoldaki tek koruma bearer token'dır; `/mcp`'yi internete açmayın. Token'ı
`MCP_TOKEN` değiştirip yeniden başlatarak döndürün.

## Güvenlik modeli

- **Salt okunur araçlar**, dağıtıcıda zorlanır: MCP modunda `submit_report`, dağıtım ve bilgi tabanı düzenleme
  yoktur. `propose_knowledge` insan onayı bekleyen bir öneri oluşturur.
- **Ortam başına izin listesi** (`MCP_ENVS`) yalnızca şemada değil, araç dağıtıcısında da kontrol edilir.
- **Sorgu koruması** alanları, pencereleri, kovaları ve belge sayılarını sınırlar.
- **Maskeleme** (`privacy.mode: mask`) istemciye dönen JSON'a uygulanır.
- **Denetim.** `mcp.propose_knowledge` `logs/audit.jsonl` dosyasına yazılır; her araç çağrısı adı ve sonucuyla
  (`mcp search_alerts ok`) INFO seviyesinde loglanır. Argümanlar ve alarm içerikleri denetim kaydına yazılmaz.
- **İstemci enjeksiyonu (prompt injection).** Alarm içeriği saldırgan kontrolündedir; sunucu talimatları
  istemciye bunu veri olarak görmesini söyler. Kandırılan bir model en fazla onaylamanız gereken bir öneri
  ekleyebilir.
- **Kabuk yok, dış istek yok.** Araçlar yalnızca yapılandırılmış Indexer/API/kaynakları sorgular.

## Sorun giderme

| Belirti | Neden ve çözüm |
|---|---|
| `404 {"error":"MCP is disabled (set MCP_TOKEN)"}` | `MCP_TOKEN` boş. Amaçlanan kapalı durumu budur. |
| `401 {"error":"unauthorized"}` | Başlık yok, `Bearer` değil veya token farklı. Vekilden sonra `Authorization` başlığını kontrol edin. |
| `GET` üzerinde `405` | `POST` kullanın; sunucu tarafından başlatılan akış yok. |
| JSON yerine HTML giriş sayfası | SSO vekili `/mcp` yolunu yakaladı; atlama rotası ekleyin. |
| `{ "error": "unknown, missing or not permitted env; one of [...]" }` | `env` argümanı eksik veya `MCP_ENVS` dışında. `list_environments` çağırın. |
| `{ "error": "tool X is not available for Y" }` | Araç Wazuh API'sine veya bu ortamın yapılandırmadığı ek bir kaynağa ihtiyaç duyuyor ya da hariç tutulmuş (`submit_report`). |
| Boş sonuçlar | Pencereyi (`from`/`to`), `min_level` ve ajan/kural filtrelerini kontrol edin. |
| Claude Desktop'ta zaman aşımı | Köprü 180 saniyeye kadar bekler; pencereyi daraltın veya Indexer gecikmesini kontrol edin. |

Sonraki: [Yapılandırma](Configuration-TR) · [Görüntüleyici modu](Viewer-Mode-TR) ·
[SSO proxy kimlik doğrulama](SSO-Proxy-Auth-TR)

---

[English](MCP) · [Türkçe](MCP-TR)
