# Yol haritası

Occultera bugün ne yapıyor, şu an ne geliştiriliyor, sırada ne var. Wazuh 4.x ve 5.x yan yana destekleniyor; 5.x 1.0'dan beri, Wazuh 5.0.0 GA'da doğrulandı.

Güncel sürüm: **1.4.2** · Güncellendi 2026-12-24

## ✅ Yayında

| Madde | Size ne kazandırır |
|---|---|
| **Wazuh için MCP sunucusu** | Claude Desktop, Cursor, VS Code ya da herhangi bir MCP istemcisi salt okunur araçlarla canlı veriyi inceler. |
| **Kendi modelinizle AI alarm triage** | Claude, OpenAI, Gemini, DeepSeek ya da yerel model (Ollama, vLLM): kanıtlı bulgular, sorular ve kural taslaklarıyla tek rapor. |
| **KVKK / GDPR maskeleme** | Algılanan kişisel veriler yapay zekâya ve her MCP istemcisine gitmeden takma adla değiştirilir; sırlar silinir. |
| **Yapay zekâsız acil alarm nöbeti** | Kritik alarm, başarısız denemelerden sonra giriş, ani artış, susan ajan, olağandışı dışarı aktarım — dakikalar içinde. |
| **Güvenilir kural taslakları** | İki haftalık gerçek alarmlarda denenir, iki yönlü logtest, geri almalı yayılım, canlı doğrulama. |
| **Küme durumu** | Prometheus ve Thanos, bir Wazuh arkasında birden çok Kubernetes ve OpenShift kümesi, yapay zekâyla açıklanan alarmlar. |
| **Aylık denetim raporu ve PDF** | Hacim, kararlar, kural değişiklikleri, kesintiler, ajan kapsamı, zafiyet SLA — ISMS kanıtı. |
| **Helm, Kustomize, Docker Compose; imzalı imajlar** | Tek container, ek veritabanı yok, salt okunur dosya sistemi; sürüm imajları cosign ile imzalı, her derlemede SBOM. |
| **Wazuh 5 için iç hazırlık (0.17)** | Occultera ile Wazuh arasında şema katmanı; 4.x sorguları değişmedi, altın raporla doğrulandı. |
| **API anahtarı olmadan AI turu** | Günlük incelemeyi bir MCP istemcisinde (daily_review) yapın ya da maskeli brifingi Gemini, ChatGPT veya Claude'a verip cevabı yükleyin. |
| **Önerili indexer sağlığı** | Heap, circuit breaker (“Data too large”), GB heap başına shard, atanmamış shard — ne yapılacağıyla birlikte. |
| **Wazuh sürüm algılama** | Bağlantı testi Wazuh sürümünü gösterir; 5.x sunucu tanınır ve açıklanır. |
| **Hata bildirimi ve anonim kullanım verisi** | Varsayılan açık, Ayarlar'dan kapatılır; yalnız yapısal veri, alarm ya da log içeriği asla; toplayıcı açık kaynak. |
| **4.x ve 5.x kaynaklı herkese açık demo** | demo.occultera.dev: aynı sentetik senaryo Wazuh 4.x ve Wazuh 5.0 (önizleme) olarak yan yana — kurulum yok, hiçbir şey saklanmaz. |
| **Test modunda Wazuh 5.x (önizleme, 0.19)** | 4.x ve 5.x ortamlar yan yana; findings, events ve states 5.x adaptörüyle okunur; Sigma taslakları Content Manager üzerinden geri almalı dağıtılır. 5.0.0-rc2 ile test edildi. |
| **Kişisel MCP token'ları** | Her kullanıcı arayüzden kendi token'ını oluşturur, Claude Code, Cursor, VS Code veya Claude Desktop için hazır yapılandırmayı kopyalar; görüntüleyiciler için salt okunur, iptal edilebilir, denetim kaydında. |
| **Kural geçiş aracı: özel 4.x XML → Sigma** | Basit kuralları çevirir, kişi gerektirenleri listeler, alanları eşler, örnek olaylarda eşleşmeyi kontrol eder. Tek başına da çalışır. |
| **Wazuh 5.x desteği — Occultera 1.0** | Wazuh 5.0.0 GA'da doğrulandı; GA indexer'ı için Sigma kontrolleri, Log test'li içerik paketleri, dosya olarak MCP rehberi. |
| **Wazuh 5.x özel kurallarına istisna — 1.1** | Bulgudan kurala canlı ve doğrulanmış filtre: alanlar bulgulardan, neyi düşüreceği, logtest, detector kontrolü, başarısız geri almadan sonra temizlik; space'ler ve paket dosyaları arası sapma. |
| **Açık zafiyetler DefectDojo'ya — 1.2** | Wazuh 4.x ya da 5.x'ten ajan, CVE ve paket başına bir bulgu; düzelenler kapanır; liste eksikse gönderim durur. Varsayılan kapalı, kuru çalıştırmalı. |
| **Sürüm notlarıyla güncelleme bildirimi — 1.3** | Yöneticiler yeni sürümü ve içindekileri arayüzde ve bildirim kanallarında görür. Günde bir kez herkese açık bir dosya indirilir, veri gönderilmez, kapatılabilir. |
| **Bağlantılar sayfası — 1.4** | Ortam başına tek sayfa: ne geliyor, ne gidiyor, her bağlantı çalışıyor mu; çalışmıyorsa hatası. |
| **Tespit testi — 1.4** | Bu saldırı olsa Wazuh haber verir miydi? İşaretli, zararsız komutlar neyin yakalandığını, neyin sessiz kaldığını, neyin kaçtığını ve sebebini gösterir. |
| **Denetim raporunda ISO 27001 Annex A eşlemesi** | Aylık raporun her bölümü kanıtladığı kontrollere bağlanır. |

## ⬜ Daha sonra

| Madde | Size ne kazandırır |
|---|---|
| **Decoder taslakları; PagerDuty ve Opsgenie** | Kural taslaklarının yanında yeni log kaynakları; gerçek olayların nöbet eskalasyonu. |

Eksik bir şey mi var? Bir issue açın ya da yazın: hello@occultera.dev · https://github.com/occultera/occultera/issues · https://occultera.dev/tr/yol-haritasi/
