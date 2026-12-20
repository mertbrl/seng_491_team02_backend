# SRS 2.0 – Mimari ve Teknik Kararlar (Kanıta Dayalı)

> Hazırlanma: 2026-12-20. Bu doküman, "SOC Agentic Investigation" mimari taslağını **doğrulanmış kaynaklara** dayandırır.
> Her iddianın yanında kaynağı vardır. **[DOĞRULANDI]** = birincil kaynakta (GitHub kaynak kodu / resmî release notu / issue) görüldü.
> **[PROTOTİPTE DOĞRULANACAK]** = mantıklı ama henüz çalışan sistemde test edilmedi.

---

## 0. Yönetici Özeti

| Soru | Cevap |
|---|---|
| Wazuh 5.x kullanılabilir mi? | **Evet.** v5.0.0 **15 Aralık 2026'da** GA olarak yayımlandı (5 günlük). Native Case Management ve Wazuh AI Assistant **yalnızca 5.0'da** var. Ama çok yeni → sürüm sabitlenmeli. |
| Wazuh Case Management işimize yarar mı? | **Kısmen.** Case ayrı bir varlık değil; **tek bir finding dokümanının içine gömülü `wazuh.case` alanı**. Çok-alarmlı incident'ı native olarak tutamaz, max 20 yorum. → **"Anchor finding + kendi incident index'imiz"** deseniyle kullanılmalı. |
| AlertBERT hazır kullanılabilir mi? | **Hayır, uyarlanmalı.** Araştırma kodu (yayın beklemede, 3 yıldız, GPL-3.0). Token sözlüğü **AIT-ADS'ye özel elle yazılmış** eşleme. Ama model çok küçük ve **self-supervised** → kendi verimizle yeniden eğitilebilir. |
| AIT-ADS hâlâ geçerli mi? | **Akademik değerlendirme için evet, canlı sistem için hayır.** AIT-ADS **Wazuh 4.x** şemasında; Wazuh 5.0 **tamamen yeni şema (WCS) ve Sigma tabanlı kurallar** kullanıyor. |
| En büyük sürpriz? | Wazuh 5.0 **kendi AI Assistant eklentisiyle** geliyor (Ollama destekli, read-only tool'lu chat). Projenin bundan **net şekilde ayrışması** gerekiyor. |
| Qdrant gerekli mi? | **Evet, gerekçesi güçlendi.** Wazuh Indexer 5.0'dan `opensearch-knn`, `neural-search`, `ml` plugin'leri **kaldırıldı** → Indexer'da vektör araması yok. |

---

## 1. Doğrulanmış Teknik Gerçekler

### 1.1 Wazuh 5.0.0 [DOĞRULANDI]
Kaynak: `github.com/wazuh/wazuh/releases/tag/v5.0.0` ve `wazuh-dashboard-plugins`, `wazuh-indexer`, `wazuh-dashboard` v5.0.0 release notları.

- **Yayın:** 2026-12-15 (GA, prerelease değil). 4.14.x hattı paralel olarak bakımda.
- **Yeni motor:** 4.x `analysisd` tamamen değiştirildi → yeni Wazuh Engine, yeni ruleset (decoder + filter + IOC/GeoIP enrichment). `alerts.json`/`archives.json` çıktısı hâlâ var (#29585).
- **Filebeat kaldırıldı:** Manager → Indexer doğrudan `indexer-connector` ile yazıyor (#33124).
- **Kurulum yolu değişti:** `/var/ossec` → `/var/wazuh-manager` (#33378). → İnternetteki 4.x rehberlerinin çoğu **birebir geçerli değil**.
- **Veri modeli:** `wazuh-events-v5-*` (normalize olaylar) ve `wazuh-findings-v5-*` (kural eşleşmeleri) data stream'leri. Findings şemasında `wazuh.rule.sigma_id`, `wazuh.rule.uuid`, `wazuh.rule.mitre.*`, `event.category`, `related.ip/hosts/user` gibi **ECS benzeri (WCS)** alanlar var (`wazuh-indexer-plugins/wcs/stateless/events/findings/docs/wcs_flat.yml`).
- **Indexer'dan çıkarılan plugin'ler:** `opensearch-knn`, `opensearch-neural-search`, `opensearch-ml`, `opensearch-anomaly-detection`, `opensearch-sql`, `observability`.
- **Dashboard platformu:** OpenSearch Dashboards **3.6.0**, React 18, OUI 1.22.1, Node 22 (`wazuh-dashboard/package.json`, `wazuh-ai-assistant/README.md`).

### 1.2 Wazuh Case Management [DOĞRULANDI]
Kaynak: `wazuh-dashboard-plugins` issue #8556, #8557, #8718; `wazuh-indexer-plugins` issue #1334; findings WCS şeması.

- Case, **ayrı bir tablo/index/ID değildir.** Her **finding dokümanının** içinde `wazuh.case` nesnesidir.
- Alanlar: `title`, `description`, `status` (active / acknowledged / completed / audit / error / deleted), `severity` (informational…critical), `priority` (low…urgent), `tlp`, `tags[]`, `user.name`, `created_at`, `updated_at`, `comments[]` (author, comment, created_at, updated_at).
- **Finding başına en fazla 20 yorum.**
- Dashboard'da: Finding detay flyout'unda "Case" sekmesi + Threat Hunting altında **Cases** sekmesi (case alanı dolu finding'leri listeler; status dağılımı, top-5 tag, kullanıcı tablosu).
- **Yok olanlar:** case ID, bir case'e birden çok finding bağlama, özel alan ekleme, atama (assignee), SLA.

**Sonuç:** "AlertBERT grubu = 1 case" native olarak yapılamaz. Bölüm 3.2'deki desen gerekiyor.

### 1.3 Wazuh AI Assistant (Wazuh 5.0 ile geldi) [DOĞRULANDI]
Kaynak: `wazuh-dashboard-plugins/plugins/wazuh-ai-assistant/README.md` (v5.0.0).

- Wazuh Dashboard içinde **chat**: analist soru sorar → plugin **35 read-only tool** ile Indexer/Manager API sorgular → cevap + tablo döner.
- **Ollama, vLLM, OpenAI-uyumlu** sağlayıcıları destekliyor. Guardrail'ler: index allowlist, zorunlu zaman penceresi, boyut limitleri.
- **Reaktif** (analist sormadan çalışmaz), **incident seviyesinde değil**, alarm gruplama yapmaz, kanıt doğrulama ve case'e yazma yapmaz.

**Sonuç:** Projemiz bir "chat asistanı" olursa Wazuh'un mevcut özelliğinin kopyası olur. **Farkımız:** proaktif, incident tabanlı, gruplama + çok adımlı kanıt toplama + doğrulama + case'e geri yazma + ölçülebilir değerlendirme. Ayrıca bu plugin, **aynı platformda (OSD 3.6.0) çalışan resmî bir referans implementasyon** — eklentimizin iskeleti için birebir örnek.

### 1.4 AlertBERT [DOĞRULANDI]
Kaynak: `github.com/ait-aecid/AlertBERT` (README, `requirements.txt`, `abbrvs.py`, `alertbert/*.py`).

- AIT-ADS'yi üreten **aynı AIT ekibinin** kodu. Lisans **GPL-3.0**, 3 yıldız, son push 2025-12, makale "publication pending" (arXiv: 2602.06534).
- Yöntem: alarm dizileri üzerinde **masked language model** → embedding → **agglomerative clustering**.
- Model küçük (README'deki örnek: 1 katman, 2 head, 16 boyut) → **CPU'da eğitilebilir**. Etiket gerektirmez (**self-supervised**).
- **Kritik:** "Kelime" (token) = alarm tipi; bu tip `abbrvs.py` içinde **AIT-ADS `rule.description` metinlerinin elle kısaltmalara eşlenmesiyle** üretiliyor (örn. `"AMiner: High entropy in DNS domain."` → `A-Dns-Ent`). Yani Wazuh 5.0 kurallarında **doğrudan çalışmaz**.
- Bağımlılık: `torch`, `tensordict`, `scipy`, `sklearn` + **`graph-tool` (pip ile kurulmuyor; conda/Linux)**.
- Kod **deney/değerlendirme betikleri** şeklinde (`train_mlm`, `eval_grouping`); gerçek zamanlı inference API'si yok.

### 1.5 Şema Uyumsuzluğu: AIT-ADS ↔ Wazuh 5.0 [DOĞRULANDI]
| | AIT-ADS (Wazuh 4.x) | Wazuh 5.0 |
|---|---|---|
| Kural kimliği | `rule.id` (sayısal, örn. 5710) | `wazuh.rule.id` / `uuid` / `sigma_id` (Sigma tabanlı yeni ruleset) |
| Decoder | `decoder.name` | `wazuh.integration.decoders` |
| Suricata | `data.alert.*` (4.x decoder) | WCS'e normalize (`event.category=intrusion_detection` vb.) |
| Ham log | `full_log` | `event.original` (WCS) |

→ AIT-ADS üzerinde eğitilen **hiçbir model (LightGBM dahil) Wazuh 5.0 canlı verisine doğrudan taşınamaz.** Ortak bir ara şema (Bölüm 3.1) zorunlu.

---

## 2. Mimari Kararlar (ADR)

| # | Karar | Gerekçe | Durum |
|---|---|---|---|
| D1 | **Wazuh 5.0.0 sabitlenir** (Docker image tag'i birebir `5.0.0`, otomatik güncelleme yok). | Case Management + WCS + AI Assistant referansı yalnızca 5.0'da. | Karar |
| D2 | **Fallback:** Gate-0 başarısız olursa Wazuh **4.14.x** + kendi case index'imiz. | 5.0 çok yeni; erken sürüm hataları olası. | Yedek |
| D3 | Veri erişimi **Wazuh Indexer REST API (polling + checkpoint)** ile; manager'a kod/entegrasyon betiği eklenmez. | 5.0'da 4.x `integratord` davranışı doğrulanmadı; Indexer zaten tek doğruluk kaynağı. | Karar |
| D4 | **Ortak Alarm Şeması (Canonical Alert)** katmanı: AIT-ADS (4.x) ve Wazuh 5.0 (WCS) aynı modele çevrilir. | Bölüm 1.5. AlertBERT ve değerlendirme bu katmanın üstünde çalışır. | Karar |
| D5 | **Case = "anchor finding"**, incident'ın tamamı **kendi index'imizde** (`soc-ai-incidents`). | Bölüm 1.2 kısıtları. | Karar |
| D6 | **AlertBERT uyarlanır, baseline zorunlu:** zaman+varlık (host/IP/user) tabanlı basit gruplama hem yedek hem karşılaştırma ölçütü. | AlertBERT araştırma kodu; tek başına güvenilmez. | Karar |
| D7 | Eklenti **ince istemci (thin client)**: React+TS UI + plugin server route'u → FastAPI'ye proxy. Plugin LLM ile konuşmaz. | OSD build zinciri kırılgan; iş mantığı Python'da kalmalı. | Karar |
| D8 | **Coordinator deterministik kod**, LLM yalnızca sınırlı adımlarda. LLM'e ham DSL yazdırılmaz; **sabit tool katalogu + guardrail**. | Yerel 8–30B modellerin serbest agent döngüsünde güvenilirliği düşük. Wazuh AI Assistant da aynı deseni kullanıyor. | Karar |
| D9 | **Agent'lar case'i asla kapatmaz/silmez**; sadece `active` açar, yorum ve öneri yazar. Karar analistindir. | SOC'de otomatik kapama riskli; akademik olarak da "decision support". | Karar |
| D10 | **PostgreSQL kaldırılır**; incident/investigation/feedback verisi Indexer'da kendi index'lerimizde. | Bileşen sayısını azaltır; Dashboard zaten Indexer'dan okur. | Öneri (ekip onayı) |
| D11 | **Qdrant** yalnızca bilgi tabanı (MITRE, Sigma/Suricata kural açıklamaları, playbook, kapanmış incident özetleri). Ham log Qdrant'a girmez. | Indexer'da k-NN yok (1.1); ham log zaten Indexer'da. | Karar |
| D12 | LightGBM çalışması **ana hatta yok**; istenirse ileride "öncelik skoru" olarak eklenebilir. | Şema uyumsuzluğu + etiket gürültüsü (önceki analiz). | Öneri |

---

## 3. Hedef Mimari

```mermaid
flowchart LR
  subgraph Lab["Wazuh 5.0.0 Stack (wazuh-docker)"]
    AG["Wazuh Agent + Suricata eve.json"] --> MGR["Wazuh Manager (Engine)"]
    MGR --> IDX[("Wazuh Indexer: wazuh-events-v5, wazuh-findings-v5, soc-ai-*")]
    DASH["Wazuh Dashboard 5.0 (OSD 3.6.0) + bizim eklenti"] --> IDX
  end
  subgraph AI["SOC-AI Servisi (Docker Compose)"]
    ING["Ingest + Canonical Alert"] --> GRP["Gruplama: AlertBERT / baseline"]
    GRP --> INC["Incident Manager"]
    INC --> ORC["Investigation Coordinator"]
    ORC --> LOG["Log Investigation Agent"]
    ORC --> VER["Evidence Verification Agent"]
    LOG --> TOOLS["Güvenli Tool Katalogu"]
    VER --> TOOLS
    ORC --> LLM["Ollama (GPU)"]
    ORC --> RAG["LlamaIndex + Qdrant"]
    API["FastAPI"]
  end
  IDX -- "polling (search_after + checkpoint)" --> ING
  TOOLS -- "read-only sorgular" --> IDX
  INC -- "anchor finding: wazuh.case yaz" --> IDX
  ORC -- "soc-ai-investigations yaz" --> IDX
  DASH -- "plugin server route" --> API
```

### 3.1 Canonical Alert (ortak şema)
```text
alert_id, source_index, ts_utc, source = wazuh|suricata,
alert_type_key   # AlertBERT token'ı: wazuh.rule.id | suricata signature_id (4.x'te rule.id)
severity_norm    # 0–1 (kaynağa özel ölçekten dönüştürülür)
host, agent_id, src_ip, dst_ip, dst_port, user, process,
mitre_technique_ids[]   # sadece LLM bağlamı için, ML girdisi değil
description, raw_ref    # ham logun kendisi değil, Indexer'daki doküman referansı
```
- AlertBERT'in elle yazılmış `abbrvs.py` sözlüğü yerine **`alert_type_key` otomatik sözlük** (min_freq ile, bilinmeyene `<UNK>`).
- Duplicate kontrolü (AIT-ADS'de gördüğümüz `fast.log` ∩ `eve.json` %99.97 tekrar): Suricata'yı **yalnızca `eve.json`** ile toplayın; `fast.log` toplanmasın.

### 3.2 Wazuh Case entegrasyon deseni
1. Gruplama bir **incident** üretir → `incident_id = inc-2026-000123`.
2. `soc-ai-incidents` dokümanı: üye finding ID'leri, zaman çizelgesi, varlıklar, grup skoru.
3. Gruptaki **en yüksek severity'li (eşitlikte en erken) finding = anchor**. Yalnızca anchor'a `wazuh.case` yazılır:
   - `title`, `description` (kısa özet), `severity`, `priority`, `status=active`,
   - `tags = ["inc-2026-000123", "soc-ai"]`, `user.name = "soc-ai-agent"`.
4. Diğer üyelere case yazılmaz → **Cases sekmesi incident başına 1 satır gösterir** (gürültü azaltma hedefiyle tutarlı).
5. Araştırma bitince anchor'a **en fazla 2–3 yorum**: verdict + gerekçe + kanıt ID'leri; tam rapor `soc-ai-investigations` index'inde, eklentide gösterilir.
6. Analist status'u Wazuh'un kendi formundan değiştirir; servis bu değişikliği okuyup **geri bildirim** olarak kaydeder (değerlendirme verisi).

**[PROTOTİPTE DOĞRULANACAK — Gate-0'ın en kritik maddesi]**
- `wazuh-findings-v5-*` bir **data stream**. OpenSearch'te data stream adına doğrudan `_update` yapılamaz; **backing index + doküman ID** ile veya `_update_by_query` ile yapılmalı. Dashboard'un case endpoint'i bunu nasıl yapıyor, servis kullanıcısı ile aynısı yapılabiliyor mu → test.
- Servis kullanıcısına sadece `wazuh-findings-v5-*` üzerinde update ve `soc-ai-*` üzerinde write yetkisi veren rol tanımlanabiliyor mu.
- Şema `strict` mi? (Varsayım: `wazuh.case` altına özel alan eklenemez → bu yüzden detaylar kendi index'imizde.)

### 3.3 Agentic Investigation
**Coordinator (deterministik):** incident tipine göre sabit bir araştırma planı seçer (örn. "web saldırısı", "brute force", "ağ tarama"); her plan bir adım listesi + tool bütçesidir (örn. max 8 tool çağrısı, 120 sn timeout).

**Log Investigation Agent:** yalnızca katalogdaki tool'ları çağırabilir. Örnek katalog:
| Tool | Ne yapar |
|---|---|
| `get_incident_findings(incident_id)` | Gruptaki finding'ler |
| `get_host_timeline(host, t0, t1)` | Host'un olay zaman çizelgesi (`wazuh-events-v5`) |
| `get_ip_activity(ip, t0, t1)` | IP'nin geçtiği tüm finding/event'ler |
| `get_suricata_flows(src, dst, t0, t1)` | İlgili Suricata kayıtları |
| `get_auth_events(user|host, t0, t1)` | Kimlik doğrulama olayları |
| `count_similar_past(alert_type_key, days)` | Geçmişte bu alarmın normal sıklığı (FP sinyali) |

Guardrail: index allowlist, zorunlu zaman penceresi (≤ 24 saat), `size` limiti, script/regexp yok; LLM'e yalnızca özetlenmiş sonuç verilir (Wazuh AI Assistant'ın "digest" yaklaşımı).

**Evidence Verification Agent (kural + LLM):**
- Her iddia en az bir **doküman ID'sine** dayanmalı; doğrulayıcı ID'yi Indexer'dan tekrar çeker, alan değerlerini karşılaştırır → uydurma (hallucination) tespiti.
- Çelişki/eksik kontrolü: örn. "brute force başarılı" iddiası varsa başarılı login olayı aranır.
- Çıktı: `verdict ∈ {likely_true_positive, likely_false_positive, needs_analyst}`, `confidence`, `evidence[]`, `missing_evidence[]`.

**LLM çıktıları:** Ollama'nın JSON-schema destekli *structured output* özelliğiyle Pydantic şemasına zorlanır. **[PROTOTİPTE DOĞRULANACAK]**: seçilen modelde tool-calling + JSON kararlılığı.

**Orkestrasyon kütüphanesi:** LlamaIndex zaten RAG için seçildi → agent akışı için ayrı framework eklemek yerine **LlamaIndex Workflows veya düz Python state machine**. (LangGraph da geçerli ama yeni bir bağımlılık.)

### 3.4 LLM ve RAG
- **Aday modeller (Gate-0'da kıyaslanacak):** Qwen ailesi (8B/14B/30B-A3B), gpt-oss-20b, Llama 3.1 8B. Kriter: tool-calling doğruluğu, JSON geçerlilik oranı, Türkçe/İngilizce özet kalitesi, token/sn.
- **Donanım:** Geliştirme/demo için kiralık **24 GB VRAM** GPU yeterli bir başlangıç (14B Q4 ≈ 9–10 GB, 30B Q4 ≈ 18–20 GB). Self-hosted kullanıcı için minimum gereksinim SRS'te ayrıca yazılmalı.
- **RAG içeriği:** MITRE ATT&CK (Wazuh zaten `ruleset/mitre/enterprise-attack.json` v20.1 ile geliyor), Sigma/Wazuh kural açıklamaları, Suricata ET imza açıklamaları, ekip yazımı playbook'lar, analist tarafından kapatılmış incident özetleri.
- **Embedding:** yerel model (Ollama üzerinden, örn. bge-m3 / nomic-embed). Log'lar dışarı çıkmaz.

### 3.5 Dağıtım
- **Stack A:** resmî `wazuh-docker` 5.0.0 single-node + bizim eklentiyi içeren özel `wazuh-dashboard` image'ı.
- **Stack B:** `soc-ai-api` (FastAPI), `soc-ai-worker` (ingest/grouping/investigation), `qdrant`, `ollama`.
- **Önerilen topoloji:** VM-1 (16 GB RAM): Wazuh + Suricata + kurban makineler. GPU sunucu: Ollama (+ istenirse Stack B). Laptop'ta hepsini birden çalıştırmak gerçekçi değil.
- **Lisans notu:** AlertBERT **GPL-3.0**, Wazuh dashboard plugins **GPL-2.0**. Projeyi açık kaynak (GPL-3.0 uyumlu) yayınlamak en temiz yol; AlertBERT kodu ayrı Python servisinde kalır.

### 3.6 Eklenti (Dashboard Plugin)
- Platform: OSD 3.6.0, React 18, OUI, Node 22 → eklenti `opensearch_dashboards.json` sürümü **birebir eşleşmeli**; wazuh-dashboard 5.0.0 kaynak ağacında `plugins/` altında geliştirilip `plugin-helpers` ile zip'lenir.
- **Referans iskelet:** `wazuh-dashboard-plugins/plugins/wazuh-ai-assistant` (server route + SSE + OUI bileşenleri).
- Ekranlar: (1) Incident listesi (grup boyutu, verdict, durum), (2) Incident detayı: zaman çizelgesi, üye finding'ler, agent adımları, kanıtlar + "Discover'da aç" linkleri, (3) Geri bildirim. Case işlemleri için **Wazuh'un kendi Cases ekranına link** (yeniden yazmıyoruz).

---

## 4. Değerlendirme Planı (Başarı Ölçütlerinin Sayısallaştırılması)

| Ölçüt | Veri | Metrik |
|---|---|---|
| Alarm gruplama | AIT-ADS-A (AlertBERT'in kendi benchmark'ı, Canonical şema üzerinden) | AlertBERT makalesindeki metrikler (ROC/grouping) + **baseline'a göre fark** |
| Gürültü azaltma | Kendi lab'ımız (Wazuh 5.0) | Alarm sayısı / incident sayısı, grup saflığı (purity) |
| FP değerlendirme | Kendi lab: senaryolu saldırılar + bilinen normal aktivite | Verdict accuracy, FP'yi doğru tanıma oranı, `needs_analyst` oranı |
| Kanıt doğruluğu | Agent çıktıları | Geçerli kanıt ID oranı, uydurma (hallucination) oranı, eksik kanıt oranı |
| Araştırma süresi | Küçük kullanıcı çalışması (eklentili / eklentisiz) | Incident başına süre, doğru karar oranı |

**Kendi lab'ımızın etiketlenmesi:** saldırılar betikle ve zaman damgalı çalıştırılır (nmap, hydra, dirb/wpscan, web shell, privilege escalation — AIT-ADS senaryolarına benzer). Her adımın başlangıç/bitiş zamanı + hedef host + saldırgan IP kayıt altına alınır → **event bazlı** etiket (AIT-ADS'deki `time_label` gürültüsünü tekrarlamamak için zaman + IP + host birlikte).

---

## 5. Risk Kaydı

| Risk | Olasılık | Etki | Önlem |
|---|---|---|---|
| Wazuh 5.0 erken sürüm hataları, az dokümantasyon, 4.x rehberlerinin geçersizliği | Yüksek | Yüksek | Sürüm sabitleme, Gate-0, fallback 4.14.x (D2) |
| Servis kullanıcısıyla `wazuh.case` yazılamaması | Orta | Yüksek | Gate-0'da test; olmazsa case yalnızca kendi index'imizde + eklentide |
| 5.0 ruleset'inde Suricata decoder/kural kapsamının yetersiz olması | Orta | Yüksek | Gate-0'da test; gerekirse yeni engine formatında özel decoder |
| AlertBERT'in uyarlanamaması / canlıda yavaş olması | Orta | Orta | Baseline gruplama her zaman çalışır (D6) |
| Yerel LLM'in tool-calling/JSON kararsızlığı | Yüksek | Orta | Deterministik coordinator, sabit tool'lar, structured output, retry + `needs_analyst` |
| OSD plugin build zinciri | Orta | Orta | wazuh-ai-assistant iskeleti, ince istemci |
| Wazuh AI Assistant ile örtüşme eleştirisi | Yüksek | Orta | SRS'te "related work" + net farklılaştırma (1.3) |
| GPU kiralama maliyeti / erişim | Orta | Orta | Geliştirmede küçük model (8B) CPU/yerel GPU, demo'da büyük model |

---

## 6. Revize Geliştirme Sırası (Fail-Fast Kapılarıyla)

**Gate-0 – Teknik Spike (ilk 2 hafta, tüm ekip paralel):**
| Test | Başarı koşulu | Başarısızsa |
|---|---|---|
| G0.1 wazuh-docker 5.0.0 + 1 agent | Findings `wazuh-findings-v5-*`'te görünüyor | 4.14.x fallback |
| G0.2 Suricata `eve.json` → agent | Suricata alert'leri finding/event olarak geliyor, alanları WCS'e normalize | Özel decoder yaz |
| G0.3 Servis kullanıcısıyla bir finding'e `wazuh.case` yaz | Cases sekmesinde görünüyor | Case'i sadece kendi index'imizde tut |
| G0.4 Hello-world eklenti | 5.0.0 Dashboard'da menüde açılıyor, FastAPI'den JSON çekiyor | Standalone UI + Dashboard linki |
| G0.5 Ollama aday modelleri | 3 sabit tool ile 20 testte ≥%90 geçerli tool çağrısı + JSON | Daha büyük model / daha basit akış |
| G0.6 AlertBERT AIT-ADS-A üzerinde reprodüksiyon | README'deki ROC sonucuna yakın sonuç | Sadece baseline + AlertBERT'i offline deney olarak tut |

**Sonrası:**
1. Ingest + Canonical Alert (AIT-ADS ve Wazuh 5.0 adaptörleri) + baseline gruplama.
2. AlertBERT refactor (otomatik sözlük, kayan pencere inference) + AIT-ADS-A değerlendirmesi.
3. Incident Manager + Case entegrasyonu (anchor deseni).
4. Tool katalogu + Log Investigation Agent.
5. Evidence Verification Agent + verdict şeması.
6. RAG (Qdrant + LlamaIndex) bilgi tabanı.
7. Eklenti ekranları (incident listesi/detayı/geri bildirim).
8. Lab saldırı senaryoları + etiketleme + değerlendirme + kullanıcı çalışması.

---

## 7. Ekibin Karar Vermesi Gereken Açık Konular
1. **D10:** PostgreSQL tamamen kaldırılsın mı (önerim: evet)?
2. **Kullanıcı arayüz dili:** Agent özetleri TR mi, EN mi, ikisi mi?
3. **Lab ortamı:** Kurban makineler ve Suricata nerede çalışacak (kendi PC'ler / üniversite / bulut VM)?
4. **Danışman onayı:** Wazuh AI Assistant'ın varlığı ve projenin ondan farkı SRS 2.0'da açıkça yazılmalı.

## Kaynaklar
- Wazuh v5.0.0 release: https://github.com/wazuh/wazuh/releases/tag/v5.0.0
- Dashboard plugins v5.0.0 release: https://github.com/wazuh/wazuh-dashboard-plugins/releases/tag/v5.0.0
- Case Management: https://github.com/wazuh/wazuh-dashboard-plugins/issues/8556 , /8557 , /8718 ; https://github.com/wazuh/wazuh-indexer-plugins/issues/1334
- Findings WCS şeması: https://github.com/wazuh/wazuh-indexer-plugins/blob/main/wcs/stateless/events/findings/docs/wcs_flat.yml
- Wazuh AI Assistant: https://github.com/wazuh/wazuh-dashboard-plugins/tree/v5.0.0/plugins/wazuh-ai-assistant
- Wazuh Indexer v5.0.0 release: https://github.com/wazuh/wazuh-indexer/releases/tag/v5.0.0
- AlertBERT: https://github.com/ait-aecid/AlertBERT ; arXiv:2602.06534
