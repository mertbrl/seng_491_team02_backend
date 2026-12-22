# Wazuh 5.0 Entegrasyon Sözleşmesi (Adım 2)

Bu doküman `soc-ai-backend` ile Wazuh 5.0 Indexer / Case Management arasındaki sağlamlaştırılmış kuralları tanımlar. Tüm Wazuh 5.0 özgü erişimler tek bir izole adaptörde ([`app/wazuh_adapter.py`](app/wazuh_adapter.py)) toplanmıştır.

## 1. Tek Doğru Kaynak (Source of Truth) & Uzlaştırma
- **Tek doğru kaynak:** `soc-ai-incidents` (ve ayrıntılı izler için `soc-ai-investigations`).
- **Yansıma:** `wazuh.case` yalnızca Wazuh Dashboard'un *Case Management* ekranında görünmesi için oluşturulan özet yansımadır.
- Yazma sırasında Indexer hatası oluşursa incident ve analist kararı kaybolmaz; `caseSyncStatus = "pending_retry"` ve `caseSyncError` kaydedilir.
- `POST /api/cases/reconcile` uç noktası tüm `pending_retry` kayıtlarını yeniden senkronize ederek `"synced"` durumuna getirir.

## 2. Sabit Anchor Seçim Kuralı & Çakışma Koruması
- Aday finding'ler deterministik sırayla dizilir: **`en yüksek severityScore → en erken timestamp → alertId`** (yeniden gruplamada mevcut anchor varsa önce o korunur).
- Seçilen finding üzerinde zaten **başka bir `INC-...` kimliğine ait** `wazuh.case` varsa **asla üzerine yazılmaz**; gruptaki bir sonraki boş finding seçilir.
- Gruptaki tüm finding'ler başka incident'lara aitse `caseSyncStatus = "conflict_skipped"` olarak işaretlenir; **veri kaybı yaşanmaz**.

## 3. Yeniden Gruplamada Kararlı Incident ID
- Yeni gruplanan her kümenin `memberFindingIds` listesi, mevcut `soc-ai-incidents` kayıtlarıyla karşılaştırılır.
- **Jaccard örtüşmesi ≥ `0.50`** ise veya mevcut bir incident'ın `anchorFindingId` değeri yeni kümenin içindeyse aynı `INC-...` kimliği yeniden kullanılır; `analystDecision`, `analystNote` ve `caseStatus` korunur.
- Yeni bir küme aynı anda birden fazla eski incident ile örtüşürse (örn. ikisi de Jaccard ≥ `0.50`), deterministik olarak en yüksek `(score, jaccard)` değeri seçilir (`score = jaccard + (0.25 if anchor_hit else 0.0)`); tam eşitlik durumunda **leksikografik olarak en küçük `incident_id`** kazanır.

## 4. Seçilebilir Gruplayıcı Arayüzü (`alertbert | histogram | baseline`)
- `group_alerts(alerts, mode=...)` üç modu destekler:
  - `alertbert`: Eğitilmiş RoPE MLM + Agglomerative Clustering (`AlertBERTGrouper`; checkpoint yoksa otomatik `baseline` fallback).
  - `histogram`: Eğitimsiz, deterministik yerel token-histogram + Agglomerative Clustering (`group_alerts_histogram`, `grouping_method = "Token-Histogram (eğitimsiz, deterministik)"`).
  - `baseline`: `(host, sourceIp)` bazlı entity korelasyonu (`group_alerts_baseline`).

## 5. 20 Yorum Sınırı ve Kısa Özet Kuralı
- Wazuh 5.0 `wazuh.case.comments` alanına **yalnızca `[incident_id]` + kısa özet + (varsa) karışık küme uyarısı** yazılır. Ayrıntılı agent izi ve tam kanıtlar `soc-ai-investigations/{id}-latest` içinde tutulur.
- `comments` sayısı **20'ye ulaştığında** insan analist notları silinmez; yalnızca en son otomatik yorum (`soc-ai-agent` veya `soc-ai-grouper`) yerinde güncellenir.

## 6. Karışık Küme Uyarısı
- Bir küme ≥ 4 farklı semantik alarm tipi içeriyor veya benign-benzeri (`mail_activity`, `tls_traffic`, `cron_job`, `av_activity`) ile saldırı-benzeri token'ları birleştiriyorsa `mixedClusterWarning = true` işaretlenir ve hem eklenti ekranında hem `wazuh.case` yorumunda/etiketinde (`mixed-cluster`) gösterilir.

## 7. Gruplama → Case Açma Akışı (`POST /api/grouping/run`)
- Ajan veya LLM beklemeden doğrudan `group_alerts` çıktısı önce `soc-ai-incidents` (tek doğru kaynak) indeksine yazılır, ardından anchor finding üzerinde `wazuh.case` otomatik açılır.
- Gruplama yorumu yalnızca `[incident_id]`, alarm sayısı, host listesi, zaman aralığı (`firstSeen - lastSeen`), en yüksek severity, ana alarm türleri ve (gerekiyorsa) karışık küme uyarısını içerir.
- **İdempotent tekrar çalıştırma:** Aynı gruplama tekrar çalıştığında ikinci case açılmaz, son otomatik yorum aynıysa yorum kopyalanmaz; mevcut `analystDecision`, `analystNote` ve analistin seçtiği `caseStatus` korunur.
- `wazuh.case` okuma/yazma hatasında incident kaybolmaz: `caseSyncStatus = "pending_retry"` yazılır ve `POST /api/cases/reconcile` ile tamamlanır (ajan izi olmayan incident'lar `sync_grouping_case` üzerinden yeniden senkronize edilir).

## 8. Küme Birleştirme (`mergedInto`) ve Çelişkili Karar Koruması
- Birleşen eski incident kayıtları **asla silinmez**: `mergedInto = <yeni_ID>` ve `caseStatus = "completed"` olarak işaretlenir; aktif listeden (`GET /api/incidents`) gizlenir (`GET /api/incidents/{id}` ve `?include_merged=true` ile hâlâ erişilebilir).
- Birleşen eski incident'ın Wazuh case'i **`status = "completed"`**, **`"merged"`** etiketi ve **`"[<eski_ID>] <yeni_ID> ile birleştirildi."`** yorumuyla idempotent olarak kapatılır (hata olursa `pending_retry` → `/api/cases/reconcile`).
- Eski analist kararı ve notu hem eski incident üzerinde korunur hem de yeni/birleşen incident'e (ve Wazuh case'ine) taşınır.
- Birleşecek mevcut incident'larda **çelişkili analist kararları** (`true_positive` vs `false_positive`) varsa **otomatik birleştirme yapılmaz**; her iki kayıt da açık kalır ve `mergeConflictWarning = true` + `mergeConflictReason` ile analiste uyarı gösterilir.
- Birleşen incident her zaman tüm üye alarmlar ve birleşen eski incident'lar arasındaki **en yüksek severity** değerini (`critical > high > medium > low`) korur ve `wazuh.case.severity` / `priority` alanlarını günceller.
