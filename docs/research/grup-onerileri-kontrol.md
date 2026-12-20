# Gruptaki yeni mimari önerisi: iddiaların kontrolü ve başlangıç planı

*20 Aralık 2026. [agentic-mimari-arastirma.md](agentic-mimari-arastirma.md) dosyasının devamıdır.*

Gruptaki mesajlarda geçen iddiaları kaynaklarla tek tek kontrol ettim ve kodlamaya başlamak için ortak bir veri şeması yazdım. Sayılar `backend/investigation/` içindeki sentetik senaryodan geliyor. Gerçek veride ölçülmedi.

## 1. İddialar

| Gruptaki iddia | Durum | Açıklama |
|---|---|---|
| "NetworkX direkt korelasyon çıkarıyor" | **Yanlış** | NetworkX bir graf kütüphanesi. Hangi uyarının hangisine bağlanacağını bilmiyor; bağlantıları bizim yazdığımız kurallar belirliyor. NetworkX sadece birbirine bağlı parçaları buluyor (`connected_components`). Bkz. bölüm 2. |
| "O zaman sadece agentic kalıyor, bitirme için çok kolay olur" | **Kısmen** | Gruplama kurallarını yazmak, eşikleri ayarlamak ve AIT-ADS etiketleriyle ölçmek ayrı bir iş. Asıl derinlik ise değerlendirmede: kurallar mı, AlertBERT mü, ajanlı mı, ajansız mı? |
| "AlertBERT'in hazır sonuçlarını alıp entegre ederiz" | **Zor** | Kod GPL-3.0 lisanslı. Hedef uyarılarla eğitilmesi gerekiyor ve `graph-tool` istiyor (Windows'ta kurulması zor). Bazı gürültülü ayarlarda basit zaman farkı yöntemi daha iyi sonuç veriyor. Hazır, indirilip takılan bir model yok. |
| "AIT-ADS-A daha yeni bir sürüm" | **Kısmen** | Daha yeni, ama yeni gözlenmiş veri değil. AIT-ADS'nin aynı anda olan saldırılar ve ek gürültüyle **çoğaltılmış** hâli. AlertBERT deposunun içinde geliyor ve ham loglarla eşleşmiyor. Ana veri AIT-ADS olmalı. |
| "Wazuh Case Manager'ı kullanırız, AI'ı da var, bizimki beleş" | **Dikkat** | Case Management var, ama resmi belgelere göre case **tek bir bulgunun** detay ekranından açılıyor. Birden çok uyarıyı tek case'e bağlama ya da case'i API ile açma belgelerde yok. Wazuh AI Assistant'ın kılavuzu ücretli Gemini anahtarı öneriyor, soru ve sonuç dışarı gidiyor, model araç çağırmayı desteklemek zorunda. Yani "beleş ve yerel" olan bizim çözümümüz. Bu iyi bir fark ama Wazuh'un kendi AI'ı bizim modelimizle çalışmaz (Foundation-Sec araç çağıramıyor). |
| "Wazuh Dashboard eklentisi olarak çıkarabiliriz" | **Mümkün ama riskli** | Wazuh 5.0 paneli OpenSearch Dashboards 3.x üzerine kurulu. Eklentiler sürüme bağlı derleniyor (Node 22, yarn). Resmi bir eklenti yazma kılavuzu bulamadım, sadece kaynak kodu ve topluluk notları var. Sürüm 15 Aralık'ta çıktı. |

**Öneri:** Ürünü önce kendi React panelimizle uçtan uca çalıştıralım. Wazuh eklentisini ve Case Management bağlantısını ikinci dönemde, küçük bir denemeyle doğrulayıp ekleyelim. Eklenti çalışmazsa bile sistemin geri kalanı ayakta kalır.

## 2. NetworkX ne yapar, ne yapmaz: küçük deney

Aynı 27 uyarıyı (1 saldırı, 2 zararsız olay, gürültü) dört yöntemle grupladım (`python -m investigation.graph`).

| Yöntem | Grup | Kesinlik | Duyarlılık | F1 | Yanlış birleştirme |
|---|---:|---:|---:|---:|---:|
| Sadece zaman, 300 sn | 10 | 0.926 | 0.61 | 0.735 | 4 |
| Sadece zaman, 900 sn | 2 | 0.317 | 1.0 | 0.481 | 177 |
| Varlık grafı (uyarı–IP–host bağları) | 3 | 0.678 | 1.0 | 0.808 | 39 |
| Kurallar + NetworkX | 10 | 1.0 | 1.0 | 1.0 | 0 |

- **Varlık grafı** (öneri metnindeki "uyarı, IP ve host düğümleri") her uyarıyı sunucusuna bağladığı için, aynı sunucudaki gürültüyü saldırıya kattı. NetworkX'e graf vermek tek başına yetmiyor.
- **Kurallar** (zaman penceresi, dış IP ortaklığı, aynı host + en az seviye 4) doğru ayırdı. Ama sentetik veriyi bu kurallara göre ben yazdım, bu yüzden 1.0 anlamlı değil. Gerçek ölçüm AIT-ADS ile yapılmalı.
- Ders: **İşin zor kısmı kuralları seçmek ve ölçmek.** Bitirme projesinin derinliği de buradan gelir.

## 3. Ortak veri şeması (pazar için)

Herkes kendi parçasını aynı şekle göre yazsın diye `backend/investigation/contracts.py` dosyasını ekledim. Pydantic modelleri:

| Model | Kim üretir | Kim kullanır |
|---|---|---|
| `Alert` | Veri alma / normalize etme | Gruplama |
| `Incident` | Gruplama | Ajan, panel |
| `ToolStep` | Ajanın arama araçları | Kanıt kontrolü, panel |
| `Report` | LLM | Panel, analist |
| `Investigation` | Ajan | Veritabanı, panel |

Alanlar, öneri metnindeki ortak olay şemasıyla aynı (`event_id`, `timestamp`, `source`, `src_ip`, `rule_id`, `severity`, `raw_event`...). Prototipin uyarıları ve kayıtlı 6 çıktısı bu şemadan geçiyor; bunu test ediyor (22 test geçti).

**Eksik:** AIT-ADS'nin gerçek alan adları. Veri seti bu bilgisayarda yok. Kaynaklara göre bilinenler:
- `ait_ads.zip` 96,2 MB. Her senaryo için `<senaryo>_wazuh.json` (Wazuh ve Suricata birlikte) ve `<senaryo>_aminer.json` dosyaları, ayrıca saldırı aşamalarının başlangıç ve bitiş zamanlarını veren `labels.csv` var.
- Senaryolar: fox, harrison, russellmitchell, santos, shaw, wardbeck, wheeler, wilson. En küçüğü russellmitchell (45.544 uyarı).
- Aşamalar: network_scans, service_scans, wpscan, dirb, webshell, cracking, reverse_shell, privilege_escalation, service_stop, dnsteal.
- Veri CC BY 4.0, depo kodu GPL-3.0.

Veri indirildiğinde ilk iş: bir Wazuh ve bir Suricata kaydını açıp `Alert`'e eşleyen fonksiyonu yazmak.

## 4. Önerilen ilk sürüm ve iş bölümü

İlk çalışan sürüm: **russellmitchell senaryosu → kurallarla gruplama → sabit adımlı ajan (hazır sorgulardan seçim) → yerel LLM raporu → React panel.** AlertBERT, Wazuh eklentisi ve Case Management sonra.

| Parça | İş | Bağımlılık |
|---|---|---|
| Veri | AIT-ADS'yi indir, `Alert`'e eşle, zaman sırasıyla tekrar oynat | Yok, ilk başlayacak iş |
| Gruplama | Kurallar + NetworkX, `labels.csv` ile ikili kesinlik/duyarlılık | `Alert` |
| Ajan döngüsü | Koordinatör, hangi aramanın ne zaman yapılacağı | `Incident`, `ToolStep` |
| Arama araçları + kanıt kontrolü + rapor | AIT-LDSv2 alt kümesinde arama, kanıt doğrulama, RAG | `Incident` |
| Panel | Uyarı, olay ve inceleme ekranları (mock hazır) | `Investigation` |
| Değerlendirme | Ajanlı ve ajansız rapor karşılaştırması | Hepsi |

Kişi ataması ekibin kararı. Utku için öneri: arama araçları, kanıt kontrolü ve rapor (prototip ve Foundation-Sec denemeleri zaten bunları kapsıyor).

## 5. Hocaya ve ekibe sorulacaklar

1. Mimari değişikliği (sınıflandırma yerine gruplama + ajan) SRS/SDD'ye nasıl yansıtacağız? Jüri 10 Ocak'ta belgeye göre bakacak.
2. Ajan için hangi model? Foundation-Sec araç çağıramıyor. Ya hazır sorgulardan JSON ile seçim yapan sabit akış (prototipteki gibi), ya da araç çağırabilen bir model (ör. Qwen3 8B) denenmeli. İkincisi indirme ve deneme gerektiriyor.
3. AIT-LDSv2'nin bir senaryosu 14–39 GB. Kimin bilgisayarına ya da hangi sunucuya inecek? Sadece gerekli log dosyaları mı alınacak?
4. Wazuh eklentisi zorunlu mu, yoksa "zaman kalırsa" mı?

## Kaynaklar

- Wazuh 5.0 sürüm notları: <https://documentation.wazuh.com/current/release-notes/release-5-0-0.html>
- Wazuh Case Management: <https://documentation.wazuh.com/current/getting-started/use-cases/case-management.html>
- Wazuh AI Assistant: <https://documentation.wazuh.com/current/proof-of-concept-guide/investigating-security-data-ai-assistant.html>
- Wazuh 5.x paneli (OpenSearch Dashboards 3.x): <https://documentation.wazuh.com/5.0-beta/transitioning-from-4x-to-5x/wazuh-dashboard.html>
- Wazuh panel eklentileri deposu: <https://github.com/wazuh/wazuh-dashboard-plugins>
- AIT-ADS deposu: <https://github.com/ait-aecid/alert-data-set>
- AIT-ADS verisi (Zenodo): <https://zenodo.org/records/8263181>
- AIT-ADS makalesi: <https://arxiv.org/abs/2308.12627>
- AlertBERT: <https://arxiv.org/abs/2602.06534>, <https://github.com/ait-aecid/AlertBERT>
- NetworkX bağlı bileşenler: <https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.components.connected_components.html>
