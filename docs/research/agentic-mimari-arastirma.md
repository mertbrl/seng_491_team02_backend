# Yeni mimari için araştırma notları (19 Aralık 2026)

Grupta önerilen akış için kaynak taraması ve küçük bir prototip:
Wazuh/Suricata uyarıları → gruplama → agentic investigation → yerel LLM raporu.

Kaynakların çoğu preprint. Bazı uzun sayfaların sonları özet üzerinden okundu; öyle olan sayılar
aşağıda "özetten" diye işaretli. Sonuç almadan önce makalenin kendisinden kontrol edin.

## Kısaca

1. **Bu fikrin neredeyse aynısı yayımlanmış.** Eilertsen ve ark. (arXiv 2604.25846), AIT log verisinde, LLM'in hazır
   sorgu listesinden seçim yaptığı bir agent kurmuş. Ajansız modelin saldırı örneklerinde **%0** doğru, ajanlı
   akışın ortalama **%93** doğru olduğunu raporluyor. Kodları açık.
2. **Bizim veri kombinasyonumuz da kullanılmış.** ALERT-BENCH (arXiv 2612.08243), AIT-LDSv2 loglarını Wazuh'a
   tekrar oynatıp AIT-ADS ile etiketlemiş. Ana senaryo russellmitchell: 1.247 uyarı.
3. **Foundation-Sec-8B, Ollama'da araç çağıramıyor** (bizde denendi: `does not support tools`). Ya hazır sorgu
   menüsü ve JSON kullanılacak, ya da araç çağırabilen başka bir model seçilecek.
4. **AlertBERT GPL-3.0 lisanslı** ve hedef sistemin uyarılarıyla eğitilmesi gerekiyor. Gürültülü ayarların bir
   kısmında basit "zaman farkı" yöntemi ondan daha iyi.
5. **Wazuh 5.0, 15 Aralık 2026'da çıktı.** Case Management var ama case tek bir bulgudan açılıyor. Çok uyarıyı bir
   case'e programla bağlayan bir API belgelerde yok. AI Assistant Ollama'ya bağlanabiliyor ama araç çağırabilen
   model istiyor.
6. **Bizim prototipte** 8B model logları iyi aradı ama zararsız olayları yine de "saldırı" diye işaretledi (aşağıda).

## 1. Agentic investigation makaleleri

### Eilertsen, Mavroeidis, Grov – "Towards Agentic Investigation of Security Alerts" ([arXiv 2604.25846](https://arxiv.org/html/2604.25846))
- **Roller:** Investigator LLM (en fazla 4 hazır sorgu + isteğe bağlı 1 serbest SELECT + grep seçer),
  Summary LLM (özet + 0-1 güven), Verdict LLM (malicious / benign / uncertain / devam et).
- **Döngü:** En fazla 2 tur. Sorgular kodla çalışıyor, zaman aralığıyla sınırlı, 1-5 satır dönüyor.
- **Araçlar:** Suricata özeti, SID'ler, en çok görülen kaynak/hedef IP'ler, HTTP yolları, regex, auth/syslog
  üzerinde grep.
- **Veri:** AIT-LDS **V1.1**, tek senaryo, uydurulmuş bir "şüpheli davranış" uyarısı. Saldırı ve normal birer
  30 dakikalık pencere.
- **Modeller:** GPT-5-mini, Claude 3 Haiku, yerel qwen3:30b ve gemma3:27b. 7-8B model denenmemiş. Her model her
  pencerede 100 kez çalıştırılmış.
- **Sonuç:** Ajansız modelin saldırı penceresinde doğruluğu tüm modellerde %0. Ajanlı akışta Qwen3-30B saldırıda %95,
  normalde %85 doğru. Gemma3-27B normal pencerenin %48'inde "uncertain" demiş.
- **Kod:** https://github.com/Rub3cula/CyberHunt2025/ (içeriğini açmadım).
- **Eksik:** Prompt injection sadece "risk" olarak geçiyor. Kanıt doğrulama adımı yok.

### ALERT-BENCH – "Benchmarking LLM Agents for SOC Alert Triage" ([arXiv 2612.08243](https://arxiv.org/abs/2612.08243))
- Tek agent. Wazuh'a MCP ile bağlanan 4 araç: `get_wazuh_alerts`, `search_security_events`,
  `get_wazuh_alert_summary`, `analyze_alert_patterns`.
- **Veri:** AIT-LDSv2 Wazuh'a tekrar oynatılmış, AIT-ADS ile etiketlenmiş. russellmitchell senaryosunda 1.247 uyarı
  (225 saldırı), wardbeck'te 417 (özetten).
- **Bulgular:**
  - Hiçbir yöntem her yerde en iyi değil.
  - Model bir kararı "kendini gözden geçirip" değiştirdiğinde, değişen kararların %86'sı aslında önceden doğruydu.
  - Sorgu boş döndüğünde saldırılar daha sık kaçırılıyor.
  - Başarılı Dovecot girişleri gereksiz yere yükseltilmiş.
- Küçük yerel model denenmemiş, kod linki bulunamadı.

### CORTEX ([arXiv 2510.00311](https://arxiv.org/abs/2510.00311))
- Orkestratör, davranış analizi, iş akışına özel kanıt toplayan ajanlar ve karar ajanından oluşuyor.
- Uyarı türüne göre **sabit oyun kitapları (playbook)** ve sabit eşikler kullanıyor.
- Tek ajanlı ReAct'e göre F1 0,66'dan 0,78'e çıkıyor, yanlış pozitif oranı %24,9'dan %14,2'ye iniyor. Buna karşılık
  3,4 kat daha yavaş ve 5,7 kat daha fazla token kullanıyor.
- Veri kapalı, büyük model kullanılmış.

### Bizim için dersler
- **Serbest ReAct yerine sabit menü ve az sayıda tur.** Küçük modelde daha güvenli.
- **Her sorgu bir deftere (ledger) yazılmalı,** boş sonuçlar da. Boş sonuç kanıt değildir.
- **"Kendini gözden geçirme" adımı ölçmeden eklenmemeli.**
- **Değerlendirme:** Aynı model ve prompt ile "sadece uyarılar" ve "ajanlı" karşılaştırması yapılmalı. Her pencere
  ve olay için doğruluk ve izlenen yol (trajectory) kaydedilmeli.

## 2. Gruplama: AlertBERT ve AIT-ADS-A

([arXiv 2602.06534](https://arxiv.org/html/2602.06534v1), [github.com/ait-aecid/AlertBERT](https://github.com/ait-aecid/AlertBERT))
- **Yöntem:** Masked language model ile uyarı gösterimi öğreniliyor, sonra zaman ve benzerliği birleştiren bir
  mesafeyle gruplanıyor. Online da çalışabildiği söyleniyor.
- **Lisans: GPL-3.0.** Kodu doğrudan bizim koda katarsak bizim kodun da GPL olması gerekebilir. Ayrı bir servis olarak
  çalıştırmak ya da sadece karşılaştırma için kullanmak daha güvenli. Hocaya sorulmalı.
- **Kurulum:** pip'te olmayan `graph-tool` kütüphanesini istiyor. Model hedef sistemin uyarılarıyla eğitiliyor;
  hazır checkpoint olup olmadığı belli değil.
- **AIT-ADS-A:** Repo içinde geliyor. Senaryolar gürültü ve saldırı parçalarına bölünüp gün bazında yeniden
  birleştirilmiş. Ham uyarı yok. Etiket üç seviyeli: olay etiketi, saldırı aşaması ve saldırı kimliği.
- **Sonuçlar (makro AUC, özetten):**
  - "simul-attacks" ayarında AlertBERT 0,926, zaman farkı yöntemi 0,820.
  - "more-noise-2" ayarında AlertBERT 0,936, zaman farkı 0,973. Yani basit yöntem daha iyi.
  - Orijinal AIT-ADS üzerinde sonuç yok.
- **Benim çıkarımım:** AIT-ADS-A'da uyarılar yeni günlere taşındığı için zaman damgaları AIT-LDSv2 ham loglarıyla
  büyük ihtimalle eşleşmez. Yani AIT-ADS-A gruplama deneyi için uygun, agent'ın ham log araması için değil.
  Repoda doğrulanmalı.

## 3. Veri: AIT-LDSv2 boyutları

([Zenodo 5789064](https://zenodo.org/records/5789064))
- **Açılmış boyutlar (Zenodo kaydı):** russellmitchell 17 GB; fox ve wardbeck 26 GB; harrison ve shaw 27 GB;
  wheeler 30 GB; wilson 39 GB. santos için başka bir listede 14 GB yazıyor; kayıtlar arasında küçük çelişkiler var.
- **AIT-ADS** ise toplam 96,2 MB.
- **Öneri:** İlk sürüm için tek ve küçük bir senaryo seçilsin. russellmitchell hem az tarama içeriyor hem de
  ALERT-BENCH'te kullanılmış. Tamamını değil, sadece auth, apache, dns ve suricata loglarını indirmek yeterli olabilir.
- Bu bilgisayarda yaklaşık 10 GB boş yer var, yani bir senaryo bile sığmayabilir. Harici disk ya da sunucu gerekir.

## 4. Wazuh 5.0

([duyuru](https://wazuh.com/blog/introducing-wazuh-5-0-0/), [Case Management](https://documentation.wazuh.com/current/getting-started/use-cases/case-management.html), [Dashboard ayarları](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/wazuh-dashboard-configurations.html), [quickstart](https://documentation.wazuh.com/current/quickstart.html))
- **Sürüm:** 15 Aralık 2026'da çıktı, yani 4 gün önce. Sürüm notlarında bir yerde "henüz çıkmadı" ifadesi de var.
  Çok yeni olduğu için hata riski yüksek.
- **Case Management:**
  - Case, tek bir bulgunun (finding) detayından açılıyor.
  - Alanlar: başlık, durum, önem; isteğe bağlı açıklama, öncelik, TLP ve etiketler.
  - Durumlar: Active, Acknowledged, Completed, Audit, Error, Deleted.
  - Veri indexer'da tutuluyor.
  - **Birden çok uyarıyı bir case'e bağlayan ya da case oluşturan bir REST API belgelerde yok.**
    Ekipteki "doğrulanmalı" notu çok yerinde.
- **AI Assistant:** Claude ve OpenAI uyumlu servisleri, bu arada Ollama'yı da destekliyor. Ama model araç çağırabilmeli,
  bu yüzden Foundation-Sec bununla çalışmaz.
- **Eklenti geliştirme:** Wazuh 5 dashboard'u OpenSearch 3 tabanlı. Resmi bir dashboard eklentisi geliştirme rehberi
  bulamadım.
- **Donanım (tek sunucu, 1-25 agent):** 4 vCPU, 8 GB RAM, 120 GB disk. 64-bit Linux gerekiyor. Bu dizüstü
  bilgisayarda modelle birlikte çalıştırmak zor olur.

## 5. Prototip ve sonuçları

Kod: `backend/investigation/`. Ayrıntılar onun README dosyasında. Mock arayüzde "Investigations" ekranı var.

**Önemli:** Veri sentetik; senaryoyu ben yazdım. Sonuçlar yöntemin başarısını değil, ne tür sorunlarla
karşılaşacağımızı gösteriyor.

| Sürüm | Sadece uyarılar | Ajanlı |
|---|---|---|
| v1: önce karar, serbest kanıt numarası | 1/3 doğru | 1/3 doğru, 2 rapor kontrolden geçemedi |
| v2: kanıt numarası sadece var olanlardan, auth log'da IP araması, iki açıklamayı karşılaştır | 1/3 | 1/3 |
| v3: karar en sona, iki tarafın kanıtı önce | 1/3 | 1/3 |
| v4: aynı satır tek numara, karar kendi kanıtıyla çelişmesin | 1/3 | 1/3 doğru + 1 "uncertain" |

Doğru olan hep saldırı olayıydı. Model iki zararsız olaya da çoğunlukla "malicious" dedi.

**Gözlemler:**
- Ajan doğru satırları buldu: kullanıcının sonunda başarılı girişi ve admin'in anahtarla girişi. Model bunları
  "normal aktivite" tarafına da yazdı, ama yine "saldırı" kararı verdi.
- Uyarılar tek başına verildiğinde model her şeye "saldırı" dedi. Bu, ALERT-BENCH'teki Dovecot gözlemine benziyor.
- JSON şemasıyla sadece var olan kanıt numaralarına izin vermek, uydurma numaraları tamamen bitirdi.
- Bir rapor özet olarak sadece "Incident INC-03" yazdı; kontrol bunu yakalamıyor.
- Süre: çalıştırma başına 11-78 saniye.

**Tasarım için sonuç:** Bu 8B modelle LLM'e "karar" verdirmek yerine kanıt toplatmak ve düzenletmek daha doğru. Kararı
analist ya da sabit bir kural versin. Bu, SRS'teki "LLM açıklar, karar vermez" kuralıyla da uyumlu. Ya da daha büyük
ve araç çağırabilen bir model denenmeli. Makaledeki Qwen3-30B iyi sonuç vermiş, ama 8 GB VRAM'e sığmaz.

## 6. Önerilen ilk sürüm

1. Bir AIT-LDSv2 senaryosu (örneğin russellmitchell) ve aynı senaryonun AIT-ADS uyarıları.
2. Kural tabanlı gruplama: ortak dış IP, aynı host, zaman penceresi. Her bağlantının bir gerekçesi olsun.
3. Hazır sorgu menüsü + JSON ile seçim + en fazla 2 tur + defter.
4. Rapor: kanıt numaraları sadece defterdekilerden; zaman, IP ve tutarlılık kontrolü.
5. Değerlendirme: "sadece uyarılar" ve "ajanlı" karşılaştırması, çok olay ve tekrarlı çalıştırma.
6. Sonra: AlertBERT karşılaştırması (lisans netleşince), Wazuh entegrasyonu.

## 7. Açık sorular (ekip ve hoca için)
- Mimari değişikliği hoca onaylıyor mu? SRS ve SDD nasıl güncellenecek?
- Hangi model kullanılacak? Foundation-Sec (araç çağıramıyor, karar vermede zayıf) mı, araç çağırabilen başka bir model mi?
  Hangi GPU'da çalışacak?
- AlertBERT'in GPL lisansı projeye uygun mu?
- AIT-LDSv2 için disk/sunucu nereden bulunacak?
- Wazuh 5.0'ın Case Management'ı yetmezse case'ler kendi veritabanımızda mı tutulacak?
