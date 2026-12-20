# AIT-ADS üzerinde ilk sonuçlar (russellmitchell)

*20 Aralık 2026. Önceki notlar: [agentic-mimari-arastirma.md](agentic-mimari-arastirma.md), [grup-onerileri-kontrol.md](grup-onerileri-kontrol.md).*

Sentetik veriden gerçek veriye geçtik. AIT-ADS'yi indirdik, en küçük senaryoyu (russellmitchell) ortak şemaya eşledik, gruplamayı etiketlerle ölçtük ve ajanı 3 gerçek olayda çalıştırdık.

## Nasıl tekrarlanır

1. Zenodo'dan `ait_ads.zip` (96,2 MB) ve `labels.csv` dosyalarını indirin: <https://zenodo.org/records/8263181>. MD5 değerleri sayfada yazıyor.
2. Zip'ten sadece `russellmitchell_wazuh.json` dosyasını açın (45 MB). Tüm zip açılınca 2,9 GB tutuyor.
3. `backend/` klasöründe şunları çalıştırın:
   - `python -m investigation.evaluate_ads --data <klasör>` (gruplama ölçümü, ~3 sn)
   - `python -m investigation.real_run --data <klasör>` (ajan, Ollama açık olmalı, ~7 dk)

Veri repoya eklenmedi.

## 1. Veriyi okurken çıkanlar

- **Kayıtların yarısı kopya.** 41.488 kaydın 18.978'i kopya: 9.186 Suricata uyarısı hem `eve.json` hem `fast.log` üzerinden iki kez geliyor, 4.844 Dovecot kaydı hem `mail.log` hem `mail.info` dosyasına yazılmış, 4.948 kayıt da aynı satırın tekrarı. Geriye **22.510** uyarı kalıyor. Kopyaları temizlemeden yapılan her sayım şişik çıkar.
- **Host bilgisi `agent.ip` alanında.** Bütün ajanların adı "wazuh-client", yani adlar ayırt etmeye yaramıyor. `predecoder.hostname` alanı kayıtların sadece bir kısmında var.
- **Etiketler sadece zaman aralığı.** `labels.csv` her saldırı aşamasının başlangıç ve bitiş zamanını veriyor. O aralıktaki her uyarı saldırı sayılıyor:
  - `network_scans` aşamasındaki 7 uyarının 7'si ve `cracking` aşamasındaki 8 uyarının 7'si **ClamAV güncellemesi**.
  - `dnsteal` aşamasında Dovecot giriş başarısı ve TLS uyarıları var.
  - Mert'in sonuçlarında bu aşamalarda duyarlılığın 0 çıkması bununla açıklanıyor: bu aşamalarda saldırıya ait bir uyarı yok, saldırı zaten bu IDS'lere görünmemiş.
- **Yetki yükseltme uyarıları seviye 3.** `su www-data:jhall` ve `sudo ... cat /etc/shadow` kayıtlarının hepsi seviye 3 ve kaynak IP'leri yok. Seviyeye bakan bir kural bunları kaçırır.

## 2. Gruplama ölçümü

İki doğruluk ölçüsü kullandık. **Kampanya** ölçüsünde bir senaryonun bütün aşamaları tek bir olay sayılıyor. **Aşama** ölçüsünde her aşama ayrı bir olay sayılıyor. Aşama dışındaki uyarılar hiçbir olaya ait değil.

| Yöntem | Grup | Açılacak grup | Saldırı grubuna karışan arka plan uyarısı | Kampanya F1 |
|---|---:|---:|---:|---:|
| Sadece zaman, 60 sn | 1.002 | 800 | 45 | 0,952 |
| Sadece zaman, 300 sn | 185 | 143 | 2.701 | 0,852 |
| Kurallar, 300 sn | 7.019 | 1.470 | 14 | 0,956 |
| Kurallar, 900 sn | 6.663 | 1.114 | 199 | 0,954 |
| **Kurallar, 900 sn + rutin imzalar susturuldu** | 14.422 | **72** | **0** | 0,957 |

- **F1 tek başına yanıltıcı.** Dirb ve WPScan aşamalarındaki 7.600 uyarı tek bir gruba düşüyor ve ikili ölçüyü neredeyse tamamen bu grup belirliyor. Bu yüzden bütün yöntemler 0,95 civarında çıkıyor. Asıl farkı "açılacak grup" ve "karışan arka plan" sütunları gösteriyor.
- **Rutin imzaları susturmak en büyük kazancı sağladı.** Saatlerin en az yarısında öten 4 imza bunlar: ClamAV güncellemesi, Dovecot giriş başarısı ve iki TLS uyarısı. Bu imzaların uyarıları silinmiyor, sadece başka uyarılarla bağlanmıyor. Analistin açacağı grup sayısı 1.114'ten 72'ye indi, saldırı grubuna hiç arka plan uyarısı karışmadı. Bu yöntem etiket kullanmadığı için canlı sistemde de aynı şekilde çalışır. SOC'lerde buna kural ayarı (tuning) deniyor.
- **Zincir kopuyor.** Kurallar keşif aşamasını (service_scans, dirb, wpscan) tek grupta topluyor. Ama 40 dakika sonraki yetki yükseltme uyarıları ayrı kalıyor: seviyeleri düşük, kaynak IP'leri yok. Ajanın işe yaradığı yer burası.

## 3. Ajan gerçek olaylarda

AIT-LDSv2 henüz indirilmediği için ajan, uyarıların içindeki log satırlarında arama yaptı. Bunlar Wazuh'un `full_log` alanı ve Suricata'nın akış bilgisi. 3 olay seçtik: en büyük saldırı grubu ve en büyük iki arka plan grubu. Her biri iki modda çalıştı (model Foundation-Sec-8B, bu bilgisayarda yerel).

| Olay | İçerik | Sadece uyarılar | Ajanlı | Arama | Süre |
|---|---|---|---|---:|---:|
| RM-01 | 7.734 uyarı: keşif (dirb, wpscan, servis taraması) | malicious / medium | malicious / medium | 4 | 58 sn |
| RM-02 | 19 uyarı: Dovecot geçersiz kullanıcı, "brute force" | malicious / medium | malicious / low, **kontrolden geçmedi** | 5 | 97 sn |
| RM-03 | 18 uyarı: APT paket güncellemesi | malicious / medium | **uncertain** / low | 5 | 65 sn |

**En önemli bulgu RM-01'de.** Ajan, saldırının hedefi olan intranet sunucusunun auth loguna baktı ve şu zinciri buldu:

- `su` ile `www-data` kullanıcısından `jhall` kullanıcısına geçiş,
- `wp-content/uploads` klasöründen `sudo` çalıştırma,
- `sudo` ile `/etc/shadow` okuma,
- root oturumu açılması.

Bu, web shell sonrasında tipik bir yetki yükseltme. Gruplama bu satırları kaçırmıştı, ajan buldu. **Ama model bu 6 satırı "normal aktivite lehine kanıt" listesine yazdı.**

Yani:
1. **Kanıt toplama çalışıyor.** Doğru host, doğru zaman, doğru satırlar.
2. **8B modelin yorumu güvenilir değil.** `www-data → su → sudo cat /etc/shadow` zinciri apaçık şüpheli, ama model "normal" dedi.
3. **Model ezbere "malicious" diyor.** Sadece uyarılara bakınca üç olayın üçüne de "malicious" dedi, ikisi arka plan. Ajanlı modda RM-03 "uncertain" oldu. RM-02'de model kendi listesine 2 saldırı ve 6 normal kanıt yazıp yine "malicious" dedi; kontrol bunu yakaladı ve rapor "unverified" kaldı.

Sentetik veride de aynı şeyi görmüştük. Gerçek veri bunu doğruladı.

## 4. Bundan çıkan öneriler

- **Kararı LLM'e bırakmayalım.** LLM kanıt toplasın ve özetlesin, karar analistte kalsın. SRS'teki "LLM açıklar, karar vermez" kuralı zaten bu.
- **Bilinen şüpheli kalıpları kodla işaretleyelim.** Örneğin web sunucusu kullanıcısı (`www-data`) ile `su`/`sudo`, `/etc/shadow` okuma, upload klasöründen komut çalıştırma. Ajanın bulduğu satırlar bu kurallardan geçsin, eşleşenler raporda "şüpheli" diye işaretlensin. Bu iş ucuz, açıklanabilir ve 8B modelin zayıf yerini kapatıyor. MITRE ATT&CK eşlemesi (T1548 sudo istismarı, T1003.008 /etc/shadow) RAG'ın da somut bir kullanım alanı olur.
- **Araç çağırabilen daha büyük bir model deneyelim.** Makalede en iyi sonuç Qwen3-30B ile alınmıştı. 8 GB ekran kartında 30B çalışmaz; GPU kiralamak ya da 8B sınıfında araç çağırabilen bir modeli (ör. Qwen3 8B) karşılaştırmak lazım. Bu bir indirme ve maliyet kararı, ekip vermeli.
- **AIT-LDSv2'den sadece gerekli logları alalım.** Senaryonun tamamı 17 GB, ama intranet sunucusunun auth, apache ve audit logları yeterli olabilir.

## 5. Sınırlar

- Tek senaryo ve 3 olay var. Bu bir ölçüm değil, ilk deneme.
- Etiketler zaman aralığından geldiği için gruplama ölçümü kaba bir tahmin.
- Ajanın aradığı loglar sadece uyarı üreten satırlar. Uyarı üretmeyen satırlar (ör. başarılı web istekleri) AIT-LDSv2 olmadan görünmüyor.
- Model sıcaklık 0 ve sabit seed ile çalıştı, ama tekrar çalıştırmalarda sonuç değişebiliyor. RM-02 ilk çalıştırmada "uncertain" çıkmıştı, ikincisinde "malicious".

## Dosyalar

- `backend/investigation/ait_ads.py`: AIT-ADS okuyucu, şemaya eşleme, kopya temizleme, etiketler
- `backend/investigation/grouping.py`: büyük veride çalışan gruplama, rutin imza tespiti, ölçüm
- `backend/investigation/evaluate_ads.py`: gruplama ölçümü → `outputs/ait_ads_russellmitchell_grouping.json`
- `backend/investigation/real_run.py`: ajanı gerçek olaylarda çalıştırma → `outputs/real/`
- `backend/investigation/export_mock.py`: sonuçları frontend mock'una aktarma
- Frontend: Investigations ekranının üst kısmı artık gerçek veriyi gösteriyor
