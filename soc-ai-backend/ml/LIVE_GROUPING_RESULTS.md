# Canlı gruplama kodunun ölçümü (23 Aralık 2026)

`app.grouper.group_alerts`, 8 AIT-ADS senaryosunda olay bazlı etiketlerle ölçüldü. LLM kullanılmaz. Bu ölçüm ilk kez **ham
alarmlarla** yapıldı: kaynak IP ve log metni canlı sistemdeki gibi kullanılıyor. Etiketlerin tamamı ham alarmlarla eşleşti.
Sayıların tamamı `models/live_grouping_eval.json` dosyasında.

| Yöntem | Saldırı F1, 8 senaryo | Eğitimde olmayan 2 senaryo | Ortalama olay sayısı | Saldırı olayına karışan normal alarm |
|---|---:|---:|---:|---:|
| **AlertBERT (yeni)** | **0,867** | **0,988** | 179 | 44 |
| AlertBERT (birleştirme adımından önce) | 0,72 | 0,970 | 184 | 44 |
| Token-histogram (modelsiz) | 0,716 | 0,960 | 170 | 67 |
| Kural: aynı host + IP, 2 dk ara | 0,867 | 0,988 | 279 | 28 |
| Kural: aynı host + IP, 30 dk ara | 0,866 | 0,988 | 146 | 292 |

**Kararlılık** (en eski 64 alarm okunmadığında aynı kalan çiftler, 4 küçük senaryo): AlertBERT 0,998-1,000.

## Nasıl okunmalı?
- **AlertBERT saldırıyı yakalamada basit kuraldan daha iyi değil, eşit.** Farkı dengede: 2 dakikalık kural aynı sonucu %56 daha
  fazla olayla verir, 30 dakikalık kural ise saldırı olaylarına yaklaşık 7 kat fazla normal alarm karıştırır.
- F1, içinde saldırı alarmı olan çiftleri sayar. Zararsız alarmların hangisinin birlikte olduğu veride etiketli değildir. Onların
  birlikte durmasını da hata sayan katı ölçüde (`f1_strict`) AlertBERT 0,685, 2 dk kuralı 0,717, 30 dk kuralı 0,578 alır.

## Ne değişti?
- Aynı host ve aynı kaynak IP'den gelen, aralarında en fazla 2 dakika olan kümeler birleşiyor. Saldırgan `dirb`den `wpscan`e
  geçince alarm türü değişiyor ve model tek saldırıyı ikiye bölüyordu. Süre yalnızca 6 eğitim senaryosuna bakılarak seçildi.
- Daha önce: sabit 128'lik parçalar yerine her alarm kendi çevresindeki 65 alarmlık pencereyle kodlanıyor. Model yeniden eğitilmedi.

## Saldırının tamamı görünüyor mu?
Saldırı birçok makineye yayılır, bu yüzden ortalama 9 olaya bölünür. Analist en büyüğünü açtığında "ilişkili olaylar" listesiyle
birlikte saldırı alarmlarının **%83-100'ünü** görür. Yetki yükseltme adımı, listedeki sıralama düzeltilince 8 senaryonun
2'si yerine **7'sinde** listeye girdi. Kalan senaryoda (wheeler) adım keşiften 10 saat sonra.

## Sınırlar
- Dört küçük senaryoda F1 0,66-0,85. Kayıp, saldırının farklı makinelere ve NAT arkasında farklı IP'lere dağılmasından geliyor.
- Kaynak IP'si olmayan alarmlarda (örneğin `sudo`) birleştirme adımı çalışmaz.
- `dnsteal` (günlere yayılan veri sızdırma) ölçülmedi.

## Tekrar çalıştırma
```
python ml/prepare_ait_raw.py --raw-dir ../data/ait_ads/raw --csv-dir <alerts_csv> --out-dir <klasör>
python ml/eval_live_grouping.py --data-dir <klasör>
```
