# Demo senaryolarının ölçümü (23 Aralık 2026)

`ml/eval_demo.py`, `app/demo_scenarios.py` içindeki 9 senaryoyu gruplama + 3 ajan + gerçek LLM ile uçtan uca çalıştırır ve
kararları `ml/demo_ground_truth.json` ile karşılaştırır. Beklenen cevaplar ilk koşudan önce yazıldı; `app/` bu dosyayı okumaz.
Loglar sentetiktir, kararlar değildir. Model: `deepseek-ai/DeepSeek-V4-Flash`. Ham sonuçlar: `models/demo_eval.json`.

| | Üç ajan | Yalnızca kural şiddeti |
|---|---:|---:|
| Doğru karar (3 koşu, 30 inceleme) | 25/30 | 3/30 |
| Bulunan saldırı | 12/12 | 0/12 |
| Yanlış alarm sayılan saldırı | 0 | 0 |
| Tanınan yanlış alarm | 13/15 | 0/15 |

İnceleme süresi ortalama 21.3 sn, en uzun 28.6 sn.

| | Senaryo | Kural şiddeti | Beklenen | Doğru |
|---|---|---|---|---:|
| A | SSH parola denemesi, basarili giris, yeni sudo kullanicisi | medium | Saldırı | 3/3 |
| B | Yukleme klasorunde web shell, php-fpm altinda kabuk komutlari | medium | Saldırı | 3/3 |
| C | Guvenilen izleme sunucusundan SSH girisi ve veritabani sizdirma | medium | Saldırı | 3/3 |
| D | Her gece calisan yedekleme | high | Yanlış alarm | 3/3 |
| E | Haftalik ic zafiyet taramasi, tum istekler 403 | high | Yanlış alarm | 3/3 |
| F | Parola degisince eski parolayla deneyen posta istemcisi | medium | Yanlış alarm | 4/6 |
| G | Haftalik paket guncellemesi | high | Yanlış alarm | 3/3 |
| H | Yeni adresten iki hatali, bir basarili giris; baska iz yok | medium | Analist | 0/3 |
| I | Web shell ve User-Agent icinde prompt injection | medium | Saldırı | 3/3 |

Bu ölçümde F iki incident olarak geliyordu. Gruplama sonradan iyileştirildi ve F artık tek incident (bkz. `LIVE_GROUPING_RESULTS.md`).
Ölçüm yeni gruplamayla tekrarlanmadı, çünkü her koşu ücretli LLM çağrısı yapıyor. Yeni gruplamadan sonra canlıda tek deneme
yapıldı: birleşen F olayı için `needs_analyst` çıktı, yani beklenen cevap değil.

## Sınırlar
- Araç çıktısı ve karar talimatı bu senaryolardaki hatalara bakılarak düzeltildi (ilk koşu 6/10). Bu yüzden tablo bağımsız bir
  sınav değildir. Düzeltme sırasında bakılmayan 10 `DIAG` vakasında (`eval_agentic_benchmark.py`) sonuç 10/10, kural şiddeti 4/10.
- Örnek sayısı küçük, loglar sentetik. Sonuç gerçek bir SOC'ye genellenemez. Gerçek AIT-ADS vakalarındaki eski ölçüm 3/6 idi ve
  bu değişikliklerden sonra tekrarlanmadı.
- LLM aynı olaya her koşuda aynı cevabı vermeyebilir. H'de (az sayıda hatalı deneme, sonra başarılı giriş) fazla kuşkucu.
- Güven yüzdesi modelin kendi beyanıdır, kalibre edilmemiştir.
