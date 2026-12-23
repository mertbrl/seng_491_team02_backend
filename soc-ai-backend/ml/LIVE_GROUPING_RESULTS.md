# Canlı gruplama kodunun ölçümü (23 Aralık 2026)

`app.grouper.group_alerts` fonksiyonu, olay bazlı AIT-ADS etiketleriyle 8 senaryoda ölçüldü. Yöntem ve sınırlar
`eval_live_grouping.py` içinde, ayrıntılı sayılar `models/live_grouping_eval.json` dosyasında.

| Yöntem (8 senaryo ortalaması) | F1 | Bir saldırının dağıldığı grup | Saldırı grubuna karışan normal alarm | Yetki yükseltme keşifle aynı grupta |
|---|---:|---:|---:|---:|
| AlertBERT | 0,573 | 8,9 | 45 | 0/8 |
| Token-histogram | 0,675 | 6,1 | 72 | 0/8 |
| Baseline (host + IP) | 0,612 | 4,8 | 927 | 8/8 |
| Aynı host, 15 dk ara | 0,597 | 5,9 | 859 | 0/8 |

**Kararlılık:** En eski 64 alarm okunmadığında aynı kalan alarm çiftlerinin oranı (4 küçük senaryo):
AlertBERT 0,57–0,99, histogram 0,95–1,00. Neden: AlertBERT alarmları 128'lik sabit parçalara bölüyor.

**Okuma:** AlertBERT en temiz grupları üretiyor ama saldırıyı en çok o bölüyor. Histogram daha yüksek F1 veriyor ve
daha kararlı. Hiçbir pencereli yöntem 40+ dakika sonraki yetki yükseltmeyi keşifle bağlamıyor.

**Sınırlar:** AlertBERT 8 senaryonun 6'sında eğitildi, yani bu ölçüm onun lehine. CSV'de saldırgan IP'si ve ham log yok.
F1, etiketsiz alarmların her birini ayrı olay sayar; bu yüzden normal alarmların kendi aralarında gruplanması da
kesinliği düşürür. Yöntemler arası fark, tek başına F1'den daha anlamlıdır.
