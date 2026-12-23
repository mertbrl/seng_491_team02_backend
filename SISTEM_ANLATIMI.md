# Sistemimiz nasıl çalışıyor?

SENG 491 Team 02, SOC Investigations

## Hangi sorunu çözüyoruz?

Bir güvenlik merkezinde (SOC) çalışan analistin önüne gün boyu alarm düşer. Bunların çoğu saldırı değildir: gece çalışan yedekleme,
haftalık güvenlik taraması, parolasını değiştirip telefonunu güncellemeyi unutan bir çalışan. Analist yine de her birini açar, loglara
bakar ve "bu normal mi?" sorusunu yanıtlar. Yorulan analist gerçek saldırıyı da gözden kaçırabilir.

Kuralın verdiği önem derecesi de her zaman yardımcı olmaz. Demomuzda "yüksek" önemli üç olay zararsız, dört gerçek saldırı ise yalnızca
"orta" önemli görünüyor.

Eklentimiz Wazuh'un içinde çalışır ve analistin elle yapacağı ön araştırmayı hazırlar: ilgili alarmları bir araya getirir,
logları araştırır, kanıtlarını gösterir ve bir değerlendirme yazar. **Kararı analist verir.**

## Bir alarmın yolculuğu

Wazuh ve Suricata alarm üretir. Arka plandaki servisimiz her 10 saniyede yeni alarm var mı diye bakar ve onları **olaylara** ayırır. Demoda 138 alarm
9 olaya iner. Bu adım yapay zekâ servisine istek göndermez, yani ücretsizdir.

Otomatik inceleme açıksa her olay üç ajana gider. İnceleme ortalama 21 saniye sürer ve yaklaşık 0,0025 dolar tutar. Günde en fazla 30
olay otomatik incelenir. Analist sonucu eklentide görür; aynı olay Wazuh'un kendi Case Management ekranında da vaka olarak durur.

## Hangi parça ne yapıyor?

| Parça | Görevi | Yapay zekâ mı? |
|---|---|---|
| **Wazuh** | Makinelerden log toplar, kurallarıyla alarm üretir, hepsini saklar | Hayır |
| **Alarm okuyucu** | Wazuh ve Suricata alarmlarını ortak bir biçime çevirir | Hayır |
| **AlertBERT** | İlgili alarmları tek olayda toplar | Evet, bizim eğittiğimiz küçük model |
| **Hızlı bilgiler** | Başarısız ve başarılı deneme, kullanıcı ve tekrar sayılarını çıkarır | Hayır, düz kod |
| **Planlama ajanı** | Neye bakılacağını belirler | Evet, dil modeli |
| **Kanıt toplama ajanı** | Wazuh'ta arama yapıp kanıt toplar | Evet, dil modeli ve 5 araç |
| **Kanıt kontrolü** | Gösterilen kayıt gerçekten var mı ve bu olaya mı ait, bakar | Hayır, düz kod |
| **Doğrulama ajanı** | Değerlendirmeyi ve gerekçesini yazar | Evet, dil modeli |
| **Otomasyon** | Yeni olayları sıraya koyar, günlük sınırı ve maliyeti takip eder | Hayır |
| **Wazuh eklentisi** | Hepsini analiste gösterir, kararını kaydeder | Hayır |

## Üç ajan, üç ayrı görev

Ajan derken, belirli bir görevi olan ve gerektiğinde araç kullanan bir dil modelini kastediyoruz. Üçü de aynı modeli kullanır
(DeepSeek-V4-Flash), ama görevleri farklıdır.

**1. Planlama ajanı.** Olaya bakar ve bir varsayım kurar: "Bu bir parola denemesi olabilir; önce başarılı giriş var mı diye bakılmalı."

**2. Kanıt toplama ajanı.** Asıl araştırmayı yapar. Beş aracı vardır:
- olaydaki alarmları getirir,
- aynı IP'nin diğer kayıtlarına bakar,
- makinede o sırada başka ne olduğuna bakar,
- aynı kaynağın son 30 günde ne yaptığını özetler,
- bir kaydın gerçekten var olup olmadığını sorgular.

**3. Doğrulama ajanı.** Değerlendirmeyi yazar: muhtemel saldırı, muhtemel yanlış alarm veya analist kararı gerekli. Ondan önce araya
normal kod girer ve gösterilen her kanıtı Wazuh'ta tek tek arar. Bulunamayan ya da başka bir olaya ait olan kayıt elenir. Dil modelleri
bazen olmayan şeyler uydurduğu için bu adım bize göre sistemin en önemli parçası.

Neden tek ajan değil? Araştıran ile karar veren ayrı olunca, karar yalnızca doğrulanmış kanıtlara dayanır ve hangi adımda ne yapıldığı
ekranda izlenebilir. Tek ajanla karşılaştırmalı bir ölçüm yapmadık; bu bir tasarım tercihi.

Ajanlardan ayrı iki yardımcı daha var. Bunlar yalnızca analist isteyince çalışır: olayı sade bir dille anlatan **"Detaylı açıkla"** ve
olay hakkında soru sorulabilen **sohbet**.

## AlertBERT'i neden kullandık?

138 alarmı tek tek dil modeline sormak yavaş ve pahalı olurdu. Önce ilgili alarmları birleştiren ucuz bir adıma ihtiyacımız vardı.

AlertBERT, 2026'da yayımlanan bir makaledeki fikirdir. Alarm türlerinin sırasını ve zamanını, bir dilin kelimeleri gibi öğrenir; birbirine
benzeyen dizileri gruplar. Metin yazmaz, karar vermez. Bizdeki sürüm yaklaşık 28 bin parametreli, işlemcide çalışan küçük bir model. Onu şu
beklentiyle seçtik: IP adresi yoksa veya aynı anda birkaç saldırı varsa basit kurallar yetmez.

**Sonra bu beklentiyi test ettik ve bizim sürümümüzde doğrulanmadı.** Gerçek saldırı senaryoları içeren AIT-ADS veri setinde AlertBERT'i
"aynı makine ve aynı IP'den en fazla 5 dakika arayla gelen alarmlar tek olaydır" kuralıyla karşılaştırdık:

| 8 senaryo ortalaması | AlertBERT | 5 dakikalık kural |
|---|---:|---:|
| Saldırıyı doğru gruplama (F1) | 0,867 | 0,867 |
| Analistin önüne gelen olay | 179 | 187 |
| Saldırı olayına karışan normal alarm | 44 | 46 |

**AlertBERT olayları hem az hem temiz tutuyor.** 2 dakikalık kural aynı başarı için %56 daha fazla olay çıkarıyor (279'a karşı 179).
30 dakikalık kural ise saldırı olaylarına yaklaşık 7 kat fazla normal alarm karıştırıyor (292'ye karşı 44). Süresi iyi seçilmiş
5 dakikalık kural, tabloda görüldüğü gibi AlertBERT'e çok yakın.

Aynı anda iki saldırı, 2-6 kat gürültü, gizli IP ve ortak IP ile zorlaştırılmış testlerde de basit kuralı anlamlı biçimde geçemedi.
Saldırıya uğrayan makinede hem yoğun gürültü hem ortak IP varken geride kaldı.

Bundan çıkardığımız sonuç: **gruplama adımı sistem için gerekli, AlertBERT'in kendisi şart değil.** Alarmları gruplamadan ajanları
çalıştıramayız; ama bu işi basit ve açıklaması kolay bir kural da yapabilir.

### Eğitimimiz neden yetersiz kaldı?

Makalenin yazarları kodlarını ve eğitilmiş modellerini açık paylaşıyor. Bizimkiyle yan yana koyunca fark görülüyor:

| | Bizim AlertBERT | Makaledeki AlertBERT |
|---|---:|---:|
| Eğitim adımı | yaklaşık 330 | 60.000 |
| Tek seferde gördüğü alarm | 128 | 4.096 |
| Alarm türü | 20 genel kategori | 68 ayrı tür |
| Katman | 2 | 1 |
| Eğitim süresi | 50 saniye | belirtilmemiş |

Yani sorun büyük ihtimalle modelin küçüklüğü değil: yazarların modeli de tek katmanlı. Biz modeli çok kısa eğittik ve alarmları fazla
genel kategorilere topladık. Büyük senaryolarda saldırı alarmlarının neredeyse %90'ı aynı kategoriye ("404 taraması") düşüyor; hep aynı
kelimeyi gören bir model pek bir şey öğrenemez.

Bunu bir deneyle de gördük. Eğitilmiş modelin yerine hiç eğitilmemiş, rastgele bir model koyduğumuzda F1 yalnızca 0,867'den 0,865'e indi.
Şu an işin çoğunu makine, IP ve zaman bilgisi yapıyor.

**AlertBERT bu yüzden projenin geliştirilmesi gereken parçası.** Sıradaki adımlar:
1. Ayrıntılı alarm türleri kullanmak ve çok daha uzun eğitmek.
2. Yazarların hazır modelini aynı testte denemek.
3. Yeni modeli, basit kuralı gerçekten geçerse kullanmak. Geçemezse kuralı kullanmak ve ona kullanıcı ile dosya bağlantılarını eklemek.

Yöntemin de sınırları var. Makalede AlertBERT, eşzamanlı saldırılarda yalnızca zamana bakan kuralı geçiyor (0,926'ya 0,820), ama 2 kat ek
gürültüde geride kalıyor (0,936'ya 0,973). Yazarlar modelin kullanılacağı sistemde eğitilmesi gerektiğini de söylüyor.

## SOC analistinin ne işine yarıyor?

- **Daha az açılacak iş:** 138 alarm yerine 9 olay.
- **İlk bakışta özet:** "30 başarısız denemeden sonra 1 başarılı, 5 farklı kullanıcı" gibi bilgileri kod sayar, yapay zekâ tahmin etmez.
- **"Bu normal mi?" sorusuna hazır yanıt:** Aynı kaynağın son 30 günü otomatik karşılaştırılır.
- **Kontrol edilebilir gerekçe:** Her değerlendirmenin altında gerçek log satırları vardır. Tek tıkla aynı alarmlar Wazuh Findings'te açılır.
- **Hafıza:** Analist bir kez "yanlış alarm, eski parola" derse, aynı kaynak yeniden alarm verdiğinde bu not hem analiste hem ajana gösterilir.
- **Büyük resim:** Aynı saldırganın veya aynı makinenin diğer olayları birbirine bağlanır.
- **Vardiya devri:** Olayın raporu tek tıkla kopyalanır.

Bilerek yapmadığımız bir şey var: yapay zekâ olay kapatmaz ve IP engellemez. Tek bir hatası gerçek bir saldırıyı gizleyebilir.

Wazuh 5.0'ın da bir yapay zekâ asistanı var, ama o sorulan soruya cevap verir. Bizimki sorulmadan araştırır.

## Hangi teknolojileri kullandık?

**Diller:** Sunucu tarafı ve yapay zekâ kısmı Python, arayüz TypeScript.

| Katman | Teknoloji | Ne için? |
|---|---|---|
| Güvenlik platformu | Wazuh 5.0.0 | Log toplama, alarm üretme, vaka yönetimi |
| Veri deposu | Wazuh Indexer (OpenSearch tabanlı) | Alarmlar, loglar ve bizim olay kayıtlarımız; ayrı veritabanı yok |
| Arayüz | React 18, TypeScript | Wazuh'un içinde çalışan eklenti |
| Arayüz bileşenleri | Elastic UI (OpenSearch sürümü) | Eklentinin Wazuh ile aynı görünmesi |
| Eklentinin sunucu kısmı | Node.js, OpenSearch Dashboards 3.6 | Tarayıcı ile servisimiz arasında köprü |
| Eklenti derleme | esbuild | TypeScript kodunu paketleme |
| Arka plan servisi | Python 3.12, FastAPI, Uvicorn | 17 API ucu, otomasyon, ajanların çalıştırılması |
| Veri doğrulama | Pydantic | Alarm ve olay kayıtlarının doğru biçimde olması |
| Bağlantılar | httpx | Wazuh'a ve dil modeline istek göndermek |
| AlertBERT | PyTorch (yalnızca işlemci) | Modeli eğitmek ve çalıştırmak |
| Gruplama ve ölçüm | scikit-learn, SciPy, NumPy | Kümeleme, uzaklık hesabı, başarı ölçümü |
| Dil modeli | DeepSeek-V4-Flash, DeepInfra üzerinden | Üç ajan, açıklama ve sohbet |
| Kurulum | Docker Compose | Bütün sistemin tek komutla kurulması |
| Test | pytest | 71 otomatik test |

**Ajanlar için hazır bir kütüphane (LangChain gibi) kullanmadık.** Ajan döngüsünü, araçları ve kanıt kontrolünü kendimiz yazdık. Böylece her
adımda ne olduğunu görüyor, araç çağrılarını ve süreyi sınırlayabiliyoruz. Dil modeline yaygın OpenAI biçimiyle bağlandığımız için
aynı biçimi ve araç çağırmayı destekleyen başka bir modele, örneğin yerel bir modele, ayar değiştirerek geçilebilir.

**Veri:** AlertBERT'i AIT-ADS veri setiyle eğittik (6 senaryo eğitim, 2 senaryo test). Demodaki 138 alarmı biz yazdık; bunlar arasında
Suricata biçiminde olanlar da var, ama kurulumda çalışan gerçek bir Suricata yok.

## Ne kadar güvenebiliriz?

Kendi yazdığımız 9 senaryoda, 30 incelemenin 25'inde beklenen değerlendirmeyi verdi. Yalnızca kural önemine bakmak 3 doğru verirdi.
Saldırıların hepsini yakaladı. Zayıf olduğu yer belirsiz olaylar: "analist baksın" demesi gereken bir girişe hep "saldırı" dedi.

Bu sonuç umut verici ama kesin kanıt değil. Senaryoları biz yazdık ve sistemi onlara bakarak düzelttik. Gerçek veri setinden alınan 6 vakada
daha eski sürümümüz 3 doğru bilmişti; o testi henüz yenilemedik. Sistemi gerçek bir SOC'de de denemedik.

## Sırada ne var?

1. AlertBERT'i daha ayrıntılı veriyle ve daha uzun eğitip güçlü bir kurala karşı yeniden ölçmek.
2. Ekipten başka kişilerin yazdığı, cevapları önceden belirlenmiş bağımsız bir test seti.
3. Gerçek bir makineden gelen gerçek alarmlar.
4. Verinin kurum dışına çıkmaması için yerelde çalışan bir dil modeli. Şu an loglar bulut servisine (DeepInfra) gidiyor.
5. Kuruma özel bilgi (RAG): hangi IP hangi sunucu, bakım saatleri, benzer olaylarda verilen kararlar.

## Kaynaklar

- AlertBERT makalesi: https://arxiv.org/html/2602.06534v1
- AlertBERT kodu ve modelleri: https://github.com/ait-aecid/AlertBERT
- AIT-ADS veri seti: https://doi.org/10.5281/zenodo.8263181
