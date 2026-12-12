# Vinovix Ensemble

Türkçe prompt stüdyosu. Tek bir brif, birden fazla yapay zekâ modeli tarafından bağımsız analiz edilir; analizler tek bir güçlü promptta birleştirilir. Bağımlılık yoktur: Node.js, `node:http`, `node:sqlite` ve yerleşik `fetch` kullanılır.

**Marka:** Vinovix Ensemble · **Şiar:** Otuz altı zekâ. Tek konsensüs.

## Gereksinimler

- Node.js **22.5+** (yerleşik `node:sqlite` için). Node 24 önerilir.
- `npm install` gerekmez.

## Çalıştırma

```powershell
$env:APP_SECRET = "en-az-32-karakterlik-ozel-bir-anahtar"
npm start
```

Site `http://localhost:3000` adresinde açılır. Geliştirme için `npm run dev` kullanılabilir.

Üretimde:

```powershell
$env:NODE_ENV = "production"
$env:APP_SECRET = "uzun-ve-rastgele-bir-sir"
$env:PUBLIC_URL = "https://alanadiniz.com"
npm start
```

`NODE_ENV=production` tek başına çerezi `Secure` yapmaz; çerez güvenliği isteğin protokolüne ve `PUBLIC_URL` / `https://` yapılandırmasına göre belirlenir. Böylece `http://localhost` üzerinde giriş çalışır, gerçek HTTPS dağıtımında çerez otomatik olarak `Secure` olur. `APP_SECRET` değişirse kayıtlı API anahtarları ve OAuth sırları çözülemez; anahtarı yedekle ve sabit tut.

## İlk yönetici

- Veritabanında hiç yönetici yoksa **ilk yeni kayıt otomatik olarak yönetici** olur.
- Alternatif olarak ortam değişkenleriyle yönetici oluşturulabilir:

```powershell
$env:ADMIN_EMAIL = "admin@ornek.com"
$env:ADMIN_PASSWORD = "guclu-bir-sifre"
```

`ADMIN_RESET_PASSWORD=1` yönetici şifresini sıfırlar.

## Üretim kategorileri

Stüdyoda kategori seçimi, promptun **bölüm iskeletini**, örnek briflerini ve motorun yönlendirmesini değiştirir. Varsayılan olarak 10 kategori gelir:

| Slug | Ad | Odak |
| --- | --- | --- |
| `genel` | Genel | Dengeli iskelet, her iş |
| `gorsel` | Görsel & Fotoğraf | Sahne, ışık, lens, doku |
| `kod` | Kod & Yazılım | Gereksinim, kabul kriteri, test |
| `metin` | Metin & İçerik | Ses tonu, ritim, yapı |
| `pazarlama` | Pazarlama & Büyüme | Konumlandırma, kanal, metrik |
| `video` | Video & Hareket | Çekim, kurgu, ses |
| `veri` | Veri & Analiz | Soru, yöntem, doğrulama |
| `tasarim` | Tasarım & Arayüz | Akış, hiyerarşi, erişilebilirlik |
| `egitim` | Eğitim & Öğrenme | Kazanım, seviye, ölçme |
| `ses` | Ses & Müzik | Doku, tempo, miks |

Yönetim merkezi → **Kategoriler**:

- **Kategori ekle** ile kendi modunu kur: ad, slug, açıklama, glif, vurgu rengi, sıra, bölüm listesi, motor yönlendirmesi ve örnekler.
- Bölümler virgülle ayrılır; örnekler `Etiket | Görev | Hedef` satırlarıyla girilir.
- **Sistem kategorileri silinemez**; kaldırıldığında yalnızca devre dışı kalır. Özel kategoriler kalıcı silinebilir.
- Slug oluşturulduktan sonra değişmez (geçmiş ve bağlantılar bozulmasın diye).
- Varsayılan kategori her zaman etkin bir kategori olmalıdır; devre dışı bırakılırsa otomatik olarak başka bir kategoriye düşer.
- Kategori değişiklikleri **Denetim** kaydına yazılır.

Kategori yönlendirmesi istemciye değil, sunucudaki `lib/engine.js` içine uygulanır; tarayıcı yalnızca kategori listesini ve örnekleri görür.

## Sağlayıcıları bağlama

1. Yönetim merkezi → **Sağlayıcılar** bölümüne git.
2. Bir katalog sağlayıcısını düzenle veya **Sağlayıcı ekle** ile özel bir model bağla.
3. API anahtarını kaydet ve **Test** ile bağlantıyı doğrula.
4. Sağlayıcıyı etkinleştir. Anahtarlar AES-256-GCM ile şifrelenir ve tarayıcıya gönderilmez.

Desteklenen protokoller: OpenAI uyumlu, Anthropic Messages, Google Gemini ve Azure OpenAI.

Anahtar yoksa site çalışmaya devam eder: **Vinovix Core** yerel motoru yapılandırılmış bir prompt ve analiz üretir. İlk anahtar eklendiğinde gerçek model konsensüsü otomatik devreye girer.

## Sıfır maliyetle çalıştırma

Proje, ücretli API anahtarı olmadan da tam kapasite çalışacak şekilde tasarlandı. İki yol var:

1. **Yerel model (tamamen ücretsiz):** [Ollama](https://ollama.com) kur, modeli indir ve sunucuyu başlat.
2. **Kalıcı ücretsiz API katmanları:** Kart istemeyen servislerden anahtar al ve yönetim panelinden bağla.

### Ollama ile yerel model

```bash
ollama pull llama3.3
ollama serve
```

Ardından yönetim merkezi → **Sağlayıcılar** → **Ücretsiz modu uygula** düğmesine bas. Ollama satırı `http://localhost:11434` adresine ve `llama3.3` modeline ayarlanır; API anahtarı gerekmez. Yerel model hem analiz hem sentez için kullanılabilir. Donanım yetersizse `llama3.2:3b` veya `qwen3:8b` gibi daha küçük modelleri panelden model adını değiştirerek kullan.

### Ücretsiz API katmanları

**Ücretsiz modu uygula** düğmesi katalogdaki mevcut 36 satırı silmeden şu modelleri yazar. Anahtarı olmayan satırlar etkinleşmez; anahtar eklediğinde otomatik devreye girer. Sağlayıcılar sekmesinin üstündeki **Hızlı bağla** şeridinden bir sağlayıcıya tıklayıp anahtarını yapıştırarak kaydetme ve bağlantı testini tek adımda yapabilirsin; şerit ücretsiz ve yerel sağlayıcıları gösterir.

**Ücretsiz mod varsayılan olarak açıktır.** Açıkken motor yalnızca `free_tier` işaretli veya `local` grubundaki sağlayıcıları seçer; ücretli katalog satırları panelde görünmeye devam eder ama hiçbir analiz, sentez veya eleştiri çağrısına dahil edilmez. Ayarlar → **Sentez motoru** bölümündeki anahtarla kapatılabilir; kapatmadığın sürece proje API faturası üretmez.

| Sağlayıcı | Ücretsiz model | Günlük sınır | Not |
| --- | --- | --- | --- |
| Google Gemini | `gemini-3.8-flash` | ~400 istek | Google AI Studio, kart istemez. Ücretsiz içerik eğitim için kullanılabilir. |
| Groq | `openai/gpt-oss-120b` | 1.000 istek | 30 RPM / 8K TPM. Hızlı analiz ve sentez için birincil yedek. |
| Mistral | `mistral-small-latest` | Yayınlanmadı | Free modu kart istemez; sabit kota yok. |
| OpenRouter | `openai/gpt-oss-120b:free` | 50 istek | 10$ yükleme sonrası 1.000/gün. `:free` model kimlikleri dönebilir. |
| Cohere | `command-a-03-2025` | ~33 istek | Ayda 1.000 deneme çağrısı; ticari kullanım için plan gerekir. |
| SambaNova | `Meta-Llama-3.3-70B-Instruct` | ~20 istek | Son yedek analiz. |
| NVIDIA NIM | `meta/llama-3.3-70b-instruct` | Hesaba göre | Ücretsiz prototip erişimi. |

Kurallar:

- Motor, bir sağlayıcının günlük sınırına ulaştığını görürse isteği göndermeden o sağlayıcıyı atlar ve kalan modellerle devam eder.
- 429 ve 5xx yanıtlarında üstel geri çekilme uygulanır; kota hatası tüm çalıştırmayı düşürmez.
- Günlük kullanım `provider_usage` tablosunda tutulur; panelden sağlayıcı bazlı çağrı sayısı izlenebilir.
- Ücretsiz katmanların hız ve kalite sınırları değişebilir. Model kimliği geçersizse sağlayıcı kartındaki **Düzenle** ile güncelle.
- GitHub Models 30 Temmuz 2026'da kapatıldığı için katalogda `retired` grubunda pasif tutulur.

### Kalite kontrolü

Yönetim merkezi → **Ayarlar** → **Sentez motoru** altında:

- **Kalite eşiği:** Nihai prompt bu puanın altında kalırsa eleştiri turu çalışır (varsayılan 80).
- **Eleştiri turu:** İkinci bir model eksik bölümleri ve genel geçer ifadeleri onarır. Kapatılırsa yalnızca otomatik bölüm onarımı yapılır.
- **Eleştiri sağlayıcısı:** Boşsa sentez modeli, o da yoksa en yüksek öncelikli model kullanılır.

Her çalıştırma; kategori bölümleri, ölçülebilir kısıtlar, çıktı biçimi ve başarı ölçütü üzerinden deterministik olarak puanlanır. Puan ve eksik listesi çalıştırma kaydına yazılır.

## Google ve Apple ile giriş

Giriş, npm paketi kullanılmadan `node:crypto` ve yerleşik `fetch` ile yazılmıştır.

### Google

1. [Google Cloud Console](https://console.cloud.google.com/apis/credentials) → **OAuth client ID** → **Web application** oluştur.
2. Yetkili yönlendirme adresi olarak şunu ekle:

   ```text
   https://alanadiniz.com/api/auth/google/callback
   ```

3. Yerelde test ederken `http://localhost:3000/api/auth/google/callback` adresini de ekle.
4. Yönetim merkezi → **Giriş & kimlik** → Google kartına **Client ID** ve **Client Secret** gir, **Etkinleştir** kutusunu işaretle ve **Kaydet**.
5. Karttaki **DÖNÜŞ ADRESİ** satırında görünen adresin konsoldaki adresle birebir aynı olduğunu doğrula.

Google akışı yetkilendirme kodu + PKCE kullanır; ID token Google JWKS anahtarlarıyla doğrulanır (`iss`, `aud`, `exp`, `nonce`).

### Apple

1. [Apple Developer](https://developer.apple.com/account/resources/identifiers) → **Services ID** oluştur ve **Sign in with Apple** yeteneğini aç.
2. Dönüş adresi:

   ```text
   https://alanadiniz.com/api/auth/apple/callback
   ```

3. **Keys** bölümünde bir **Sign in with Apple** anahtarı oluştur, `.p8` dosyasını indir. Key ID ve Team ID'yi not al.
4. Yönetim merkezi → **Giriş & kimlik** → Apple kartına **Services ID**, **Team ID**, **Key ID** ve `.p8` içeriğini gir; **Etkinleştir** ve **Kaydet**.
5. Apple `form_post` dönüş modunu kullanır. İstemci sırrı, `.p8` anahtarıyla ES256 imzalı JWT olarak üretilir; ID token Apple JWKS ile doğrulanır.

`PUBLIC_URL` veya **Ayarlar → Genel adres** tanımlıysa dönüş adresleri ondan hesaplanır. Tanımlı değilse isteğin kaynağı kullanılır; canlı ortamda mutlaka açıkça tanımla.

### Kimlik davranışı

- Aynı e-posta ile eşleşen mevcut hesap varsa OAuth kimliği o hesaba bağlanır.
- E-posta yoksa sağlayıcıdan gelen doğrulanmış adres kullanılır; ad varsa profile yazılır.
- OAuth ile açılan hesaplar normal kullanıcıdır; yönetici yetkisi otomatik verilmez.
- Durum (state) ve nonce değerleri 10 dakika sonra temizlenir. Başarılı giriş `/?oauth=ok`, hata `/?oauth=error&message=...` adresine döner.

## E-posta doğrulama

Yeni hesaplar doğrulanmamış başlar. Yönetim merkezi → **Ayarlar** → **E-posta doğrulama** bölümünde zorunluluk açıksa ve bir gönderim yöntemi yapılandırıldıysa, doğrulanmamış kullanıcılar prompt üretemez. Yönetici hesapları bu kapıdan muaftır. Doğrulama bağlantıları 60 dakika geçerlidir; yeni bağlantı istemek eskisini geçersiz kılar.

E-posta değiştirmek mevcut şifreyi gerektirir, doğrulamayı sıfırlar ve yeni adrese bağlantı gönderir. Yönetici, **Kullanıcılar** sekmesinde doğrulama durumunu görür; doğrulanmamış bir kullanıcı için **Doğrulama bağlantısı** oluşturabilir veya hesabı elle doğrulanmış işaretleyebilir.

### Ücretsiz gönderim seçenekleri

Üç yöntemden biri yeterlidir. Anahtar yoksa sistem **konsol önizlemesi** modunda çalışır: bağlantı yalnızca sunucu günlüğüne yazılır, üretim engellenmez.

| Yöntem | Ücretsiz katman | Gerekli alanlar |
| --- | --- | --- |
| Gmail SMTP | Gmail hesabının günlük gönderim kotası | Sunucu `smtp.gmail.com`, port `587` (STARTTLS) veya `465` (SSL), kullanıcı adı, **uygulama şifresi** |
| Resend | 100 e-posta/gün | `re_...` API anahtarı; alan adı doğrulanmışsa gönderen adresi |
| Brevo | 300 e-posta/gün | `xkeysib-...` API anahtarı; doğrulanmış gönderen adresi |

**Önerilen yol: yönetim paneli.** Yönetim merkezi → **Ayarlar** → **E-posta doğrulama** bölümünde yöntemi seç, alanları doldur ve **Mail ayarlarını kaydet** düğmesine bas. Gizli değerler AES-256-GCM ile şifrelenerek veritabanında saklanır; tarayıcıya geri gönderilmez. **Test e-postası gönder** düğmesi ayarları hemen doğrular.

Gmail için: Google Hesabı → Güvenlik → 2 Adımlı Doğrulama → **Uygulama şifreleri**. Oluşan 16 karakterlik şifreyi **boşlukları kaldırarak** panele yaz. Normal Gmail şifresi SMTP ile çalışmaz.

Ortam değişkenleri panelde boş bırakılan alanlar için yedek olarak okunur; mevcut kurulumlar bozulmaz:

```powershell
# Gmail SMTP örneği (yalnızca panel yerine ortam değişkeni kullanmak istersen)
$env:MAIL_PROVIDER = "smtp"
$env:SMTP_HOST = "smtp.gmail.com"
$env:SMTP_PORT = "587"
$env:SMTP_USER = "senin.adresin@gmail.com"
$env:SMTP_PASS = "xxxxxxxxxxxxxxxx"
$env:MAIL_FROM = "Vinovix <senin.adresin@gmail.com>"
npm start
```

`MAIL_PROVIDER` ile `smtp`, `resend`, `brevo` veya `preview` zorlanabilir. `MAIL_FROM` boşsa SMTP kullanıcısı, diğerlerinde `Vinovix <no-reply@localhost>` kullanılır. Resend/Brevo için gönderen alan adının sağlayıcı panelinde doğrulanması gerekir; ücretsiz planlarda genelde yalnızca doğrulanmış adreslerden gönderim yapılabilir.

## Yayına hazırlık kontrol listesi

Yönetim merkezi → **Kurulum** sekmesi canlı durumu gösterir. Sırayla:

1. **APP_SECRET** tanımla (zorunlu). Varsayılan geliştirme sırrı üretimde kullanılmamalı.
2. **Yönetici hesabı** oluştur (ilk kayıt veya `ADMIN_EMAIL` / `ADMIN_PASSWORD`).
3. En az bir **model sağlayıcısı** bağla ve anahtarı test et.
4. **Kategorileri** gözden geçir; gerekiyorsa yeni mod ekle veya gereksizleri kapat.
5. **E-posta doğrulama** için SMTP, Resend veya Brevo bağla; ardından doğrulamayı zorunlu kıl.
6. İsteğe bağlı olarak **Google veya Apple girişini** aç.

Kurulum sekmesi ayrıca Google/Apple için tam dönüş adreslerini ve hazır/bekliyor durumunu gösterir; **Kopyala** ile panoya alınabilir.

## Ücretsiz yayın

Kart istemeyen, kalıcı diskli ücretsiz kurulum için **[DEPLOY-ALWAYSDATA.md](DEPLOY-ALWAYSDATA.md)** adım adım anlatılmıştır (alwaysdata Free: Node.js 24, 1 GB SSD, ücretsiz HTTPS).

```powershell
# Çalışma zamanı paketi (data/, .git ve node_modules hariç)
powershell -ExecutionPolicy Bypass -File scripts\pack-deploy.ps1

# Tutarlı SQLite yedeği (VACUUM INTO)
node scripts/backup.mjs
```

## Ortam değişkenleri

| Değişken | Açıklama | Varsayılan |
| --- | --- | --- |
| `PORT` | HTTP portu | `3000` |
| `HOST` | Sunucunun bağlanacağı IP; hosting panelleri verir | `0.0.0.0` |
| `DATABASE_PATH` | SQLite dosyası | `data/vinovix.sqlite` |
| `APP_SECRET` | API anahtarlarını ve OAuth sırlarını şifreleyen sır | Geliştirme anahtarı |
| `NODE_ENV` | `production` ise üretim davranışı; çerez `Secure` bayrağı protokole göre ayrıca belirlenir | — |
| `PUBLIC_URL` | Dönüş adresleri ve genel bağlantılar için taban adres | İstek kaynağı |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | Yönetici başlangıcı | — |
| `ADMIN_RESET_PASSWORD` | `1` ise yönetici şifresini sıfırlar | — |
| `MAIL_PROVIDER` | `smtp`, `resend`, `brevo` veya `preview` | Otomatik algılama |
| `MAIL_FROM` | Gönderen adı ve adresi (`Vinovix <no-reply@alanadi.com>`) | SMTP kullanıcısı / `no-reply@localhost` |
| `SMTP_HOST` / `SMTP_PORT` | SMTP sunucusu ve portu | — / `587` |
| `SMTP_SECURE` | `1` ise doğrudan TLS (genelde `465`) | `0` |
| `SMTP_USER` / `SMTP_PASS` | SMTP kimlik bilgileri | — |
| `RESEND_API_KEY` | Resend API anahtarı | — |
| `BREVO_API_KEY` | Brevo API anahtarı | — |
| `OAUTH_GOOGLE_AUTHORIZE_URL` | Google yetkilendirme ucu (test/özel kurulum) | Google |
| `OAUTH_GOOGLE_TOKEN_URL` | Google token ucu | Google |
| `OAUTH_GOOGLE_JWKS_URL` | Google JWKS adresi | Google |
| `OAUTH_GOOGLE_ISSUER` | Google `iss` doğrulaması | `https://accounts.google.com` |
| `OAUTH_APPLE_AUTHORIZE_URL` | Apple yetkilendirme ucu | Apple |
| `OAUTH_APPLE_TOKEN_URL` | Apple token ucu | Apple |
| `OAUTH_APPLE_JWKS_URL` | Apple JWKS adresi | Apple |
| `OAUTH_APPLE_ISSUER` | Apple `iss` doğrulaması | `https://appleid.apple.com` |

`OAUTH_*` uçları yalnızca test ve özel ortamlar içindir; normalde tanımlamana gerek yoktur.

## Güvenlik notları

- API anahtarları, OAuth istemci sırları ve Apple `.p8` anahtarı AES-256-GCM ile şifrelenir; hiçbir sır tarayıcıya gönderilmez.
- Yönetim uçları oturum + yönetici rolü ister; OAuth başlangıç ve dönüş uçları hız sınırına tabidir.
- İçerik Güvenliği Politikası `script-src 'self'` kullanır; satır içi script ve olay işleyici yoktur.
- Şifreler `scrypt` ile tuzlanır; oturum ve e-posta doğrulama belirteçleri yalnızca özetlenmiş halde saklanır, doğrulama bağlantıları 60 dakikada sona erer.
- Yönetimdeki **Denetim** sekmesi kategori, sağlayıcı, OAuth ve kullanıcı işlemlerini kaydeder.

## Topluluk: forum, rütbeler, canlı sohbet

Topluluk alanı CrackTurkey düzenini izler: kategorili forum, katkıya dayalı rütbe merdiveni,
kadro hiyerarşisi, rapor kuyruğu, direkt mesaj ve tek kanallı canlı sohbet (Meydan).

| Alan | Yol | Not |
| --- | --- | --- |
| Forum | `#/forum`, `#/konu/:id` | Konu ×3, yanıt ×1, teşekkür ×2 katkı puanı |
| Canlı sohbet | `#/sohbet` | 3 saniyelik imleç tabanlı akış; 500 karakter; dakikada 10 mesaj |
| Direkt mesaj | `#/dm`, `#/dm/:id` | Saatte 20 mesaj, okundu bilgisi |
| Yönetim | `#/yonetim` | Kullanıcılar, rapor kuyruğu, güvenlik, yetki matrisi |

**Rütbe merdiveni:** YENİ ÜYE (0) → ÜYE (3) → AKTİF ÜYE (15) → KIYMETLİ ÜYE (40) → UZMAN ÜYE (100).
YENİ ÜYE rütbesi link paylaşamaz ve DM atamaz; bu kapı hem forumda hem sohbette sunucuda uygulanır.
Katkı puanı ve rütbe `server.js` içinde `forumRankFor()` ile hesaplanır.

**Kadro hiyerarşisi:** deneme moderatör (`trainee`, pin/lock + rapor kuyruğu) → moderatör (`mod`, +
içerik silme ve hesap kısıtlama) → süper moderatör (`supermod`) → yönetici (`admin`, rol/plan/kredi
ve site ayarları). İlk yönetici KURUCU rütbesini alır. Yönetim panelindeki **Yetki matrisi** hangi
rolün neyi yapabildiğini tek bakışta gösterir; her uçta yetki `requireStaff` / `requireForumMod` /
`requireAdmin` ile ayrıca doğrulanır.

Canlı sohbet yönetim panelinden `chat_enabled` ayarıyla kapatılabilir; kadro mesajı soft-delete eder
ve işlem **Denetim** kaydına yazılır.

## Yapı

```text
server.js           HTTP sunucusu, oturumlar, API, OAuth ve yönetici uçları
schema.sql          SQLite şeması (kategoriler ve OAuth tabloları dahil)
lib/catalog.js      36 hazır sağlayıcı tanımı
lib/categories.js   10 hazır üretim kategorisi ve iskeletleri
lib/ai.js           Sağlayıcı protokol adaptörleri ve bağlantı testi
lib/engine.js       Kategoriye duyarlı paralel analiz, sentez ve Vinovix Core
lib/oauth.js        Google/Apple girişi, state, kimlik bağlama, sır şifreleme
lib/mailer.js       SMTP/Resend/Brevo gönderimi ve doğrulama e-postası şablonu
lib/store.js        Veritabanı, ayarlar, kategoriler, sağlayıcı görünümleri
lib/security.js     Şifreleme, parola ve oturum yardımcıları
scripts/            Çevrimdışı kalite değerlendirmesi, yedek ve dağıtım paketi
public/             Tek sayfalık arayüz (HTML, CSS, JS, favicon)
data/               SQLite veritabanı (git tarafından yok sayılır)
```

`public/` kök dizini, `frontend/` altındaki Astryx (React) kaynağının derlenmiş çıktısıdır.
Arayüzü değiştirdikten sonra `cd frontend && npm run build`, ardından `frontend/dist/` içeriğini
`public/` üzerine kopyala; API sözleşmesi değişmez.

## Çevrimdışı kalite değerlendirmesi

Yerel motorun kalitesini ağ bağlantısı ve API anahtarı olmadan ölçmek için:

```bash
node scripts/eval-prompts.mjs
node scripts/eval-prompts.mjs --json
```

Betik, her kategoriden bir brifle Vinovix Core çıktısını üretir; kategori bölümlerinin tamamını, somutluk sinyallerini ve genel geçer ifade yoğunluğunu puanlar. Varsayılan geçme eşiği 75'tir ve `EVAL_FLOOR` ile değiştirilebilir. Çıkış kodu 1 ise en az bir brif eşiğin altında veya eksik bölümlüdür.

## Notlar

- Derinlik modları: `fast` (3 model), `balanced` (8 model), `max` (etkin tüm modeller).
- Her model farklı bir uzmanlık merceğiyle (stratejist, editör, teknik mimar, risk denetçisi, görsel yönetmen…) çalışır; aynı istem sekiz kez tekrarlanmaz.
- Nihai prompt; kategori bölümü onarımı, deterministik kalite puanı ve gerektiğinde ikinci model eleştirisinden geçer.
- Başarısız çalıştırmalarda kredi otomatik iade edilir.
- Yönetim panelinden kredi maliyeti, hoş geldin kredisi, Pro demo fiyatı, sağlayıcı limitleri ve sentez ayarları değiştirilebilir.
- Prompt geçmişi kategoriye göre filtrelenebilir; kategori etiketi her kartta görünür.
- Veritabanı şeması açılışta otomatik güncellenir; mevcut kayıtlar korunur.
