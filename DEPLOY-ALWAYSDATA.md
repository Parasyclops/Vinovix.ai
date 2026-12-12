# Ücretsiz yayın: alwaysdata

Bu proje `node:sqlite` ve kalıcı disk kullandığı için serverless platformlar (Vercel, Netlify, Cloudflare Workers) ve diski geçici olan ücretsiz PaaS'lar (Render Free, Koyeb Free) uygun değildir. alwaysdata'nın ücretsiz planı Node.js 24, kalıcı 1 GB SSD ve ücretsiz HTTPS sunduğu için en uygun seçenektir.

| alwaysdata Free | Değer |
| --- | --- |
| Ücret | 0 €, kredi kartı istemez |
| Disk | 1 GB SSD (kalıcı) |
| RAM / CPU | 256 MB / 0.25 CPU |
| Node.js | 24 (LTS) |
| Adres | `https://HESAP.alwaysdata.net` + ücretsiz Let's Encrypt |
| Yedek | Sağlayıcı tarafında 3 gün |
| Koşul | Kişisel kullanım |

> Ücretsiz plan kişisel kullanım içindir. Site ticari hâle gelirse aynı kurulum Plus plana (5 €/ay) taşınabilir; kod değişmez.

## 1. Hesap ve Node.js sürümü

1. <https://www.alwaysdata.com/en/register/?p=2012> adresinden ücretsiz hesap aç.
2. Yönetim panelinde **Environment → Node.js** bölümünde varsayılan sürümü **24** yap.

## 2. Siteyi oluştur

**Web → Sites → Add a site** → tür olarak **Node.js** seç.

| Alan | Değer |
| --- | --- |
| Adres | `HESAP.alwaysdata.net` (istersen alt alan adı) |
| Command | `node /home/HESAP/vinovix/server.js` |
| Working directory | `vinovix` (tam yol yazma; alwaysdata başına `/home/HESAP` ekler) |
| Environment variables | aşağıdaki üç değişken |

```text
NODE_ENV=production
APP_SECRET=<üretilen-guclu-sir>
PUBLIC_URL=https://HESAP.alwaysdata.net
```

`APP_SECRET` üret:

```powershell
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
```

> **Kritik:** `APP_SECRET`'i API anahtarlarını girmeden önce belirle. Sonradan değiştirirsen panelde kayıtlı sağlayıcı anahtarları ve OAuth sırları çözülemez; yeniden girilmesi gerekir. Kullanıcı şifreleri ve oturumlar etkilenmez.

`HOST` ve `PORT` değişkenlerini alwaysdata kendisi verir; kod bunları otomatik kullanır (`server.js` → `server.listen(port, process.env.HOST || '0.0.0.0')`).

## 3. Dosyaları yükle

Yerelde paket üret:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\pack-deploy.ps1
```

`dist\vinovix-deploy.zip` oluşur. Paket `data/`, `.git`, `node_modules` ve ilgisiz klasörleri içermez.

FileZilla ile SFTP:

| Alan | Değer |
| --- | --- |
| Sunucu | `ssh-HESAP.alwaysdata.net` |
| Protokol | SFTP - SSH File Transfer Protocol |
| Kullanıcı | `HESAP` |
| Port | `22` |

Zip'i `/home/HESAP/` altına yükle, sonra SSH ile aç:

```bash
cd /home/HESAP
unzip -o vinovix-deploy.zip -d vinovix
```

`unzip` yoksa dosyaları FileZilla ile doğrudan `/home/HESAP/vinovix/` içine çıkar. SSH erişimi kapalıysa **Remote Access → SSH** bölümünden kullanıcı/anahtar oluştur.

Sunucuda şu yapı oluşmalı:

```text
/home/HESAP/vinovix/
  server.js  schema.sql  package.json
  lib/  public/  scripts/
  data/            (ilk çalıştırmada kendisi oluşur)
```

## 4. İlk çalıştırma

**Web → Sites → (site) → Restart**. Günlüklerde `Vinovix Ensemble hazır` satırını gör.

Yeni ve boş veritabanıyla başlıyorsan yönetici hesabını ortam değişkenleriyle oluştur:

```text
ADMIN_EMAIL=farabi.emre.27@gmail.com
ADMIN_PASSWORD=<gecici-guclu-sifre>
```

İlk açılışta hesap oluşturulur. Giriş yaptıktan sonra `ADMIN_PASSWORD` değişkenini panelden sil; `ADMIN_EMAIL` kalabilir.

## 5. Mevcut veritabanını taşıma (isteğe bağlı)

Mevcut kullanıcılar, geçmiş ve ayarlar korunsun istiyorsan:

1. Yerelde yedek al: `node scripts/backup.mjs` → `backups/vinovix-*.sqlite`.
2. Sitede **Stop** ile uygulamayı durdur.
3. Yedeği SFTP ile `/home/HESAP/vinovix/data/vinovix.sqlite` olarak yükle (varsa eski dosyayı ve `-wal` / `-shm` dosyalarını sil).
4. **Restart** et.
5. `APP_SECRET` değiştiği için **Sağlayıcılar** sekmesindeki anahtarlar boş görünür; Gemini ve Groq anahtarlarını yeniden gir ve test et.

> `APP_SECRET` aynı kalsaydı anahtarlar da çalışırdı. Yeni sunucuda güçlü sır kullanmak daha doğru olduğu için yeniden giriş önerilir.

## 6. Yayın sonrası kontrol

1. `https://HESAP.alwaysdata.net/api/public/config` JSON dönüyor mu?
2. Yönetici girişi çalışıyor mu? (çerez `Secure` + HTTPS)
3. **Ayarlar → Genel** içinde site adresi `https://HESAP.alwaysdata.net` mi?
4. **Sağlayıcılar**: iki anahtar bağlı, ücretsiz mod açık, testler çalışıyor mu?
5. Bir üretim çalıştır: durum `completed`, sentezleyici ücretsiz bir sağlayıcı mı?
6. **Kurulum** sekmesinde eksik adım kalmadı mı?

## 7. Güncelleme

1. Yeni paketi üret ve yükle.
2. `data/` klasörünü **ezme**.
3. **Restart**.

Yalnızca değişen dosyaları (`server.js`, `lib/`, `public/`) yüklemek de yeterlidir.

## 8. Yedekleme

```bash
cd /home/HESAP/vinovix
node scripts/backup.mjs
```

`backups/vinovix-*.sqlite` oluşur; SFTP ile indir. Sağlayıcının 3 günlük yedeği dışında kendi yedeğini tut.

## 9. Sınırlar ve riskler

- **256 MB RAM / 0.25 CPU**: bu uygulama için yeterli; asıl bekleme LLM ağ çağrılarında.
- **Uzun istekler**: üretim tek JSON isteğidir ve genelde 2–10 sn sürer. Çok yavaş ücretsiz modellerde proxy zaman aşımına takılırsa model sayısını (`fast_count` / `balanced_count`) düşür.
- **Kişisel kullanım şartı**: ticari kullanımda Plus plana geç veya Oracle Always Free'ye taşı.
- **Tek örnek**: aynı SQLite dosyasına iki süreç bağlanmamalı; alwaysdata tek site süreci çalıştırır.
- **E-posta**: `preview` modunda doğrulama bağlantısı yalnızca sunucu günlüğüne yazılır. Gerçek gönderim için yönetim paneli → **Ayarlar** → **E-posta doğrulama** bölümünden SMTP/Resend/Brevo bilgilerini gir (şifreli saklanır) veya `.env` dosyasına `SMTP_*` / `RESEND_API_KEY` / `BREVO_API_KEY` ekle.

## 10. Sorun giderme

| Belirti | Olası neden |
| --- | --- |
| 502 / site açılmıyor | Command yolu yanlış, Node sürümü eski veya süreç `HOST`/`PORT` dinlemiyor |
| Giriş sonrası oturum kayboluyor | `PUBLIC_URL` yanlış veya HTTPS algılanmıyor; `PUBLIC_URL=https://...` ayarla |
| Sağlayıcı testi "anahtar yok" diyor | `APP_SECRET` değişmiş; anahtarları yeniden gir |
| Veritabanı her restart'ta sıfırlanıyor | Dosya geçici dizine yazılıyor; `DATABASE_PATH` ve `data/` izinlerini kontrol et |
| Uzun üretim zaman aşımına düşüyor | Model sayısını azalt veya daha hızlı ücretsiz model seç |
