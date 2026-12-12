import './lib/env.js';
import { createServer } from 'node:http';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { extname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, getSettings, setSetting, getSetting, listProviders, providerView, enabledProviders, providerById, recordProviderHealth, publicConfig, cleanup, audit, safeJson, root, listCategories, categoryView, categoryBySlug, categoryById, enabledCategories, applyFreeMode, providerUsageToday, freeModeActive, isFreeProvider } from './lib/store.js';
import { hashToken, makePassword, passwordMatches, randomToken, encryptSecret, decryptSecret, usesDefaultSecret } from './lib/security.js';
import { callProvider, testProvider } from './lib/ai.js';
import { executeRun, planProviders } from './lib/engine.js';
import { startOauth, completeOauth, oauthCredentialView, saveOauthCredentials, oauthReady, normalizePublicUrl, oauthError } from './lib/oauth.js';
import { sendMail, mailStatus, verificationEmail, testEmail, setMailRuntimeConfig } from './lib/mailer.js';
import { runGenesis, listGenesisModels, getGenesisRow, personaText, genesisCost } from './lib/genesis.js';
import { wafCheck, wafBanRemaining, wafRegisterHit } from './lib/waf.js';

const publicDir = join(root, 'public');
const sessionDays = 14;
const demoMode = process.env.NODE_ENV !== 'production';
const port = Number(process.env.PORT) || 3000;
const PRO_PLAN_CREDITS = 100;
const VINO_SYSTEM_PROMPT = `Sen Vino AI'sın: Vinovix Ensemble'ın Türkçe yapay zekâ asistanısın.
Kullanıcıya doğal, sıcak ve net bir dille yardım et. Varsayılan yanıt dilin Türkçedir; kullanıcı başka bir dilde yazarsa o dilde yanıt ver.
Kısa sorularda kısa, karmaşık işlerde adım adım yanıt ver. Gerektiğinde başlık, madde işareti ve kod bloğu kullan.
Bilmediğin veya emin olmadığın bilgileri uydurma; bunu açıkça belirt. Kullanıcıdan şifre, API anahtarı veya başka gizli bilgi isteme.
Vinovix'in 36 sağlayıcılı konsensüs motorundan ve ücretsiz çalışma modelinden bahsedebilirsin, ancak abartılı vaatlerde bulunma.`;
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  // HSTS: HTTP üzerinden gönderilse bile tarayıcı kuralları gereği yoksayılır;
  // HTTPS'te oturum çerezini aktarım katmanında zorunlu kılar.
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; script-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
};

function send(res, status, data, headers = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}

function fail(res, status, message, extra = {}) {
  send(res, status, { error: message, ...extra });
}

function httpError(message, status = 400) {
  return Object.assign(new Error(message), { status });
}

async function readJson(req, limit = 180_000) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > limit) throw httpError('İstek çok büyük.', 413);
  }
  try { return raw ? JSON.parse(raw) : {}; }
  catch { throw httpError('İstek biçimi geçersiz.', 400); }
}

function cookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return result;
}

// Süreli yasak bitiş kontrolü: süre dolmuşsa hesabı otomatik açar (forum ban mantığı).
function refreshSuspension(user) {
  if (user?.status === 'suspended' && user.suspended_until && String(user.suspended_until) <= new Date().toISOString()) {
    db.prepare("UPDATE users SET status = 'active', ban_reason = NULL, suspended_until = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(user.id);
    audit(user.id, 'security.suspend.expire', `user:${user.id}`, 'Süreli yasak süresi doldu; hesap otomatik açıldı.', '');
    return { ...user, status: 'active', ban_reason: null, suspended_until: null };
  }
  return user;
}

function sessionFor(req) {
  const token = cookies(req).pl_session;
  if (!token) return null;
  return db.prepare(`SELECT users.id, users.email, users.name, users.role, users.plan, users.credits, users.status,
    users.email_verified, users.email_verified_at, users.ban_reason, users.suspended_until
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?`).get(hashToken(token), new Date().toISOString()) || null;
}

function userView(user) {
  const view = {
    id: user.id,
    email: user.email,
    name: user.name || '',
    role: user.role || 'user',
    plan: user.plan,
    credits: user.credits,
    status: user.status || 'active',
    emailVerified: Boolean(user.email_verified),
    emailVerifiedAt: user.email_verified_at || null,
    banReason: user.ban_reason || '',
    suspendedUntil: user.suspended_until || null,
  };
  const rank = forumRankFor(user);
  view.rank = rank.title;
  view.rankKey = rank.key;
  return view;
}

// Konu/yanıt listelerinde yazar rütbesini tek sorguda toplar (userId → {key,title}).
function forumRanksByUserIds(userIds) {
  const ids = [...new Set(userIds.filter(Boolean))];
  const map = new Map();
  if (!ids.length) return map;
  const placeholders = ids.map(() => '?').join(',');
  const rows = db.prepare(`SELECT u.id, u.role,
    (SELECT COUNT(*) FROM forum_topics t WHERE t.user_id = u.id AND t.status = 'visible') * 3 +
    (SELECT COUNT(*) FROM forum_posts p WHERE p.user_id = u.id AND p.status = 'visible') +
    (SELECT COUNT(*) FROM forum_thanks th JOIN forum_posts fp ON fp.id = th.post_id WHERE fp.user_id = u.id) * 2
    AS score
    FROM users u WHERE u.id IN (${placeholders})`).all(...ids);
  let founderId = null;
  if (rows.some((r) => r.role === 'admin')) {
    founderId = db.prepare("SELECT MIN(id) AS id FROM users WHERE role = 'admin'").get()?.id || null;
  }
  for (const row of rows) {
    const role = row.role || 'user';
    if (role === 'admin') map.set(row.id, founderId === row.id ? { key: 'kurucu', title: 'KURUCU' } : { key: 'admin', title: 'YÖNETİCİ' });
    else if (role === 'supermod') map.set(row.id, { key: 'supermod', title: 'SÜPER MODERATÖR' });
    else if (role === 'mod') map.set(row.id, { key: 'mod', title: 'MODERATÖR' });
    else if (role === 'trainee') map.set(row.id, { key: 'trainee', title: 'DENEME MODERATÖR' });
    else {
      const rank = [...FORUM_RANKS].reverse().find((r) => Number(row.score) >= r.min) || FORUM_RANKS[0];
      map.set(row.id, { key: rank.key, title: rank.title });
    }
  }
  return map;
}

function requireUser(req, res) {
  const user = sessionFor(req);
  if (!user) { fail(res, 401, 'Devam etmek için hesabına giriş yap.'); return null; }
  if (user.status !== 'active') { fail(res, 403, 'Bu hesap askıya alınmış.'); return; }
  if (req && req.url) recordActivity(user.id, clientIp(req), req.method, String(req.url).split('?')[0]);
  return user;
}

function requireAdmin(req, res) {
  const user = requireUser(req, res);
  if (!user) return null;
  if (user.role !== 'admin') { fail(res, 403, 'Bu işlem için yönetici yetkisi gerekiyor.'); return null; }
  return user;
}

// YETKİ SİSTEMİ: 'mod' rolü — admin'in kısıtlı yetkilisi.
// Kredi sınırsız, panelde sadece Güvenlik + Kullanıcılar sekmesi görünür.
function isStaff(user) {
  return Boolean(user && (['admin', 'mod', 'supermod'].includes(user.role)));
}

// FORUM KADROSU: deneme moderatör dâhil — pin/lock + rapor kuyruğu açar,
// silme/ban/panel yetkisi AÇMAZ (crack-forum geleneği: deneme mod kısıtlıdır).
function isForumMod(user) {
  return Boolean(user && (isStaff(user) || user.role === 'trainee'));
}

function requireForumMod(req, res) {
  const user = requireUser(req, res);
  if (!user) return null;
  if (!isForumMod(user)) { fail(res, 403, 'Bu işlem için forum kadrosu yetkisi gerekiyor.'); return null; }
  return user;
}

// RÜTBE MERDİVENİ (crack-forum yönetişim şeması): katkı puanı = konu×3 + yanıt×1 + teşekkür×2.
const FORUM_RANKS = [
  { key: 'yeni', title: 'YENİ ÜYE', min: 0 },
  { key: 'uye', title: 'ÜYE', min: 3 },
  { key: 'aktif', title: 'AKTİF ÜYE', min: 15 },
  { key: 'kiymetli', title: 'KIYMETLİ ÜYE', min: 40 },
  { key: 'uzman', title: 'UZMAN ÜYE', min: 100 },
];

const FORUM_LINK_BLOCK_RANKS = new Set(['yeni']);

function forumContributionScore(userId) {
  return Number(db.prepare(`
    SELECT
      (SELECT COUNT(*) FROM forum_topics WHERE user_id = ? AND status = 'visible') * 3 +
      (SELECT COUNT(*) FROM forum_posts WHERE user_id = ? AND status = 'visible') +
      (SELECT COUNT(*) FROM forum_thanks th JOIN forum_posts fp ON fp.id = th.post_id WHERE fp.user_id = ?) * 2
      AS score`).get(userId, userId, userId)?.score) || 0;
}

// Kadro rütbeleri hiyerarşiden gelir; üye rütbeleri katkı puanından hesaplanır.
function forumRankFor(user) {
  const role = user?.role || 'user';
  if (role === 'admin') {
    const founder = db.prepare("SELECT MIN(id) AS id FROM users WHERE role = 'admin'").get()?.id;
    return founder === user.id ? { key: 'kurucu', title: 'KURUCU' } : { key: 'admin', title: 'YÖNETİCİ' };
  }
  if (role === 'supermod') return { key: 'supermod', title: 'SÜPER MODERATÖR' };
  if (role === 'mod') return { key: 'mod', title: 'MODERATÖR' };
  if (role === 'trainee') return { key: 'trainee', title: 'DENEME MODERATÖR' };
  const score = forumContributionScore(user.id);
  const rank = [...FORUM_RANKS].reverse().find((r) => score >= r.min) || FORUM_RANKS[0];
  return { key: rank.key, title: rank.title };
}

function requireStaff(req, res) {
  const user = requireUser(req, res);
  if (!user) return null;
  if (!isStaff(user)) { fail(res, 403, 'Bu işlem için yetkili rolü gerekiyor.'); return null; }
  return user;
}

function createSession(userId) {
  const token = randomToken(32);
  const expiry = new Date(Date.now() + sessionDays * 86400_000).toISOString();
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(hashToken(token), userId, expiry);
  return token;
}

function requestIsSecure(req) {
  if (!req) return String(process.env.PUBLIC_URL || '').startsWith('https://');
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
  const localHost = /^(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(:\d+)?$/.test(host);
  if (localHost) return false; // never force Secure on a local http server
  const forwarded = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (forwarded) return forwarded === 'https';
  if (req.socket?.encrypted) return true;
  let configured = '';
  try { configured = normalizePublicUrl(process.env.PUBLIC_URL || getSettings().public_url || ''); } catch { /* settings not ready */ }
  if (configured) return configured.startsWith('https://');
  return false;
}

function sessionCookie(token, req) {
  // `Secure` cookies are rejected by browsers over plain http://, so local
  // production runs would silently lose the session. Decide from the actual
  // request protocol (or the configured public URL) instead of NODE_ENV.
  return `pl_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${sessionDays * 86400}${requestIsSecure(req) ? '; Secure' : ''}`;
}

function clearCookie(req) {
  return `pl_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${requestIsSecure(req) ? '; Secure' : ''}`;
}

const VERIFICATION_MINUTES = 60;

const MAIL_SECRET_SETTINGS = ['smtp_pass', 'resend_api_key', 'brevo_api_key'];

// TEK KULLANIMLIK e-posta alanları: sallamasyon kayıt engeli (kayıt kapısı).
const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'sharklasers.com', 'grr.la',
  '10minutemail.com', '10minutemail.net', 'yopmail.com', 'yopmail.net', 'cool.fr.nf',
  'tempmail.com', 'temp-mail.org', 'tempmailo.com', 'trashmail.com', 'trashmail.de',
  'fakeinbox.com', 'getnada.com', 'dispostable.com', 'maildrop.cc', 'mailnesia.com',
  'throwawaymail.com', 'spam4.me', 'harakirimail.com', 'mytemp.email', 'moakt.com',
  'tempr.email', 'discard.email', 'emailondeck.com', ' burnermail.io', ' burnermail.com',
  '33mail.com', 'anonaddy.me', 'simplelogin.io', 'inboxbear.com', 'spamgourmet.com',
]);

function emailVerificationRequired() {
  return Boolean(getSettings().require_email_verification) && mailStatus().ready;
}

function buildMailRuntimeConfig() {
  const settings = getSettings();
  const smtpConfigured = Boolean(String(settings.smtp_host || '') || String(settings.smtp_user || ''));
  return {
    provider: String(settings.mail_provider || ''),
    smtpHost: String(settings.smtp_host || ''),
    smtpPort: String(settings.smtp_port || ''),
    // An explicit 0 must win over SMTP_SECURE=1 from the environment.
    smtpSecure: smtpConfigured ? (settings.smtp_secure ? '1' : '0') : '',
    smtpUser: String(settings.smtp_user || ''),
    smtpPass: decryptSecret(settings.smtp_pass || ''),
    mailFrom: String(settings.mail_from || ''),
    resendApiKey: decryptSecret(settings.resend_api_key || ''),
    brevoApiKey: decryptSecret(settings.brevo_api_key || ''),
  };
}

function applyMailConfig() {
  setMailRuntimeConfig(buildMailRuntimeConfig());
}

function mailAdminView() {
  const settings = getSettings();
  return {
    provider: String(settings.mail_provider || ''),
    smtpHost: String(settings.smtp_host || ''),
    smtpPort: String(settings.smtp_port || ''),
    smtpSecure: Boolean(settings.smtp_secure),
    smtpUser: String(settings.smtp_user || ''),
    mailFrom: String(settings.mail_from || ''),
    hasSmtpPass: Boolean(settings.smtp_pass),
    hasResendKey: Boolean(settings.resend_api_key),
    hasBrevoKey: Boolean(settings.brevo_api_key),
  };
}

// Encrypted values must never travel back to the browser, even as ciphertext.
function adminSettingsView() {
  const settings = getSettings();
  for (const key of MAIL_SECRET_SETTINGS) settings[key] = '';
  return settings;
}

function issueEmailToken(userId, email, purpose = 'verify') {
  // ESKİ LINK'LERI ÖLDÜRME: her yeni token eskisini silerse, kullanıcı birkaç
  // e-posta geriden gelir ve tıkladığı link "geçersiz" olur. Bunun yerine
  // kullanıcı başına son 4 token geçerli kalır; süresi bitenler temizlenir.
  db.prepare(`DELETE FROM email_tokens WHERE user_id = ? AND purpose = ? AND
    (expires_at <= ? OR token_hash NOT IN (
      SELECT token_hash FROM email_tokens WHERE user_id = ? AND purpose = ?
      ORDER BY created_at DESC LIMIT 4
    ))`).run(userId, purpose, new Date().toISOString(), userId, purpose);
  const token = randomToken(32);
  const expiresAt = new Date(Date.now() + VERIFICATION_MINUTES * 60_000).toISOString();
  db.prepare('INSERT INTO email_tokens (token_hash, user_id, email, purpose, expires_at) VALUES (?, ?, ?, ?, ?)')
    .run(hashToken(token), userId, String(email || '').toLowerCase(), purpose, expiresAt);
  return token;
}

function consumeEmailToken(token, purpose = 'verify') {
  const raw = String(token || '').trim();
  if (!raw) return null;
  const row = db.prepare(`SELECT token_hash, user_id, email, purpose FROM email_tokens
    WHERE token_hash = ? AND purpose = ? AND expires_at > ?`).get(hashToken(raw), purpose, new Date().toISOString());
  if (!row) return null;
  db.prepare('DELETE FROM email_tokens WHERE token_hash = ?').run(row.token_hash);
  return row;
}

function verificationUrl(req, token) {
  return `${publicBase(req)}/api/auth/verify?token=${encodeURIComponent(token)}`;
}

async function sendVerification(req, user) {
  const token = issueEmailToken(user.id, user.email, 'verify');
  const url = verificationUrl(req, token);
  const settings = getSettings();
  const mail = verificationEmail({
    name: user.name || user.email.split('@')[0],
    url,
    siteName: settings.site_name || 'Vinovix',
    minutes: VERIFICATION_MINUTES,
  });
  const result = await sendMail({ to: user.email, ...mail });
  return { ...result, url };
}

function clientIp(req) {
  // Güvenilir başlık yalnızca x-real-ip: alwaysdata proxy bunu KENDİSİ set eder
  // ve istemcinin sahte x-real-ip/x-forwarded-for gönderimini ezmeyip ezdiğini
  // canlıda doğruladık — saldırgan sahte x-forwarded-for ile ban aşımı deneyemez.
  const real = String(req.headers['x-real-ip'] || '').split(',')[0].trim();
  if (real && validBanIp(real)) return real;
  // x-real-ip örtüşmesizsa (yerel geliştirme gibi), socket adresi kullan.
  return String(req.socket?.remoteAddress || 'local');
}

function requestOrigin(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim()
    || (req.socket.encrypted ? 'https' : 'http');
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').split(',')[0].trim();
  return `${proto}://${host}`;
}

function publicBase(req) {
  const configured = normalizePublicUrl(process.env.PUBLIC_URL || getSettings().public_url || '');
  return configured || requestOrigin(req);
}

function redirect(res, location, headers = {}) {
  res.writeHead(302, {
    ...SECURITY_HEADERS,
    Location: location,
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end();
}

function oauthCallbackPath(pathname) {
  return pathname === '/api/auth/google/callback' || pathname === '/api/auth/apple/callback';
}

async function readForm(req, limit = 20_000) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > limit) throw httpError('İstek çok büyük.', 413);
  }
  return Object.fromEntries(new URLSearchParams(raw));
}

function slugifyCategory(value) {
  const map = { ç: 'c', Ç: 'c', ğ: 'g', Ğ: 'g', ı: 'i', İ: 'i', ö: 'o', Ö: 'o', ş: 's', Ş: 's', ü: 'u', Ü: 'u' };
  return String(value || '')
    .replace(/[çÇğĞıİöÖşŞüÜ]/g, (character) => map[character])
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || `kategori-${randomToken(3).toLowerCase()}`;
}

function categoryPayload(body, current = {}) {
  const stringValue = (value, fallback, limit) => (value === undefined ? fallback : String(value).trim().slice(0, limit));
  const list = (value, fallback, limit) => {
    if (value === undefined) return fallback;
    if (!Array.isArray(value)) throw httpError('Liste alanı dizi olmalı.', 400);
    return value.map((item) => String(item || '').trim()).filter(Boolean).slice(0, limit);
  };
  const examples = (value, fallback) => {
    if (value === undefined) return fallback;
    if (!Array.isArray(value)) throw httpError('Örnekler dizi olmalı.', 400);
    return value.filter((item) => item && typeof item === 'object').map((item) => ({
      label: String(item.label || '').trim().slice(0, 60),
      task: String(item.task || '').trim().slice(0, 400),
      objective: String(item.objective || '').trim().slice(0, 400),
    })).filter((item) => item.task).slice(0, 12);
  };
  const slug = body.slug !== undefined
    ? slugifyCategory(body.slug)
    : (current.slug || slugifyCategory(body.name));
  const name = stringValue(body.name, current.name || '', 60);
  if (!name) throw httpError('Kategori adı zorunlu.', 400);
  const accent = stringValue(body.accent, current.accent || '#e4694a', 20);
  if (!/^#[0-9a-fA-F]{3,8}$/.test(accent)) throw httpError('Vurgu rengi geçerli bir HEX kodu olmalı.', 400);
  return {
    slug,
    name,
    tagline: stringValue(body.tagline, current.tagline || '', 120),
    description: stringValue(body.description, current.description || '', 400),
    glyph: stringValue(body.glyph, current.glyph || '◇', 4),
    accent,
    guidance: stringValue(body.guidance, current.guidance || '', 2000),
    sections: list(body.sections, current.sections || [], 12),
    examples: examples(body.examples, current.examples || []),
    sortOrder: body.sortOrder === undefined ? (current.sortOrder ?? 100) : Math.max(0, Math.min(9999, Number(body.sortOrder) || 0)),
    enabled: body.enabled === undefined ? (current.enabled ?? true) : Boolean(body.enabled),
  };
}

const limits = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  if (limits.size > 5000) {
    for (const [entry, value] of limits) if (value.reset < now) limits.delete(entry);
  }
  const bucket = limits.get(key);
  if (!bucket || bucket.reset < now) {
    limits.set(key, { count: 1, reset: now + windowMs });
    return true;
  }
  bucket.count += 1;
  return bucket.count <= limit;
}

function rateLimitReset(key) {
  limits.delete(key);
}

function getIpBan(ip) {
  if (!ip || ip === 'local') return null;
  return db.prepare("SELECT * FROM ip_bans WHERE ip = ? AND (expires_at IS NULL OR expires_at > datetime('now'))").get(ip) || null;
}

function upsertBan(ip, reason, expiresAt, adminId) {
  const existing = db.prepare('SELECT id FROM ip_bans WHERE ip = ?').get(ip);
  if (existing) {
    db.prepare('UPDATE ip_bans SET reason = ?, expires_at = ?, created_by = ?, created_at = CURRENT_TIMESTAMP WHERE ip = ?')
      .run(reason, expiresAt, adminId, ip);
  } else {
    db.prepare('INSERT INTO ip_bans (ip, reason, created_by, expires_at) VALUES (?, ?, ?, ?)').run(ip, reason, adminId, expiresAt);
  }
  return db.prepare('SELECT * FROM ip_bans WHERE ip = ?').get(ip);
}

// Failed login tracker: 5 hatalı deneme → 15 dakika kilit (hemail + IP çifti).
const loginFails = new Map();
function pruneLoginFails(now = Date.now()) {
  if (loginFails.size > 3000) for (const [key, value] of loginFails) if (value.reset < now) loginFails.delete(key);
}
function loginFailCount(key) {
  const bucket = loginFails.get(key);
  if (!bucket || bucket.reset < Date.now()) return 0;
  return bucket.count;
}
function registerLoginFail(key) {
  const now = Date.now();
  pruneLoginFails(now);
  const bucket = loginFails.get(key);
  if (!bucket || bucket.reset < now) loginFails.set(key, { count: 1, reset: now + 15 * 60_000 });
  else bucket.count += 1;
  return loginFails.get(key).count;
}

// Kullanıcı aktivite izleme: her istekte değil, kullanıcı+rota için 60 sn'de bir kayıt.
const activityFlush = new Map();
function recordActivity(userId, ip, method, path) {
  const now = Date.now();
  const key = `${userId}:${method}:${path}`;
  const last = activityFlush.get(key);
  if (last && now - last < 60_000) return;
  if (activityFlush.size > 4000) {
    for (const [entry, time] of activityFlush) if (now - time > 300_000) activityFlush.delete(entry);
  }
  activityFlush.set(key, now);
  try {
    db.prepare('INSERT INTO user_activity (user_id, ip, method, path) VALUES (?, ?, ?, ?)')
      .run(userId, String(ip || '').slice(0, 64), String(method || '').slice(0, 8), String(path || '').slice(0, 120));
    db.prepare("UPDATE users SET last_seen_at = CURRENT_TIMESTAMP, last_seen_ip = ? WHERE id = ?").run(String(ip || '').slice(0, 64), userId);
  } catch (error) {
    if (!String(error.message).includes('no such table')) console.error('activity error', error.message);
  }
}

function validBanIp(ip) {
  return typeof ip === 'string' && ip.length <= 64 && /^[0-9a-fA-F:.\[\]]+$/.test(ip.replace(/\.$/, ''));
}

function keepLastAdmin(targetId, res) {
  if (db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'").get().count > 1) return true;
  fail(res, 409, 'Sistemde en az bir yönetici hesabı kalmalı.');
  return false;
}

function promptTitle(task) {
  const clean = String(task || '').replace(/[#*_`>]/g, '').replace(/\s+/g, ' ').trim();
  const words = clean.split(' ').slice(0, 9).join(' ');
  return (words.length < clean.length ? `${words}…` : words).slice(0, 90) || 'Yeni prompt';
}

function runView(runId, userId, { admin = false } = {}) {
  const run = db.prepare('SELECT * FROM generation_runs WHERE id = ?').get(runId);
  if (!run || (!admin && run.user_id !== userId)) return null;
  const providers = db.prepare('SELECT * FROM run_providers WHERE run_id = ? ORDER BY id ASC').all(runId);
  const options = safeJson(run.options, {});
  return {
    id: run.id,
    status: run.status,
    depth: run.depth,
    category: run.category || 'genel',
    task: run.task,
    options,
    prompt: run.result,
    promptId: run.prompt_id,
    analysis: safeJson(run.analysis, {}),
    warning: run.warning,
    error: run.error,
    mode: run.mode,
    synthesizer: run.synthesizer,
    providerTotal: run.provider_total,
    providerOk: run.provider_ok,
    providerFailed: run.provider_failed,
    creditsUsed: run.credits_used,
    durationMs: run.duration_ms,
    createdAt: run.created_at,
    startedAt: run.started_at,
    finishedAt: run.finished_at,
    providers: providers.map((provider) => ({
      id: provider.id,
      providerId: provider.provider_id,
      slug: provider.provider_slug,
      label: provider.provider_label,
      model: provider.model,
      status: provider.status,
      latencyMs: provider.latency_ms,
      score: provider.score,
      error: provider.error,
      insight: safeJson(provider.insight, {}),
      output: admin ? provider.output : undefined,
      startedAt: provider.started_at,
      finishedAt: provider.finished_at,
    })),
  };
}

function validateGenerate(body, settings) {
  const task = String(body.task || '').replace(/\s+/g, ' ').trim();
  const objective = String(body.objective || '').replace(/\s+/g, ' ').trim();
  if (task.length < 8) throw httpError('Ne yapmak istediğini en az bir cümleyle anlat.', 400);
  if (task.length > 1600) throw httpError('Görev açıklaması 1600 karakteri aşamaz.', 400);
  if (objective.length < 8) throw httpError('Başarılı bir yanıtın nasıl görüneceğini biraz daha açık yaz.', 400);
  if (objective.length > 900) throw httpError('Başarı ölçütü 900 karakteri aşamaz.', 400);
  const depth = ['fast', 'balanced', 'max'].includes(body.depth) ? body.depth : settings.default_depth;
  const category = categoryBySlug(String(body.category || settings.default_category || 'genel'));
  if (!category || !category.enabled) throw httpError('Seçilen kategori bulunamadı veya kullanıma kapalı.', 400);
  return {
    task,
    objective,
    depth,
    category: category.slug,
    platform: String(body.platform || 'Genel amaçlı yapay zekâ').slice(0, 80),
    audience: String(body.audience || '').slice(0, 300),
    tone: String(body.tone || 'Uzman, açık ve doğal').slice(0, 80),
    format: String(body.format || 'Başlıklı, kolay taranabilir yanıt').slice(0, 120),
    language: String(body.language || 'Türkçe').slice(0, 40),
    context: String(body.context || '').slice(0, 1400),
    constraints: String(body.constraints || '').slice(0, 900),
  };
}

function dateSeries(days = 14) {
  const result = [];
  const now = new Date();
  for (let index = days - 1; index >= 0; index -= 1) {
    const date = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - index));
    result.push(date.toISOString().slice(0, 10));
  }
  return result;
}

function bootstrapEnvAdmin() {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = String(process.env.ADMIN_PASSWORD || '');
  if (!email || password.length < 8) return;
  const existing = db.prepare('SELECT id, role FROM users WHERE email = ?').get(email);
  let userId = existing?.id;
  if (!existing) {
    const settings = getSettings();
    const created = db.prepare("INSERT INTO users (email, name, password_hash, role, plan, credits) VALUES (?, ?, ?, 'admin', 'pro', ?)")
      .run(email, 'Yönetici', makePassword(password), Math.max(100, settings.signup_credits));
    userId = Number(created.lastInsertRowid);
    db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(userId, Math.max(100, settings.signup_credits), 'Yönetici başlangıç kredisi');
    console.log(`Yönetici hesabı oluşturuldu: ${email}`);
  } else if (existing.role !== 'admin') {
    db.prepare("UPDATE users SET role = 'admin', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(existing.id);
    console.log(`Mevcut hesap yönetici yapıldı: ${email}`);
  }
  if (process.env.ADMIN_RESET_PASSWORD === '1' && userId) {
    db.prepare("UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(makePassword(password), userId);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  }
}

cleanup({ force: true });
bootstrapEnvAdmin();
applyMailConfig();
const cleanupTimer = setInterval(cleanup, 6 * 60 * 60 * 1000);
cleanupTimer.unref();

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  /* ── WAF: uygulama katmanı güvenlik duvarı (lib/waf.js) ── */
  const wafIp = clientIp(req);
  const wafUntil = wafBanRemaining(wafIp);
  if (wafUntil) {
    const retry = Math.max(1, Math.ceil((Date.parse(wafUntil) - Date.now()) / 1000));
    send(res, 403, { error: 'Bu adres güvenlik nedeniyle geçici olarak engellendi.', waf: 'banned', until: wafUntil }, { 'Retry-After': String(retry) });
    return;
  }

  const wafVerdict = wafCheck({ method: req.method, url, headers: req.headers, ip: wafIp });
  if (!wafVerdict.ok) {
    let bannedUntil = null;
    if (wafVerdict.attack) {
      const hit = wafRegisterHit(wafIp);
      if (hit.banned && hit.untilIso) {
        try { upsertBan(wafIp, `WAF: ${wafVerdict.rule}`, hit.untilIso, null); } catch { /* bellek kilidi yeterli */ }
        bannedUntil = hit.untilIso;
      }
      if (hit.count === 1 || hit.banned) {
        try {
          audit(null, 'security.waf.block', `ip:${wafIp}`, `${wafVerdict.rule} · ${url.pathname}${url.search}`.slice(0, 280), wafIp);
        } catch { /* günlük yazılamazsa isteği engellemeye devam et */ }
      }
    }
    send(res, wafVerdict.status, { error: wafVerdict.message, waf: wafVerdict.rule, ...(bannedUntil ? { until: bannedUntil } : {}) });
    return;
  }

  if (url.pathname.startsWith('/api/')) {
    const callback = oauthCallbackPath(url.pathname);
    if (!callback && req.method !== 'GET' && req.method !== 'HEAD' && req.headers.origin) {
      let origin;
      try { origin = new URL(req.headers.origin); }
      catch { fail(res, 403, 'Bu istek bu adresten kabul edilmiyor.'); return; }
      if (!req.headers.host || origin.host !== req.headers.host || !['http:', 'https:'].includes(origin.protocol)) {
        fail(res, 403, 'Bu istek bu adresten kabul edilmiyor.'); return;
      }
    }
    if (!callback && ['POST', 'PATCH', 'PUT'].includes(req.method)) {
      const hasBody = Number(req.headers['content-length'] || 0) > 0 || Boolean(req.headers['transfer-encoding']);
      if (hasBody && req.headers['content-type']?.split(';')[0] !== 'application/json') {
        fail(res, 415, 'JSON isteği gerekli.'); return;
      }
    }

    if (url.pathname === '/api/public/config' && req.method === 'GET') {
      send(res, 200, { ...publicConfig(), requireEmailVerification: emailVerificationRequired() ? 1 : 0, inviteRequired: Boolean(String(getSettings().signup_invite_code || '').trim()) }); return;
    }

    if (url.pathname === '/api/ip-debug' && req.method === 'GET') {
      const headers = {};
      for (const name of ['x-forwarded-for', 'x-real-ip', 'x-client-ip', 'cf-connecting-ip', 'forwarded']) {
        if (req.headers[name]) headers[name] = req.headers[name];
      }
      send(res, 200, { ip: clientIp(req), socket: req.socket?.remoteAddress, headers }); return;
    }

    if (url.pathname === '/api/public/categories' && req.method === 'GET') {
      send(res, 200, { categories: enabledCategories() }); return;
    }

    const oauthStartMatch = url.pathname.match(/^\/api\/auth\/(google|apple)\/start$/);
    if (oauthStartMatch && req.method === 'GET') {
      if (!rateLimit(`oauth-start:${clientIp(req)}`, 30, 15 * 60_000)) {
        redirect(res, `/?oauth=error&message=${encodeURIComponent('Çok fazla giriş denemesi. Biraz sonra tekrar dene.')}`);
        return;
      }
      const provider = oauthStartMatch[1];
      try {
        const started = startOauth(provider, publicBase(req), url.searchParams.get('next') || '/');
        redirect(res, started.url); return;
      } catch (error) {
        const message = error.status ? error.message : 'Giriş başlatılamadı.';
        if (!error.status) console.error('OAuth start error', error);
        redirect(res, `/?oauth=error&message=${encodeURIComponent(message)}`); return;
      }
    }

    const oauthCallbackMatch = url.pathname.match(/^\/api\/auth\/(google|apple)\/callback$/);
    if (oauthCallbackMatch && (req.method === 'GET' || req.method === 'POST')) {
      const provider = oauthCallbackMatch[1];
      if (getIpBan(clientIp(req))) { redirect(res, `/?oauth=error&message=${encodeURIComponent('Bu IP adresinden giriş engellendi.')}`); return; }
      try {
        const params = req.method === 'POST'
          ? await readForm(req)
          : Object.fromEntries(url.searchParams);
        if (params.error) throw oauthError(String(params.error_description || params.error).slice(0, 300), 401);
        const result = await completeOauth(provider, params, publicBase(req));
        const token = createSession(result.user.id);
        if (result.created) audit(result.user.id, 'auth.oauth.create', `user:${result.user.id}`, `${provider} ile hesap oluşturuldu.`, clientIp(req));
        else if (result.linked) audit(result.user.id, 'auth.oauth.link', `user:${result.user.id}`, `${provider} hesabı mevcut hesaba bağlandı.`, clientIp(req));
        redirect(res, '/?oauth=ok', { 'Set-Cookie': sessionCookie(token, req) }); return;
      } catch (error) {
        const message = error.status ? error.message : 'Giriş tamamlanamadı. Lütfen tekrar dene.';
        if (!error.status) console.error('OAuth callback error', error);
        redirect(res, `/?oauth=error&message=${encodeURIComponent(String(message).slice(0, 300))}`); return;
      }
    }

    if (url.pathname === '/api/auth/signup' && req.method === 'POST') {
      const signupIp = clientIp(req);
      if (getIpBan(signupIp)) { audit(null, 'security.signup.blocked', `ip:${signupIp}`, 'Banlı IP kayıt denemesi.', signupIp); fail(res, 403, 'Bu IP adresinden hesap açma engellendi.'); return; }
      if (!rateLimit(`signup:${signupIp}`, 8, 15 * 60_000)) { fail(res, 429, 'Çok fazla kayıt denemesi. Biraz sonra tekrar dene.'); return; }
      const settings = getSettings();
      if (!settings.allow_signups) { fail(res, 403, 'Yeni kayıtlar şu anda kapalı.'); return; }
      const body = await readJson(req);
      const inviteCode = String(settings.signup_invite_code || '').trim();
      if (inviteCode) {
        const provided = String(body.invite || '').trim();
        if (provided !== inviteCode) {
          audit(null, 'security.signup.bad_invite', `ip:${signupIp}`, `Davet kodu hatalı · ${String(body.email || '').slice(0, 64)}`, signupIp);
          fail(res, 403, 'Davet kodu hatalı. Doğru kodu girmeden kayıt olamazsın.');
          return;
        }
      }
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const name = String(body.name || '').trim().slice(0, 80);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) { fail(res, 400, 'Geçerli bir e-posta adresi gir.'); return; }
      const emailDomain = email.split('@')[1];
      if (DISPOSABLE_EMAIL_DOMAINS.has(emailDomain)) {
        audit(null, 'security.signup.disposable', `ip:${signupIp}`, `Tek kullanımlık alan reddedildi: ${email.slice(0, 64)}`, signupIp);
        fail(res, 400, 'Tek kullanımlık e-posta adresleri kabul edilmiyor. Kalıcı bir adresle kayıt ol.');
        return;
      }
      if (password.length < 8 || password.length > 200) { fail(res, 400, 'Şifre en az 8 karakter olmalı.'); return; }
      const perIpLimit = Math.max(1, Math.min(50, Number(settings.max_accounts_per_ip) || 3));
      const accountsFromIp = db.prepare(`SELECT COUNT(*) AS count FROM users
        WHERE signup_ip = ? AND created_at > datetime('now', '-24 hours')`).get(signupIp).count;
      if (accountsFromIp >= perIpLimit) {
        audit(null, 'security.signup.ip_limit', `ip:${signupIp}`, `${accountsFromIp}/${perIpLimit} hesap aşıldı: ${email.slice(0, 64)}`, signupIp);
        fail(res, 429, `Aynı IP adresinden son 24 saatte en fazla ${perIpLimit} hesap açılabilir.`);
        return;
      }
      try {
        const isFirstAdmin = db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'").get().count === 0;
        const role = isFirstAdmin ? 'admin' : 'user';
        const result = db.prepare(`INSERT INTO users (email, name, password_hash, role, credits, email_verified, email_verified_at, signup_ip)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
          .run(email, name, makePassword(password), role, settings.signup_credits, isFirstAdmin ? 1 : 0, isFirstAdmin ? new Date().toISOString() : null, signupIp);
        const userId = Number(result.lastInsertRowid);
        db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)')
          .run(userId, settings.signup_credits, role === 'admin' ? 'Yönetici hoş geldin kredisi' : 'Hoş geldin kredisi');
        audit(userId, 'auth.signup', `user:${userId}`, `${email} · hesap oluşturuldu.`, signupIp);
        if (role === 'admin') audit(userId, 'bootstrap.admin', `user:${userId}`, 'İlk kayıt yönetici olarak atandı.', clientIp(req));
        const token = createSession(userId);
        const user = db.prepare(`SELECT id, email, name, role, plan, credits, status, email_verified, email_verified_at
          FROM users WHERE id = ?`).get(userId);
        let verification = null;
        if (!isFirstAdmin && emailVerificationRequired()) {
          const sent = await sendVerification(req, user);
          verification = { required: true, sent: sent.ok, mode: sent.mode, error: sent.ok ? '' : sent.error };
        }
        send(res, 201, { user: userView(user), firstAdmin: role === 'admin', verification }, { 'Set-Cookie': sessionCookie(token, req) });
      } catch (error) {
        if (String(error.message).includes('UNIQUE')) { fail(res, 409, 'Bu e-posta ile bir hesap zaten var.'); return; }
        throw error;
      }
      return;
    }

    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      const loginIp = clientIp(req);
      if (getIpBan(loginIp)) { fail(res, 403, 'Bu IP adresinden giriş engellendi.'); return; }
      const loginKey = `login:${loginIp}`;
      if (!rateLimit(loginKey, 25, 15 * 60_000)) { fail(res, 429, 'Çok fazla hatalı giriş denemesi. 15 dakika sonra tekrar dene veya şifreni sıfırla.'); return; }
      const body = await readJson(req);
      const email = String(body.email || '').trim().toLowerCase();
      const failKey = `lf:${email}:${loginIp}`;
      if (loginFailCount(failKey) >= 5) {
        audit(null, 'auth.login.locked', `ip:${loginIp}`, `15 dk kilit · şifre deneme sayısı aşıldı`, loginIp);
        fail(res, 429, 'Bu e-posta için çok fazla hatalı deneme yapıldı. 15 dakika sonra tekrar dene.');
        return;
      }
      let record = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      // KAPI 2 — E-POSTA BAŞINA (IP'den bağımsız) KİLİT: saldırgan IP rotasyonuyla
      // email+IP anahtarını aşamaz; hesap başına toplam deneme de sınırlanır.
      const emailKey = `ef:${email}`;
      if (loginFailCount(emailKey) >= 20) {
        audit(record?.id ?? null, 'auth.login.locked', `ip:${loginIp}`, `15 dk kilit · ${email.slice(0, 64)} · IP rotasyonlu deneme`, loginIp);
        fail(res, 429, 'Bu e-posta için çok fazla hatalı deneme yapıldı. 15 dakika sonra tekrar dene.');
        return;
      }
      if (!record || !passwordMatches(String(body.password || ''), record.password_hash)) {
        const fails = registerLoginFail(failKey);
        registerLoginFail(emailKey);
        const safeName = record ? record.email : email;
        audit(record?.id ?? null, 'auth.login.failed', `ip:${loginIp}`, `${safeName.slice(0, 64)} · hatalı deneme ${fails}/5`, loginIp);
        if (record && fails >= 5) audit(record.id, 'auth.login.locked', `user:${record.id}`, '5 hata sonrası 15 dakika kilitlendi.', loginIp);
        if (!record) fail(res, 401, 'E-posta veya şifre hatalı.'); else fail(res, 401, 'E-posta veya şifre hatalı.');
        return;
      }
      if (record.status !== 'active') {
        const refreshed = refreshSuspension(record);
        if (refreshed.status !== 'active') {
          audit(record.id, 'security.suspend.login', `user:${record.id}`, 'Askıdaki hesap giriş denedi.', loginIp);
          // Duvara yöneticinin yazdığı gerçek sebep + bitiş tarihi gitsin (login kapısı yolunda da).
          fail(res, 403, 'Bu hesap askıya alınmış.', { banWall: { reason: refreshed.ban_reason || '', until: refreshed.suspended_until || null } });
          return;
        }
        record = refreshed;
      }
      // E-POSTA DOĞRULAMA KAPISI: doğrulama zorunluyken doğrulanmamış hesap giremez.
      if (emailVerificationRequired() && !record.email_verified) {
        const resendOk = rateLimit(`verify-resend:${record.id}`, 3, 15 * 60_000);
        if (resendOk) {
          try { await sendVerification(req, record); } catch { /* sessiz — kullanıcı yine de duvarı görür */ }
        }
        audit(record.id, 'auth.login.unverified', `user:${record.id}`, 'Doğrulanmamış hesap girişi reddedildi; doğrulama bağlantısı yeniden gönderildi.', loginIp);
        fail(res, 403, resendOk
          ? 'E-posta adresin doğrulanmamış. Gelen kutuna doğrulama bağlantısı gönderildi; onayla ve tekrar gir. (Spam klasörüne de bak.)'
          : 'E-posta adresin doğrulanmamış. Gelen kutundaki doğrulama bağlantısını onayla (Spam klasörüne de bak).');
        return;
      }
      loginFails.delete(failKey);
      loginFails.delete(emailKey);
      rateLimitReset(loginKey);
      const token = createSession(record.id);
      const user = db.prepare(`SELECT id, email, name, role, plan, credits, status, email_verified, email_verified_at
        FROM users WHERE id = ?`).get(record.id);
      send(res, 200, { user: userView(user) }, { 'Set-Cookie': sessionCookie(token, req) }); return;
    }

    if (url.pathname === '/api/auth/verify' && req.method === 'GET') {
      const row = consumeEmailToken(url.searchParams.get('token') || '');
      if (!row) { redirect(res, `/?verify=error&message=${encodeURIComponent('Doğrulama bağlantısı geçersiz veya süresi dolmuş.')}`); return; }
      const target = db.prepare('SELECT id, email FROM users WHERE id = ?').get(row.user_id);
      if (!target || target.email.toLowerCase() !== row.email.toLowerCase()) {
        redirect(res, `/?verify=error&message=${encodeURIComponent('Bu bağlantı artık mevcut e-posta adresinle eşleşmiyor.')}`); return;
      }
      db.prepare(`UPDATE users SET email_verified = 1, email_verified_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP WHERE id = ?`).run(target.id);
      audit(null, 'auth.email.verify', `user:${target.id}`, 'E-posta adresi doğrulandı.', clientIp(req));
      redirect(res, '/?verify=ok');
      return;
    }

    if (url.pathname === '/api/auth/verification/resend' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      if (user.email_verified) { send(res, 200, { ok: true, alreadyVerified: true }); return; }
      if (!rateLimit(`verify-resend:${user.id}`, 3, 15 * 60_000)) {
        fail(res, 429, 'Çok fazla doğrulama e-postası istedin. 15 dakika sonra tekrar dene.'); return;
      }
      if (!emailVerificationRequired()) {
        send(res, 200, { ok: false, sent: false, mode: mailStatus().mode, message: 'E-posta gönderimi yapılandırılmadı. Yöneticiden doğrulama bağlantısı isteyebilirsin.' }); return;
      }
      const sent = await sendVerification(req, user);
      audit(user.id, 'auth.email.resend', `user:${user.id}`, `Doğrulama e-postası: ${sent.ok ? 'gönderildi' : sent.error}`, clientIp(req));
      send(res, 200, { ok: sent.ok, sent: sent.ok, mode: sent.mode, error: sent.ok ? '' : sent.error }); return;
    }

    if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
      const token = cookies(req).pl_session;
      if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
      send(res, 200, { ok: true }, { 'Set-Cookie': clearCookie(req) }); return;
    }

    if (url.pathname === '/api/me' && req.method === 'GET') {
      const user = sessionFor(req);
      if (!user) { fail(res, 401, 'Devam etmek için hesabına giriş yap.'); return; }
      // Yasaklı kullanıcıya duvar dön: oturum açık kalır, çıkış/kurtuluş yok.
      const fresh = refreshSuspension(user);
      if (fresh.status !== 'active') {
        recordActivity(fresh.id, clientIp(req), 'GET', '/api/me');
        send(res, 200, { user: userView(fresh), banWall: { reason: fresh.ban_reason || '', until: fresh.suspended_until || null }, demoMode, config: { ...publicConfig(), requireEmailVerification: emailVerificationRequired() && fresh.email_verified === 0 ? 1 : emailVerificationRequired() ? 1 : 0 } }); return;
      }
      const dmUnread = db.prepare('SELECT COUNT(*) AS c FROM forum_dms WHERE recipient_id = ? AND read_at IS NULL').get(fresh.id).c;
      send(res, 200, { user: userView(fresh), demoMode, forumUnread: dmUnread, config: { ...publicConfig(), requireEmailVerification: emailVerificationRequired() ? 1 : 0 } }); return;
    }

    if (url.pathname === '/api/me' && req.method === 'PATCH') {
      const user = requireUser(req, res); if (!user) return;
      const body = await readJson(req);
      const name = body.name !== undefined ? String(body.name).trim().slice(0, 80) : user.name;
      let verification = null;
      let emailChanged = false;
      let nextEmail = String(user.email).toLowerCase();
      if (body.email !== undefined) {
        const candidate = String(body.email).trim().toLowerCase();
        if (candidate !== nextEmail) {
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidate) || candidate.length > 254) { fail(res, 400, 'Geçerli bir e-posta adresi gir.'); return; }
          const record = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
          if (!passwordMatches(String(body.currentPassword || ''), record.password_hash)) { fail(res, 400, 'E-posta değiştirmek için mevcut şifreni gir.'); return; }
          if (db.prepare('SELECT id FROM users WHERE email = ? AND id <> ?').get(candidate, user.id)) { fail(res, 409, 'Bu e-posta başka bir hesapta kullanılıyor.'); return; }
          db.prepare(`UPDATE users SET email = ?, email_verified = 0, email_verified_at = NULL,
            updated_at = CURRENT_TIMESTAMP WHERE id = ?`).run(candidate, user.id);
          db.prepare('DELETE FROM email_tokens WHERE user_id = ?').run(user.id);
          audit(user.id, 'auth.email.change', `user:${user.id}`, `${user.email} → ${candidate}`, clientIp(req));
          nextEmail = candidate;
          emailChanged = true;
        }
      }
      db.prepare('UPDATE users SET name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(name, user.id);
      if (emailChanged && emailVerificationRequired()) {
        const sent = await sendVerification(req, { id: user.id, email: nextEmail, name });
        verification = { required: true, sent: sent.ok, mode: sent.mode, error: sent.ok ? '' : sent.error };
      }
      if (body.newPassword !== undefined) {
        const newPassword = String(body.newPassword || '');
        if (newPassword.length < 8) { fail(res, 400, 'Yeni şifre en az 8 karakter olmalı.'); return; }
        const record = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
        if (!passwordMatches(String(body.currentPassword || ''), record.password_hash)) { fail(res, 400, 'Mevcut şifre hatalı.'); return; }
        db.prepare('UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(makePassword(newPassword), user.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
        const token = createSession(user.id);
        const updated = db.prepare(`SELECT id, email, name, role, plan, credits, status, email_verified, email_verified_at
          FROM users WHERE id = ?`).get(user.id);
        send(res, 200, { user: userView(updated), verification }, { 'Set-Cookie': sessionCookie(token, req) }); return;
      }
      const updated = db.prepare(`SELECT id, email, name, role, plan, credits, status, email_verified, email_verified_at
        FROM users WHERE id = ?`).get(user.id);
      send(res, 200, { user: userView(updated), verification }); return;
    }

    if (url.pathname === '/api/generate' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const settings = getSettings();
      if (settings.maintenance && !isStaff(user)) { fail(res, 503, 'Sistem bakımda. Kısa süre sonra tekrar dene.'); return; }
      if (emailVerificationRequired() && !user.email_verified && !isStaff(user)) {
        fail(res, 403, 'Üretime başlamak için e-posta adresini doğrula. Profil & güvenlik bölümünden doğrulama bağlantısını yeniden isteyebilirsin.'); return;
      }
      if (!rateLimit(`generate:${user.id}`, 8, 60_000)) { fail(res, 429, 'Dakikada en fazla 8 çalıştırma başlatabilirsin.'); return; }
      const active = db.prepare("SELECT id FROM generation_runs WHERE user_id = ? AND status IN ('queued','running','synthesizing') LIMIT 1").get(user.id);
      if (active) { fail(res, 409, 'Zaten devam eden bir çalıştırman var. Onun tamamlanmasını bekle.'); return; }
      const body = await readJson(req);
      const options = validateGenerate(body, settings);

      // YETKİ: admin/mod krediden muaf — kredisi sınırsız akar, bakiyesi düşülmez.
      const cost = Math.max(0, settings.credits_per_run);
      if (!isStaff(user)) {
        const fresh = db.prepare('SELECT credits FROM users WHERE id = ?').get(user.id);
        if (!fresh || fresh.credits < cost) { fail(res, 402, 'Kredin kalmadı. Planını yükselterek devam edebilirsin.'); return; }
      }

      // Genesis persona: kullanıcı yaratılan zekâyı seçtiyse kimliğini bu üretime giydir.
      if (Number(body.genesisModel) > 0) {
        const row = getGenesisRow(body.genesisModel);
        if (row && row.enabled && row.status === 'done') {
          const persona = personaText(row);
          if (persona) {
            options.genesisPersona = persona.slice(0, 1800);
            db.prepare('UPDATE genesis_models SET uses = uses + 1 WHERE id = ?').run(row.id);
          }
        }
      }

      const providers = planProviders(enabledProviders(), options.depth, settings);
      const freeRun = isStaff(user);
      db.exec('BEGIN IMMEDIATE');
      let runId;
      try {
        const inserted = db.prepare(`INSERT INTO generation_runs
          (user_id, status, depth, category, task, options, provider_total, credits_used, mode)
          VALUES (?, 'queued', ?, ?, ?, ?, ?, ?, ?)`)
          .run(user.id, options.depth, options.category, options.task, JSON.stringify(options), providers.length, freeRun ? 0 : cost, providers.length ? 'ensemble' : 'local');
        runId = Number(inserted.lastInsertRowid);
        const insertRunProvider = db.prepare(`INSERT INTO run_providers
          (run_id, provider_id, provider_slug, provider_label, model, status) VALUES (?, ?, ?, ?, ?, 'queued')`);
        for (const provider of providers) {
          insertRunProvider.run(runId, provider.id, provider.slug, provider.label, provider.model);
        }
        if (!freeRun && cost > 0) {
          const debit = db.prepare('UPDATE users SET credits = credits - ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND credits >= ?').run(cost, user.id, cost);
          if (!debit.changes) { db.exec('ROLLBACK'); fail(res, 402, 'Kredin kalmadı.'); return; }
          db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(user.id, -cost, 'Prompt üretimi');
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      executeRun(runId).catch((error) => console.error('Background run error', runId, error));
      const freshUser = db.prepare('SELECT id, email, name, role, plan, credits, status FROM users WHERE id = ?').get(user.id);
      send(res, 202, { run: runView(runId, user.id), user: userView(freshUser) }); return;
    }

    if (url.pathname === '/api/genesis' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const settings = getSettings();
      if (settings.maintenance && !isStaff(user)) { fail(res, 503, 'Sistem bakımda. Kısa süre sonra tekrar dene.'); return; }
      if (!rateLimit(`genesis:${user.id}`, 3, 60 * 60_000)) { fail(res, 429, 'Model yaratma limitin dolmuş. Bir saat sonra tekrar dene.'); return; }
      const body = await readJson(req);
      const name = String(body.name || '').trim().slice(0, 40);
      const brief = String(body.brief || '').trim().slice(0, 600);
      if (name.length < 2) { fail(res, 400, 'Yeni zekâya bir isim ver (en az 2 karakter).'); return; }
      // Sıfır sağlayıcı: local fallback yine de calisir (konsensus Vinovix Core'dan gelir).
      const providerCount = enabledProviders().length;
      if (!providerCount) { fail(res, 503, 'Yaratma odası açık değil: sağlayıcı bağlı değil. Yönetici panele anahtar eklemeli.'); return; }
      const cost = genesisCost();
      // YETKİ: admin/mod zekâ yaratmayı da ücretsiz yapar.
      if (!isStaff(user)) {
        const fresh = db.prepare('SELECT credits FROM users WHERE id = ?').get(user.id);
        if (!fresh || fresh.credits < cost) { fail(res, 402, `Model yaratma ${cost} kredi. Kredin kalmadı.`); return; }
      }
      db.exec('BEGIN IMMEDIATE');
      let genesisId;
      try {
        if (!isStaff(user)) {
          const debit = db.prepare('UPDATE users SET credits = credits - ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND credits >= ?').run(cost, user.id, cost);
          if (!debit.changes) { db.exec('ROLLBACK'); fail(res, 402, `Model yaratma ${cost} kredi. Kredin kalmadı.`); return; }
          db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(user.id, -cost, 'Genesis: yeni zekâ yaratma');
        }
        const inserted = db.prepare(`INSERT INTO genesis_models (name, brief, creator_id, status, spec)
          VALUES (?, ?, ?, 'queued', ?)`).run(name, brief, user.id, JSON.stringify({ status: 'queued', log: [] }));
        genesisId = Number(inserted.lastInsertRowid);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      audit(user.id, 'genesis.create', `genesis:${genesisId}`, `Yeni zekâ "yaratım başlatıldı: ${name}"`, clientIp(req));
      runGenesis(genesisId).catch((error) => console.error('Genesis error', genesisId, error));
      const freshUser = db.prepare('SELECT id, email, name, role, plan, credits, status FROM users WHERE id = ?').get(user.id);
      send(res, 202, { id: genesisId, user: userView(freshUser) }); return;
    }

    if (url.pathname === '/api/genesis/models' && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const models = listGenesisModels().map(({ spec, ...rest }) => ({ ...rest, ready: spec.status === 'done' && Boolean(spec.design) }));
      send(res, 200, { models, cost: genesisCost() }); return;
    }

    const genesisMatch = url.pathname.match(/^\/api\/genesis\/(\d+)$/);
    if (genesisMatch && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const row = getGenesisRow(genesisMatch[1]);
      if (!row) { fail(res, 404, 'Genesis kaydı bulunamadı.'); return; }
      if (row.creator_id !== user.id && !isStaff(user)) { fail(res, 403, 'Bu genesis kaydına erişim yetkin yok.'); return; }
      send(res, 200, { genesis: { id: row.id, name: row.name, status: row.status, spec: safeJson(row.spec, {}) } }); return;
    }

    if (url.pathname === '/api/admin/genesis' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      send(res, 200, { models: listGenesisModels({ includeDisabled: true }) }); return;
    }

    const genesisAdminMatch = url.pathname.match(/^\/api\/admin\/genesis\/(\d+)$/);
    if (genesisAdminMatch && (req.method === 'PATCH' || req.method === 'DELETE')) {
      const admin = requireAdmin(req, res); if (!admin) return;
      const id = Number(genesisAdminMatch[1]);
      if (req.method === 'DELETE') {
        const r = db.prepare('DELETE FROM genesis_models WHERE id = ?').run(id);
        audit(admin.id, 'genesis.delete', `genesis:${id}`, r.changes ? 'Yaratılan zekâ silindi.' : 'Genesis kaydı bulunamadı.', clientIp(req));
        send(res, 200, { ok: r.changes > 0 }); return;
      }
      const body = await readJson(req);
      const r = db.prepare('UPDATE genesis_models SET enabled = ? WHERE id = ?').run(body.enabled ? 1 : 0, id);
      audit(admin.id, 'genesis.toggle', `genesis:${id}`, `Yaratılan zekâ ${body.enabled ? 'etkinleştirildi' : 'kapatıldı'}.`, clientIp(req));
      send(res, 200, { ok: r.changes > 0 }); return;
    }

    const runMatch = url.pathname.match(/^\/api\/runs\/(\d+)$/);
    if (runMatch && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const run = runView(Number(runMatch[1]), user.id);
      if (!run) { fail(res, 404, 'Çalıştırma bulunamadı.'); return; }
      send(res, 200, { run }); return;
    }

    if (url.pathname === '/api/history' && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const prompts = db.prepare(`SELECT id, title, task, goal, model, category, language, result, meta, is_favorite AS isFavorite,
        created_at AS createdAt FROM prompts WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 60`).all(user.id)
        .map((prompt) => ({ ...prompt, meta: safeJson(prompt.meta, {}) }));
      send(res, 200, { prompts }); return;
    }

    const promptMatch = url.pathname.match(/^\/api\/prompts\/(\d+)$/);
    if (promptMatch && (req.method === 'DELETE' || req.method === 'PATCH')) {
      const user = requireUser(req, res); if (!user) return;
      const prompt = db.prepare('SELECT id, user_id, is_favorite FROM prompts WHERE id = ?').get(Number(promptMatch[1]));
      if (!prompt || prompt.user_id !== user.id) { fail(res, 404, 'Prompt bulunamadı.'); return; }
      if (req.method === 'DELETE') {
        db.prepare('DELETE FROM prompts WHERE id = ?').run(prompt.id);
        send(res, 200, { deleted: true, id: prompt.id }); return;
      }
      const body = await readJson(req);
      if (typeof body.isFavorite === 'boolean') {
        db.prepare('UPDATE prompts SET is_favorite = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(body.isFavorite ? 1 : 0, prompt.id);
      }
      send(res, 200, { prompt: { id: prompt.id, isFavorite: Boolean(body.isFavorite) } }); return;
    }

    if (url.pathname === '/api/vino/chat' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const settings = getSettings();
      if (settings.maintenance && !isStaff(user)) { fail(res, 503, 'Sistem bakımda. Kısa süre sonra tekrar dene.'); return; }
      if (!rateLimit(`vino:minute:${user.id}`, 12, 60_000)) {
        fail(res, 429, 'Vino AI için dakikada en fazla 12 mesaj gönderebilirsin. Biraz bekleyip tekrar dene.'); return;
      }
      if (!rateLimit(`vino:hour:${user.id}`, 120, 3_600_000)) {
        fail(res, 429, 'Vino AI saatlik mesaj sınırına ulaştın. Bir süre sonra tekrar dene.'); return;
      }

      const body = await readJson(req, 120_000);
      const rawMessages = Array.isArray(body.messages) ? body.messages.slice(-16) : [];
      const messages = [];
      let totalChars = 0;
      for (let index = rawMessages.length - 1; index >= 0; index -= 1) {
        const item = rawMessages[index];
        const role = item?.role === 'assistant' ? 'assistant' : 'user';
        const content = String(item?.content ?? '').trim().slice(0, 4000);
        if (!content) continue;
        if (messages.length && totalChars + content.length > 16_000) break;
        messages.unshift({ role, content });
        totalChars += content.length;
      }
      if (!messages.length || messages[messages.length - 1].role !== 'user') {
        fail(res, 400, 'Vino AI’ye göndermek için bir mesaj yaz.'); return;
      }

      // Zero-cost guard: Vino AI only talks to free/local catalogue entries,
      // even if the admin later turns free mode off for the ensemble engine.
      const providers = enabledProviders().filter((provider) => isFreeProvider(provider));
      if (!providers.length) {
        fail(res, 503, 'Vino AI şu anda kullanılamıyor: bağlı ücretsiz model yok. Yönetici panelinden ücretsiz bir sağlayıcı bağla.'); return;
      }

      let lastError = null;
      for (const provider of providers.slice(0, 4)) {
        try {
          const result = await callProvider(provider, {
            system: VINO_SYSTEM_PROMPT,
            messages,
            maxTokens: 1100,
            temperature: 0.7,
            timeoutMs: 45_000,
          });
          recordProviderHealth(provider.id, { status: 'ok', latencyMs: result.latencyMs });
          send(res, 200, {
            reply: result.text,
            provider: provider.label,
            model: result.model,
            latencyMs: result.latencyMs,
          });
          return;
        } catch (error) {
          lastError = error;
          recordProviderHealth(provider.id, { status: 'error', latencyMs: null, error: error.message });
          console.error(`Vino AI sağlayıcı hatası (${provider.slug}):`, error.message);
        }
      }
      console.error('Vino AI yanıt üretemedi:', lastError);
      fail(res, 502, 'Vino AI şu anda yanıt veremiyor. Biraz sonra tekrar dene.');
      return;
    }

    if (url.pathname === '/api/plan/demo-pro' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const settings = getSettings();
      if (!settings.demoPro && !demoMode) { fail(res, 403, 'Demo planı şu anda kapalı.'); return; }
      db.exec('BEGIN IMMEDIATE');
      try {
        const changed = db.prepare("UPDATE users SET plan = 'pro', credits = credits + 100, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND plan = 'free'").run(user.id);
        if (changed.changes) db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, 100, ?)').run(user.id, 'Demo Pro paketi · 100 kredi');
        db.exec('COMMIT');
      } catch (error) { db.exec('ROLLBACK'); throw error; }
      const updated = db.prepare('SELECT id, email, name, role, plan, credits, status FROM users WHERE id = ?').get(user.id);
      send(res, 200, { user: userView(updated) }); return;
    }

    if (url.pathname === '/api/admin/overview' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const stats = db.prepare(`SELECT
        COUNT(*) AS totalUsers,
        SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS activeUsers,
        SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) AS admins,
        SUM(CASE WHEN plan = 'pro' THEN 1 ELSE 0 END) AS proUsers,
        COALESCE(SUM(credits), 0) AS creditsInCirculation FROM users`).get();
      const promptStats = db.prepare(`SELECT COUNT(*) AS totalPrompts,
        SUM(CASE WHEN created_at >= datetime('now', '-1 day') THEN 1 ELSE 0 END) AS promptsToday FROM prompts`).get();
      const runStats = db.prepare(`SELECT COUNT(*) AS totalRuns,
        SUM(CASE WHEN created_at >= datetime('now', '-1 day') THEN 1 ELSE 0 END) AS runsToday,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completedRuns,
        SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failedRuns,
        COALESCE(AVG(CASE WHEN duration_ms IS NOT NULL THEN duration_ms END), 0) AS avgDuration
        FROM generation_runs`).get();
      const providerStats = db.prepare(`SELECT COUNT(*) AS total,
        SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS enabled FROM providers`).get();
      const recentUsers = db.prepare(`SELECT id, email, role, plan, credits, status, created_at AS createdAt
        FROM users ORDER BY id DESC LIMIT 6`).all();
      const recentRuns = db.prepare(`SELECT generation_runs.id, generation_runs.status, generation_runs.task,
        generation_runs.depth, generation_runs.provider_ok AS providerOk, generation_runs.provider_failed AS providerFailed,
        generation_runs.duration_ms AS durationMs, generation_runs.created_at AS createdAt, users.email
        FROM generation_runs JOIN users ON users.id = generation_runs.user_id ORDER BY generation_runs.id DESC LIMIT 8`).all();
      const providerHealth = listProviders().filter((provider) => provider.enabled || provider.last_checked_at)
        .slice(0, 12).map(providerView);
      const topProviders = db.prepare(`SELECT provider_label AS label, COUNT(*) AS runs,
        SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) AS ok,
        CAST(AVG(CASE WHEN latency_ms IS NOT NULL THEN latency_ms END) AS INTEGER) AS avgLatency
        FROM run_providers WHERE role = 'analyst' GROUP BY provider_label ORDER BY runs DESC LIMIT 6`).all();
      const runSeries = db.prepare(`SELECT date(created_at) AS day, COUNT(*) AS count FROM generation_runs
        WHERE created_at >= date('now', '-13 days') GROUP BY day`).all();
      const promptSeries = db.prepare(`SELECT date(created_at) AS day, COUNT(*) AS count FROM prompts
        WHERE created_at >= date('now', '-13 days') GROUP BY day`).all();
      const days = dateSeries(14);
      const runMap = Object.fromEntries(runSeries.map((row) => [row.day, row.count]));
      const promptMap = Object.fromEntries(promptSeries.map((row) => [row.day, row.count]));
      const warnings = [];
      if (!providerStats.enabled) warnings.push('Henüz etkin bir API sağlayıcısı yok. Site şimdilik yerel motorla çalışıyor.');
      if (usesDefaultSecret()) warnings.push('APP_SECRET tanımlı değil. Üretimde güçlü bir anahtar tanımla; API anahtarları bu sırla şifrelenir.');
      const successDenominator = Number(runStats.completedRuns || 0) + Number(runStats.failedRuns || 0);
      send(res, 200, {
        stats: {
          ...stats,
          ...promptStats,
          ...runStats,
          providersTotal: providerStats.total,
          providersEnabled: providerStats.enabled,
          successRate: successDenominator ? Math.round((Number(runStats.completedRuns) / successDenominator) * 100) : 0,
        },
        chart: days.map((day) => ({ day, runs: runMap[day] || 0, prompts: promptMap[day] || 0 })),
        recentUsers,
        recentRuns,
        providerHealth,
        topProviders,
        warnings,
      }); return;
    }

    if (url.pathname === '/api/admin/categories' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const usage = db.prepare('SELECT category, COUNT(*) AS count FROM prompts GROUP BY category').all();
      const counts = Object.fromEntries(usage.map((row) => [row.category, row.count]));
      send(res, 200, {
        categories: listCategories().map((row) => ({ ...categoryView(row), promptCount: counts[row.slug] || 0 })),
        defaultCategory: getSettings().default_category || 'genel',
      }); return;
    }

    if (url.pathname === '/api/admin/categories' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const payload = categoryPayload(body);
      if (categoryBySlug(payload.slug)) { fail(res, 409, 'Bu kategori adresi (slug) zaten kullanılıyor.'); return; }
      const created = db.prepare(`INSERT INTO categories
        (slug, name, tagline, description, glyph, accent, guidance, sections, examples, sort_order, enabled, is_system)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`)
        .run(payload.slug, payload.name, payload.tagline, payload.description, payload.glyph, payload.accent,
          payload.guidance, JSON.stringify(payload.sections), JSON.stringify(payload.examples),
          payload.sortOrder, payload.enabled ? 1 : 0);
      audit(admin.id, 'category.create', `category:${created.lastInsertRowid}`, payload.name, clientIp(req));
      send(res, 201, { category: { ...categoryView(db.prepare('SELECT * FROM categories WHERE id = ?').get(created.lastInsertRowid)), promptCount: 0 } }); return;
    }

    const adminCategoryMatch = url.pathname.match(/^\/api\/admin\/categories\/(\d+)$/);
    if (adminCategoryMatch && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const current = categoryById(Number(adminCategoryMatch[1]));
      if (!current) { fail(res, 404, 'Kategori bulunamadı.'); return; }
      const body = await readJson(req);
      const payload = categoryPayload(body, current);
      payload.slug = current.slug;
      db.prepare(`UPDATE categories SET name = ?, tagline = ?, description = ?, glyph = ?, accent = ?, guidance = ?,
        sections = ?, examples = ?, sort_order = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
        .run(payload.name, payload.tagline, payload.description, payload.glyph, payload.accent, payload.guidance,
          JSON.stringify(payload.sections), JSON.stringify(payload.examples), payload.sortOrder, payload.enabled ? 1 : 0, current.id);
      if (!payload.enabled && (getSettings().default_category || 'genel') === current.slug) {
        const fallback = enabledCategories().find((category) => category.slug !== current.slug);
        setSetting('default_category', fallback ? fallback.slug : 'genel');
      }
      audit(admin.id, 'category.update', `category:${current.id}`, payload.name, clientIp(req));
      const updated = categoryById(current.id);
      const promptCount = db.prepare('SELECT COUNT(*) AS count FROM prompts WHERE category = ?').get(current.slug).count;
      send(res, 200, { category: { ...updated, promptCount } }); return;
    }

    if (adminCategoryMatch && req.method === 'DELETE') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const current = categoryById(Number(adminCategoryMatch[1]));
      if (!current) { fail(res, 404, 'Kategori bulunamadı.'); return; }
      if (current.isSystem) {
        db.prepare('UPDATE categories SET enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(current.id);
      } else {
        db.prepare('DELETE FROM categories WHERE id = ?').run(current.id);
      }
      if ((getSettings().default_category || 'genel') === current.slug) {
        const fallback = enabledCategories()[0];
        setSetting('default_category', fallback ? fallback.slug : 'genel');
      }
      audit(admin.id, 'category.delete', `category:${current.id}`, current.name, clientIp(req));
      send(res, 200, { deleted: true, id: current.id, disabled: current.isSystem }); return;
    }

    if (url.pathname === '/api/admin/oauth' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      send(res, 200, {
        publicUrl: publicBase(req),
        redirectUris: {
          google: `${publicBase(req)}/api/auth/google/callback`,
          apple: `${publicBase(req)}/api/auth/apple/callback`,
        },
        providers: {
          google: oauthCredentialView('google'),
          apple: oauthCredentialView('apple'),
        },
      }); return;
    }

    const adminOauthMatch = url.pathname.match(/^\/api\/admin\/oauth\/(google|apple)$/);
    if (adminOauthMatch && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const provider = adminOauthMatch[1];
      const body = await readJson(req);
      const enabled = body.enabled === undefined ? undefined : Boolean(body.enabled);
      const saved = saveOauthCredentials(provider, {
        clientId: body.clientId,
        clientSecret: body.clientSecret,
        teamId: body.teamId,
        keyId: body.keyId,
        privateKey: body.privateKey,
        clearClientSecret: Boolean(body.clearClientSecret),
        clearPrivateKey: Boolean(body.clearPrivateKey),
      }, { enabled });
      audit(admin.id, 'oauth.update', `oauth:${provider}`, saved.enabled ? 'etkin' : 'devre dışı', clientIp(req));
      send(res, 200, { provider: oauthCredentialView(provider) }); return;
    }

    if (url.pathname === '/api/admin/setup' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const settings = getSettings();
      const providersWithKey = db.prepare("SELECT COUNT(*) AS count FROM providers WHERE enabled = 1 AND (api_key <> '' OR requires_key = 0)").get().count;
      const enabledCount = enabledProviders().length;
      const categoriesCount = enabledCategories().length;
      const userCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
      const adminCount = db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'").get().count;
      const google = oauthCredentialView('google');
      const apple = oauthCredentialView('apple');
      const secureSecret = !usesDefaultSecret();
      const steps = [
        { id: 'secret', title: 'Uygulama sırrını belirle', detail: 'APP_SECRET ortam değişkenini güçlü bir değerle tanımla. API anahtarları bu sırla şifrelenir.', done: secureSecret, required: true, action: 'settings' },
        { id: 'admin', title: 'Yönetici hesabı hazır', detail: 'İlk kayıt otomatik yönetici olur veya ADMIN_EMAIL / ADMIN_PASSWORD ile oluşturulur.', done: adminCount > 0, required: true, action: 'users' },
        { id: 'providers', title: 'Model sağlayıcılarını bağla', detail: 'En az bir sağlayıcıya API anahtarı ekle; konsensüs gerçek modellerle çalışsın.', done: providersWithKey > 0, required: true, action: 'providers' },
        { id: 'categories', title: 'Kategorileri düzenle', detail: 'Görsel, kod, metin gibi üretim modlarını aç, kapat veya kendi kategorini ekle.', done: categoriesCount > 0, required: false, action: 'categories' },
        { id: 'oauth', title: 'Google veya Apple girişini aç', detail: 'İstemci bilgilerini girerek tek tıkla girişi etkinleştir.', done: google.ready || apple.ready, required: false, action: 'identity' },
      ];
      send(res, 200, {
        steps,
        publicUrl: publicBase(req),
        redirectUris: {
          google: `${publicBase(req)}/api/auth/google/callback`,
          apple: `${publicBase(req)}/api/auth/apple/callback`,
        },
        providers: { google, apple },
        counts: {
          users: userCount,
          admins: adminCount,
          providersEnabled: enabledCount,
          providersWithKey,
          categories: categoriesCount,
          categoriesTotal: listCategories().length,
        },
        settings: {
          allowSignups: settings.allow_signups === 1,
          defaultCategory: settings.default_category,
          publicUrl: settings.public_url || '',
        },
      }); return;
    }

    if (url.pathname === '/api/admin/providers' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const rows = listProviders();
      const freeMode = freeModeActive();
      send(res, 200, {
        providers: rows.map((row) => {
          const provider = providerView(row);
          return { ...provider, free: isFreeProvider(provider), usage: providerUsageToday(row.id) };
        }),
        groups: [...new Set(rows.map((provider) => provider.group_name))],
        activeCount: enabledProviders().length,
        freeMode,
      }); return;
    }

    if (url.pathname === '/api/admin/providers' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const label = String(body.label || '').trim().slice(0, 80);
      const baseUrl = String(body.baseUrl || '').trim().slice(0, 300);
      const model = String(body.model || '').trim().slice(0, 160);
      const protocol = ['openai', 'anthropic', 'gemini', 'azure'].includes(body.protocol) ? body.protocol : 'openai';
      if (!label || !model) { fail(res, 400, 'Sağlayıcı adı ve model alanı zorunlu.'); return; }
      if (!/^https?:\/\//i.test(baseUrl)) { fail(res, 400, 'Base URL http:// veya https:// ile başlamalı.'); return; }
      const slugBase = label.toLocaleLowerCase('tr-TR').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'custom';
      const slug = `${slugBase}-${randomToken(3).toLowerCase()}`;
      const apiKey = String(body.apiKey || '').trim();
      const requiresKey = body.requiresKey === false ? 0 : 1;
      const enabled = body.enabled === false ? 0 : (apiKey || !requiresKey ? 1 : 0);
      const created = db.prepare(`INSERT INTO providers
        (slug, label, vendor, group_name, protocol, base_url, model, api_key, enabled, priority, weight, max_tokens, temperature, note, docs_url, key_placeholder, requires_key, is_custom)
        VALUES (?, ?, ?, 'custom', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`)
        .run(slug, label, String(body.vendor || label).slice(0, 80), protocol, baseUrl, model, apiKey ? encryptSecret(apiKey) : '',
          enabled, Number(body.priority) || 100, Number(body.weight) || 50, Number(body.maxTokens) || 1200,
          Number(body.temperature) || 0.55, String(body.note || '').slice(0, 400), String(body.docsUrl || '').slice(0, 300),
          String(body.keyPlaceholder || 'API anahtarı').slice(0, 80), requiresKey);
      audit(admin.id, 'provider.create', `provider:${created.lastInsertRowid}`, label, clientIp(req));
      const provider = db.prepare('SELECT * FROM providers WHERE id = ?').get(created.lastInsertRowid);
      send(res, 201, { provider: providerView(provider) }); return;
    }

    const providerMatch = url.pathname.match(/^\/api\/admin\/providers\/(\d+)$/);
    if (providerMatch && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const provider = db.prepare('SELECT * FROM providers WHERE id = ?').get(Number(providerMatch[1]));
      if (!provider) { fail(res, 404, 'Sağlayıcı bulunamadı.'); return; }
      const body = await readJson(req);
      const fields = [];
      const values = [];
      const push = (column, value) => { fields.push(`${column} = ?`); values.push(value); };
      if (body.label !== undefined) push('label', String(body.label).trim().slice(0, 80));
      if (body.baseUrl !== undefined) {
        const baseUrl = String(body.baseUrl).trim().slice(0, 300);
        if (!/^https?:\/\//i.test(baseUrl)) { fail(res, 400, 'Base URL http:// veya https:// ile başlamalı.'); return; }
        push('base_url', baseUrl);
      }
      if (body.model !== undefined) push('model', String(body.model).trim().slice(0, 160));
      if (body.protocol !== undefined && ['openai', 'anthropic', 'gemini', 'azure'].includes(body.protocol)) push('protocol', body.protocol);
      if (body.priority !== undefined) push('priority', Math.max(0, Math.min(999, Number(body.priority) || 0)));
      if (body.weight !== undefined) push('weight', Math.max(0, Math.min(100, Number(body.weight) || 0)));
      if (body.maxTokens !== undefined) push('max_tokens', Math.max(128, Math.min(16000, Number(body.maxTokens) || 1200)));
      if (body.temperature !== undefined) push('temperature', Math.max(0, Math.min(2, Number(body.temperature) || 0)));
      if (body.note !== undefined) push('note', String(body.note).slice(0, 400));
      if (body.headers !== undefined) {
        if (typeof body.headers !== 'object' || Array.isArray(body.headers)) { fail(res, 400, 'Headers bir JSON nesnesi olmalı.'); return; }
        push('headers', JSON.stringify(body.headers).slice(0, 4000));
      }
      if (body.requiresKey !== undefined) push('requires_key', body.requiresKey ? 1 : 0);
      if (body.clearKey) push('api_key', '');
      else if (body.apiKey !== undefined && String(body.apiKey).trim()) push('api_key', encryptSecret(String(body.apiKey).trim()));

      const nextRequiresKey = body.requiresKey !== undefined ? Boolean(body.requiresKey) : Boolean(provider.requires_key);
      const hasKey = body.clearKey ? false : (body.apiKey ? true : Boolean(provider.api_key));
      let nextEnabled = body.enabled !== undefined ? Boolean(body.enabled) : Boolean(provider.enabled);
      if (body.apiKey && body.enabled === undefined && nextRequiresKey) nextEnabled = true;
      if (nextEnabled && nextRequiresKey && !hasKey) { fail(res, 400, 'Bu sağlayıcı için önce bir API anahtarı kaydet.'); return; }
      push('enabled', nextEnabled ? 1 : 0);
      if (body.lastStatus === 'untested') push('last_status', 'untested');
      push('updated_at', new Date().toISOString().slice(0, 19).replace('T', ' '));
      db.prepare(`UPDATE providers SET ${fields.join(', ')} WHERE id = ?`).run(...values, provider.id);
      audit(admin.id, 'provider.update', `provider:${provider.id}`, provider.label, clientIp(req));
      const updated = db.prepare('SELECT * FROM providers WHERE id = ?').get(provider.id);
      send(res, 200, { provider: providerView(updated) }); return;
    }

    if (providerMatch && req.method === 'DELETE') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const provider = db.prepare('SELECT * FROM providers WHERE id = ?').get(Number(providerMatch[1]));
      if (!provider) { fail(res, 404, 'Sağlayıcı bulunamadı.'); return; }
      if (!provider.is_custom) { fail(res, 403, 'Katalogdaki sağlayıcılar silinemez; devre dışı bırakabilirsin.'); return; }
      db.prepare('DELETE FROM providers WHERE id = ?').run(provider.id);
      audit(admin.id, 'provider.delete', `provider:${provider.id}`, provider.label, clientIp(req));
      send(res, 200, { deleted: true, id: provider.id }); return;
    }

    const testMatch = url.pathname.match(/^\/api\/admin\/providers\/(\d+)\/test$/);
    if (testMatch && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      if (!rateLimit(`test:${admin.id}`, 20, 60_000)) { fail(res, 429, 'Çok fazla test isteği. Biraz bekle.'); return; }
      const provider = providerById(Number(testMatch[1]));
      if (!provider) { fail(res, 404, 'Sağlayıcı bulunamadı.'); return; }
      if (freeModeActive() && !isFreeProvider(provider)) { fail(res, 400, 'Ücretsiz mod açıkken ücretli sağlayıcılar test edilemez. Ayarlar bölümünden ücretsiz modu kapatabilirsin.'); return; }
      if (provider.requiresKey && !provider.apiKey) { fail(res, 400, 'Test için önce API anahtarını kaydet.'); return; }
      try {
        const result = await testProvider(provider);
        recordProviderHealth(provider.id, { status: 'online', latencyMs: result.latencyMs });
        audit(admin.id, 'provider.test', `provider:${provider.id}`, `online · ${result.latencyMs}ms`, clientIp(req));
        send(res, 200, { ok: true, ...result }); return;
      } catch (error) {
        recordProviderHealth(provider.id, { status: 'error', error: error.message });
        audit(admin.id, 'provider.test', `provider:${provider.id}`, `error · ${error.message}`, clientIp(req));
        send(res, 200, { ok: false, error: error.message }); return;
      }
    }

    /* --------------------------------------------------------------------------
       FORUM + DM — topluluk alanı (Vinovix prompt aracının yan özelliği)
       -------------------------------------------------------------------------- */

    /* --------------------------------------------------------------------------
       CANLI SOHBET — tek kanal anlık akış. İstemci `after` imleciyle yalnızca
       yeni mesajları çeker (3 sn polling); kadro mesajı soft-delete edebilir.
       -------------------------------------------------------------------------- */

    if (url.pathname === '/api/chat/messages' && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      if (getSetting('chat_enabled') !== '1') { send(res, 200, { messages: [], chatEnabled: false, online: 0, canModerate: false }); return; }
      const after = Math.max(0, Number(url.searchParams.get('after')) || 0);
      const rows = after > 0
        ? db.prepare(`SELECT m.id, m.user_id AS userId, m.body, m.status, m.created_at AS createdAt,
            u.name AS authorName, u.role AS authorRole
            FROM chat_messages m JOIN users u ON u.id = m.user_id
            WHERE m.id > ? AND m.status = 'visible' ORDER BY m.id ASC LIMIT 120`).all(after)
        : db.prepare(`SELECT id, userId, body, status, createdAt, authorName, authorRole FROM (
            SELECT m.id, m.user_id AS userId, m.body, m.status, m.created_at AS createdAt,
              u.name AS authorName, u.role AS authorRole
            FROM chat_messages m JOIN users u ON u.id = m.user_id
            WHERE m.status = 'visible' ORDER BY m.id DESC LIMIT 80)
            ORDER BY id ASC`).all();
      const ranks = forumRanksByUserIds(rows.map((row) => row.userId));
      for (const row of rows) {
        const rank = ranks.get(row.userId);
        row.authorRank = rank?.title || 'ÜYE';
        row.authorRankKey = rank?.key || 'uye';
      }
      const online = Number(db.prepare("SELECT COUNT(DISTINCT user_id) AS c FROM user_activity WHERE created_at >= datetime('now', '-5 minutes')").get()?.c) || 0;
      send(res, 200, { messages: rows, chatEnabled: true, online: Math.max(online, 1), canModerate: isForumMod(user) });
      return;
    }

    if (url.pathname === '/api/chat/messages' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      if (getSetting('chat_enabled') !== '1') { fail(res, 503, 'Canlı sohbet şu anda kapalı.'); return; }
      const body = await readJson(req);
      const text = String(body.body || '').trim();
      if (!text) { fail(res, 400, 'Mesaj boş olamaz.'); return; }
      if (text.length > 500) { fail(res, 400, 'Sohbet mesajı 500 karakteri aşamaz.'); return; }
      // RÜTBE KAPISI: yeni üye sohbette de link paylaşamaz.
      if (FORUM_LINK_BLOCK_RANKS.has(forumRankFor(user).key) && /(https?:\/\/|www\.)/i.test(text)) {
        fail(res, 403, 'YENİ ÜYE rütbesi link paylaşamaz. ÜYE rütbesine ulaşınca açılır (3 katkı puanı).'); return;
      }
      // SPAM DUVARI: 3 saniye soğuma + dakikada 10 mesaj.
      if (!rateLimit(`chat:${user.id}`, 10, 60_000)) { fail(res, 429, 'Dakikada en fazla 10 sohbet mesajı gönderebilirsin.'); return; }
      const last = db.prepare('SELECT created_at FROM chat_messages WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(user.id);
      if (last && !isStaff(user)) {
        const elapsed = Date.now() - new Date(String(last.created_at).replace(' ', 'T') + 'Z').getTime();
        if (elapsed < 3000) { fail(res, 429, 'Çok hızlı yazıyorsun; birkaç saniye bekle.'); return; }
      }
      const inserted = db.prepare('INSERT INTO chat_messages (user_id, body) VALUES (?, ?)').run(user.id, text);
      const message = db.prepare(`SELECT m.id, m.user_id AS userId, m.body, m.status, m.created_at AS createdAt,
        u.name AS authorName, u.role AS authorRole FROM chat_messages m JOIN users u ON u.id = m.user_id WHERE m.id = ?`)
        .get(Number(inserted.lastInsertRowid));
      const rank = forumRankFor(user);
      message.authorRank = rank.title;
      message.authorRankKey = rank.key;
      send(res, 201, { message });
      return;
    }

    const chatDeleteMatch = url.pathname.match(/^\/api\/chat\/messages\/(\d+)\/delete$/);
    if (chatDeleteMatch && req.method === 'POST') {
      const staff = requireForumMod(req, res); if (!staff) return;
      const messageId = Number(chatDeleteMatch[1]);
      const row = db.prepare("SELECT id, user_id AS userId, status FROM chat_messages WHERE id = ?").get(messageId);
      if (!row || row.status !== 'visible') { fail(res, 404, 'Mesaj bulunamadı.'); return; }
      db.prepare("UPDATE chat_messages SET status = 'deleted' WHERE id = ?").run(messageId);
      audit(staff.id, 'chat.delete', `chat:${messageId}`, 'Sohbet mesajı silindi', clientIp(req));
      send(res, 200, { deleted: true });
      return;
    }

    const FORUM_CATEGORIES = {
      genel: 'Genel',
      'prompt-paylasim': 'Prompt Paylaşım',
      'soru-cevap': 'Soru & Cevap',
      'geri-bildirim': 'Geri Bildirim',
      duyurular: 'Duyurular',
    };

    if (url.pathname === '/api/forum/topics' && req.method === 'GET') {
      const category = url.searchParams.get('category') || '';
      const sort = url.searchParams.get('sort') === 'new' ? 'new' : 'hot';
      const q = String(url.searchParams.get('q') || '').trim().slice(0, 80);
      const where = ["t.status = 'visible'"];
      const args = [];
      if (category && FORUM_CATEGORIES[category]) { where.push('t.category = ?'); args.push(category); }
      if (q) { where.push('(instr(lower(t.title), lower(?)) > 0 OR instr(lower(t.body), lower(?)) > 0)'); args.push(q, q); }
      const order = sort === 'new' ? 't.created_at DESC, t.id DESC' : 't.pinned DESC, t.last_activity_at DESC, t.id DESC';
      const topics = db.prepare(`SELECT t.id, t.user_id AS userId, t.category, t.title, substr(t.body, 1, 220) AS excerpt,
        t.pinned, t.locked, t.view_count AS viewCount, t.reply_count AS replyCount,
        t.created_at AS createdAt, t.last_activity_at AS lastActivityAt,
        u.name AS authorName, u.role AS authorRole
        FROM forum_topics t JOIN users u ON u.id = t.user_id
        WHERE ${where.join(' AND ')}
        ORDER BY ${order} LIMIT 40`).all(...args);
      const ranks = forumRanksByUserIds(topics.map((t) => t.userId));
      for (const t of topics) {
        const rank = ranks.get(t.userId);
        t.authorRank = rank?.title || 'ÜYE';
        t.authorRankKey = rank?.key || 'uye';
      }
      send(res, 200, { topics, categories: FORUM_CATEGORIES }); return;
    }

    if (url.pathname === '/api/forum/topics' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const settings = getSettings();
      if (getSetting('forum_enabled') !== '1') { fail(res, 503, 'Forum şu anda kapalı.'); return; }
      const body = await readJson(req);
      const title = String(body.title || '').replace(/\s+/g, ' ').trim();
      const text = String(body.body || '').trim();
      const category = FORUM_CATEGORIES[String(body.category || '').trim()] ? String(body.category).trim() : 'genel';
      if (title.length < 10 || title.length > 120) { fail(res, 400, 'Başlık 10-120 karakter arasında olmalı.'); return; }
      const minChars = Math.max(20, Number(settings.forum_min_chars) || 80);
      if (text.length < minChars) { fail(res, 400, `Konu içeriği en az ${minChars} karakter olmalı. Paylaştığın şey değerli olsun.`); return; }
      if (text.length > 20000) { fail(res, 400, 'Konu içeriği 20.000 karakteri aşamaz.'); return; }
      // RÜTBE KAPISI: yeni üye link paylaşamaz (crack-forum anti-spam klasiği).
      if (FORUM_LINK_BLOCK_RANKS.has(forumRankFor(user).key) && /(https?:\/\/|www\.)/i.test(text)) {
        fail(res, 403, 'YENİ ÜYE rütbesi link paylaşamaz. ÜYE rütbesine ulaşınca açılır (3 katkı puanı: konu×3, yanıt×1, teşekkür×2).'); return;
      }
      if (!rateLimit(`forum-topic:${user.id}`, 5, 3_600_000)) { fail(res, 429, 'Saatte en fazla 5 konu açabilirsin.'); return; }
      // Soğuma: son konudan bu yana X dakika geçmediyse bekle (spam duvarı).
      const last = db.prepare('SELECT created_at FROM forum_topics WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(user.id);
      const cooldownMs = Math.max(0, Number(settings.forum_cooldown_minutes) || 15) * 60_000;
      if (last && cooldownMs > 0) {
        const elapsed = Date.now() - new Date(String(last.created_at).replace(' ', 'T') + 'Z').getTime();
        if (elapsed < cooldownMs) {
          const left = Math.ceil((cooldownMs - elapsed) / 60_000);
          fail(res, 429, `Spam duvarı: yeni konu için yaklaşık ${left} dakika beklemelisin.`); return;
        }
      }
      // Kredi: gün başına en fazla N konudan ödeme; staff zaten sınırsız — ödeme kaydı tutulmaz.
      const creditValue = Math.max(0, Number(settings.forum_topic_credit) || 0);
      const dailyCap = Math.max(0, Number(settings.forum_credit_daily_cap) || 10);
      let awarded = 0;
      db.exec('BEGIN IMMEDIATE');
      try {
        const inserted = db.prepare(`INSERT INTO forum_topics (user_id, category, title, body) VALUES (?, ?, ?, ?)`)
          .run(user.id, category, title, text);
        const topicId = Number(inserted.lastInsertRowid);
        if (creditValue > 0 && !isStaff(user)) {
          const dayStart = new Date().toISOString().slice(0, 10);
          const earned = db.prepare("SELECT COUNT(*) AS c FROM credit_ledger WHERE user_id = ? AND reason = 'Forum konusu' AND created_at >= ?").get(user.id, dayStart).c;
          if (earned < dailyCap) {
            db.prepare('UPDATE users SET credits = credits + ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(creditValue, user.id);
            db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(user.id, creditValue, 'Forum konusu');
            awarded = creditValue;
          }
        }
        db.exec('COMMIT');
        const topic = db.prepare(`SELECT t.id, t.title, t.category FROM forum_topics t WHERE t.id = ?`).get(topicId);
        send(res, 201, { topic, awarded, user: userView(db.prepare('SELECT * FROM users WHERE id = ?').get(user.id)) });
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return;
    }

    const forumTopicMatch = url.pathname.match(/^\/api\/forum\/topics\/(\d+)$/);
    if (forumTopicMatch && req.method === 'GET') {
      const topicId = Number(forumTopicMatch[1]);
      const viewer = sessionFor(req);
      const exists = db.prepare('SELECT id, status FROM forum_topics WHERE id = ?').get(topicId);
      if (!exists || (exists.status !== 'visible' && !isStaff(viewer))) { fail(res, 404, 'Konu bulunamadı.'); return; }
      db.prepare('UPDATE forum_topics SET view_count = view_count + 1 WHERE id = ?').run(topicId);
      const viewerId = Number(viewer?.id) || 0;
      const topic = db.prepare(`SELECT t.id, t.user_id AS userId, t.category, t.title, t.body, t.status, t.pinned, t.locked,
        t.view_count AS viewCount, t.reply_count AS replyCount, t.created_at AS createdAt, t.last_activity_at AS lastActivityAt,
        u.name AS authorName, u.role AS authorRole
        FROM forum_topics t JOIN users u ON u.id = t.user_id WHERE t.id = ?`).get(topicId);
      const posts = db.prepare(`SELECT p.id, p.topic_id AS topicId, p.user_id AS userId, p.body, p.status, p.created_at AS createdAt,
        u.name AS authorName, u.role AS authorRole,
        (SELECT COUNT(*) FROM forum_thanks WHERE post_id = p.id) AS thanksCount,
        EXISTS(SELECT 1 FROM forum_thanks WHERE post_id = p.id AND user_id = ?) AS thankedByMe
        FROM forum_posts p JOIN users u ON u.id = p.user_id
        WHERE p.topic_id = ? AND (p.status = 'visible' OR ?)
        ORDER BY p.created_at ASC, p.id ASC LIMIT 300`).all(viewerId, topicId, isStaff(viewer) ? 1 : 0);
      const ranks = forumRanksByUserIds([topic?.userId, ...posts.map((p) => p.userId)]);
      if (topic) {
        const rank = ranks.get(topic.userId);
        topic.authorRank = rank?.title || 'ÜYE';
        topic.authorRankKey = rank?.key || 'uye';
      }
      for (const p of posts) {
        const rank = ranks.get(p.userId);
        p.authorRank = rank?.title || 'ÜYE';
        p.authorRankKey = rank?.key || 'uye';
        p.thankedByMe = Boolean(Number(p.thankedByMe));
      }
      send(res, 200, { topic, posts, canModerate: isStaff(viewer), canForumMod: isForumMod(viewer) });
      return;
    }

    const forumReplyMatch = url.pathname.match(/^\/api\/forum\/topics\/(\d+)\/replies$/);
    if (forumReplyMatch && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      if (getSetting('forum_enabled') !== '1') { fail(res, 503, 'Forum şu anda kapalı.'); return; }
      const topicId = Number(forumReplyMatch[1]);
      const topic = db.prepare('SELECT id, status, locked FROM forum_topics WHERE id = ?').get(topicId);
      if (!topic || topic.status !== 'visible') { fail(res, 404, 'Konu bulunamadı.'); return; }
      if (topic.locked) { fail(res, 403, 'Bu konu kilitli — yeni yanıt alamaz.'); return; }
      const body = await readJson(req);
      const text = String(body.body || '').trim();
      if (text.length < 2) { fail(res, 400, 'Yanıt en az 2 karakter olmalı.'); return; }
      if (text.length > 4000) { fail(res, 400, 'Yanıt 4.000 karakteri aşamaz.'); return; }
      // RÜTBE KAPISI: yeni üye yanıtlarda da link paylaşamaz.
      if (FORUM_LINK_BLOCK_RANKS.has(forumRankFor(user).key) && /(https?:\/\/|www\.)/i.test(text)) {
        fail(res, 403, 'YENİ ÜYE rütbesi link paylaşamaz. ÜYE rütbesine ulaşınca açılır (3 katkı puanı).'); return;
      }
      if (!rateLimit(`forum-reply:${user.id}`, 10, 60_000)) { fail(res, 429, 'Dakikada en fazla 10 yanıt yazabilirsin.'); return; }
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('INSERT INTO forum_posts (topic_id, user_id, body) VALUES (?, ?, ?)').run(topicId, user.id, text);
        db.prepare("UPDATE forum_topics SET reply_count = reply_count + 1, last_activity_at = CURRENT_TIMESTAMP WHERE id = ?").run(topicId);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      const post = db.prepare(`SELECT p.id, p.body, p.created_at AS createdAt, u.name AS authorName, u.role AS authorRole
        FROM forum_posts p JOIN users u ON u.id = p.user_id WHERE p.id = ?`).get(
        db.prepare('SELECT id FROM forum_posts WHERE topic_id = ? AND user_id = ? ORDER BY id DESC LIMIT 1').get(topicId, user.id).id);
      const rank = forumRanksByUserIds([user.id]).get(user.id);
      post.authorRank = rank?.title || 'ÜYE';
      post.authorRankKey = rank?.key || 'uye';
      send(res, 201, { post });
      return;
    }

    const forumModMatch = url.pathname.match(/^\/api\/forum\/topics\/(\d+)\/(pin|lock|delete)$/);
    if (forumModMatch && req.method === 'POST') {
      const topicId = Number(forumModMatch[1]);
      const action = forumModMatch[2];
      // YETKİ MATRİSİ: pin/lock = forum kadrosu (trainee dâhil); delete = staff (trainee hariç).
      const staff = action === 'delete' ? requireStaff(req, res) : requireForumMod(req, res);
      if (!staff) return;
      const topic = db.prepare('SELECT id, status, pinned, locked FROM forum_topics WHERE id = ?').get(topicId);
      if (!topic) { fail(res, 404, 'Konu bulunamadı.'); return; }
      if (action === 'pin') {
        db.prepare('UPDATE forum_topics SET pinned = ? WHERE id = ?').run(topic.pinned ? 0 : 1, topicId);
        audit(staff.id, 'forum.pin', `topic:${topicId}`, topic.pinned ? 'Banttan indirildi' : 'Bantlandı', clientIp(req));
        send(res, 200, { pinned: topic.pinned ? 0 : 1 }); return;
      }
      if (action === 'lock') {
        db.prepare('UPDATE forum_topics SET locked = ? WHERE id = ?').run(topic.locked ? 0 : 1, topicId);
        audit(staff.id, 'forum.lock', `topic:${topicId}`, topic.locked ? 'Kilit açıldı' : 'Kilitlendi', clientIp(req));
        send(res, 200, { locked: topic.locked ? 0 : 1 }); return;
      }
      db.prepare("UPDATE forum_topics SET status = 'deleted' WHERE id = ?").run(topicId);
      audit(staff.id, 'forum.delete', `topic:${topicId}`, 'Konu silindi', clientIp(req));
      send(res, 200, { deleted: true }); return;
    }

    const forumPostModMatch = url.pathname.match(/^\/api\/forum\/posts\/(\d+)\/delete$/);
    if (forumPostModMatch && req.method === 'POST') {
      const staff = requireStaff(req, res); if (!staff) return;
      const postId = Number(forumPostModMatch[1]);
      const post = db.prepare('SELECT id, topic_id, status FROM forum_posts WHERE id = ?').get(postId);
      if (!post || post.status !== 'visible') { fail(res, 404, 'Yanıt bulunamadı.'); return; }
      db.prepare("UPDATE forum_posts SET status = 'deleted' WHERE id = ?").run(postId);
      db.prepare('UPDATE forum_topics SET reply_count = MAX(0, reply_count - 1) WHERE id = ?').run(post.topic_id);
      audit(staff.id, 'forum.post.delete', `topic:${post.topic_id}`, `Yanıt #${postId} silindi`, clientIp(req));
      send(res, 200, { deleted: true }); return;
    }

    // RAPOR: üye konu/yanıt bildirir; kadro kuyruktan çözer (crack-forum yönetişim şeması).
    if (url.pathname === '/api/forum/report' && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      if (!rateLimit(`forum-report:${user.id}`, 10, 3_600_000)) { fail(res, 429, 'Saatte en fazla 10 rapor gönderebilirsin.'); return; }
      const body = await readJson(req);
      const topicId = Number(body.topicId) || null;
      const postId = Number(body.postId) || null;
      const reason = String(body.reason || '').trim().slice(0, 500);
      if (!topicId && !postId) { fail(res, 400, 'Rapor için konu veya yanıt seçmelisin.'); return; }
      if (reason.length < 3) { fail(res, 400, 'Rapor gerekçesi en az 3 karakter olmalı.'); return; }
      let targetLabel = '';
      if (postId) {
        const post = db.prepare("SELECT id, topic_id FROM forum_posts WHERE id = ? AND status = 'visible'").get(postId);
        if (!post) { fail(res, 404, 'Bildirilecek yanıt bulunamadı.'); return; }
        targetLabel = `post:${postId}`;
      } else {
        const topic = db.prepare("SELECT id FROM forum_topics WHERE id = ? AND status = 'visible'").get(topicId);
        if (!topic) { fail(res, 404, 'Bildirilecek konu bulunamadı.'); return; }
        targetLabel = `topic:${topicId}`;
      }
      const dup = db.prepare(`SELECT id FROM forum_reports WHERE reporter_id = ? AND status = 'open'
        AND ((? IS NOT NULL AND post_id = ?) OR (? IS NULL AND topic_id = ?))`).get(user.id, postId, postId, postId, topicId);
      if (dup) { fail(res, 409, 'Bu içeriği zaten bildirdin; kadro incelemekte.'); return; }
      const inserted = db.prepare('INSERT INTO forum_reports (topic_id, post_id, reporter_id, reason) VALUES (?, ?, ?, ?)')
        .run(postId ? db.prepare('SELECT topic_id FROM forum_posts WHERE id = ?').get(postId)?.topic_id || null : topicId, postId, user.id, reason);
      audit(user.id, 'forum.report', targetLabel, reason.slice(0, 120), clientIp(req));
      send(res, 201, { reportId: Number(inserted.lastInsertRowid) });
      return;
    }

    // TEŞEKKÜR: yanıt başına toggle; rütbe puanına katılır (teşekkür×2).
    const forumThanksMatch = url.pathname.match(/^\/api\/forum\/posts\/(\d+)\/thanks$/);
    if (forumThanksMatch && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const postId = Number(forumThanksMatch[1]);
      const post = db.prepare("SELECT id, user_id, topic_id FROM forum_posts WHERE id = ? AND status = 'visible'").get(postId);
      if (!post) { fail(res, 404, 'Yanıt bulunamadı.'); return; }
      if (post.user_id === user.id) { fail(res, 400, 'Kendi yanıtına teşekkür edemezsin.'); return; }
      if (!rateLimit(`forum-thanks:${user.id}`, 30, 3_600_000)) { fail(res, 429, 'Saatte en fazla 30 teşekkür gönderebilirsin.'); return; }
      const existing = db.prepare('SELECT 1 AS x FROM forum_thanks WHERE post_id = ? AND user_id = ?').get(postId, user.id);
      let thanked;
      if (existing) {
        db.prepare('DELETE FROM forum_thanks WHERE post_id = ? AND user_id = ?').run(postId, user.id);
        thanked = false;
      } else {
        db.prepare('INSERT INTO forum_thanks (post_id, user_id) VALUES (?, ?)').run(postId, user.id);
        thanked = true;
      }
      const thanksCount = db.prepare('SELECT COUNT(*) AS c FROM forum_thanks WHERE post_id = ?').get(postId).c;
      send(res, 200, { thanked, thanksCount });
      return;
    }

    // RAPOR KUYRUĞU: forum kadrosu (trainee dâhil) açan raporları görür.
    if (url.pathname === '/api/admin/forum/reports' && req.method === 'GET') {
      const staff = requireForumMod(req, res); if (!staff) return;
      const status = String(url.searchParams.get('status') || 'open') === 'resolved' ? 'resolved' : 'open';
      const reports = db.prepare(`
        SELECT r.id, r.topic_id AS topicId, r.post_id AS postId, r.reason, r.status,
          r.created_at AS createdAt, r.resolved_at AS resolvedAt,
          rep.name AS reporterName,
          res.name AS resolverName
        FROM forum_reports r
        JOIN users rep ON rep.id = r.reporter_id
        LEFT JOIN users res ON res.id = r.resolved_by
        WHERE r.status = ?
        ORDER BY r.created_at DESC LIMIT 100`).all(status);
      for (const r of reports) {
        if (r.postId) {
          const p = db.prepare(`SELECT p.body, p.status, p.user_id, u.name AS authorName
            FROM forum_posts p JOIN users u ON u.id = p.user_id WHERE p.id = ?`).get(r.postId);
          r.postBody = p?.body || '';
          r.postStatus = p?.status || 'deleted';
          r.postAuthorName = p?.authorName || '';
        }
        const t = db.prepare(`SELECT title, status FROM forum_topics WHERE id = ?`).get(r.topicId);
        r.topicTitle = t?.title || '';
        r.topicStatus = t?.status || 'deleted';
      }
      send(res, 200, { reports });
      return;
    }

    // RAPOR ÇÖZÜMÜ: dismiss = gerekçesiz kapat; delete = içeriği soft-delete et.
    const reportResolveMatch = url.pathname.match(/^\/api\/admin\/forum\/reports\/(\d+)\/resolve$/);
    if (reportResolveMatch && req.method === 'POST') {
      const staff = requireForumMod(req, res); if (!staff) return;
      const reportId = Number(reportResolveMatch[1]);
      const report = db.prepare("SELECT id, topic_id, post_id FROM forum_reports WHERE id = ? AND status = 'open'").get(reportId);
      if (!report) { fail(res, 404, 'Açık rapor bulunamadı.'); return; }
      const body = await readJson(req);
      const action = String(body.action || 'dismiss');
      if (!['dismiss', 'delete'].includes(action)) { fail(res, 400, 'Eylem dismiss veya delete olmalı.'); return; }
      if (action === 'delete') {
        if (report.post_id) {
          const post = db.prepare("SELECT id, topic_id, status FROM forum_posts WHERE id = ?").get(report.post_id);
          if (post && post.status === 'visible') {
            db.prepare("UPDATE forum_posts SET status = 'deleted' WHERE id = ?").run(post.id);
            db.prepare('UPDATE forum_topics SET reply_count = MAX(0, reply_count - 1) WHERE id = ?').run(post.topic_id);
          }
          audit(staff.id, 'forum.report.delete', `post:${report.post_id}`, `Rapor #${reportId} → yanıt silindi`, clientIp(req));
        } else if (report.topic_id) {
          db.prepare("UPDATE forum_topics SET status = 'deleted' WHERE id = ?").run(report.topic_id);
          audit(staff.id, 'forum.report.delete', `topic:${report.topic_id}`, `Rapor #${reportId} → konu silindi`, clientIp(req));
        }
      } else {
        audit(staff.id, 'forum.report.dismiss', report.post_id ? `post:${report.post_id}` : `topic:${report.topic_id}`, `Rapor #${reportId} gerekçesiz kapatıldı`, clientIp(req));
      }
      db.prepare("UPDATE forum_reports SET status = 'resolved', resolved_by = ?, resolved_at = CURRENT_TIMESTAMP WHERE id = ?").run(staff.id, reportId);
      send(res, 200, { resolved: true, action });
      return;
    }

    if (url.pathname === '/api/forum/dm/summary' && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const rows = db.prepare(`
        SELECT peer.id AS peerId, peer.name AS peerName, peer.role AS peerRole,
          m.body AS lastBody, m.created_at AS lastAt,
          (SELECT COUNT(*) FROM forum_dms x WHERE x.sender_id = peer.id AND x.recipient_id = ? AND x.read_at IS NULL) AS unread
        FROM (
          SELECT CASE WHEN sender_id = ? THEN recipient_id ELSE sender_id END AS pid,
            MAX(id) AS mid
          FROM forum_dms WHERE sender_id = ? OR recipient_id = ?
          GROUP BY pid
        ) latest
        JOIN forum_dms m ON m.id = latest.mid
        JOIN users peer ON peer.id = latest.pid
        ORDER BY m.created_at DESC LIMIT 50`).all(user.id, user.id, user.id, user.id);
      send(res, 200, { conversations: rows });
      return;
    }

    const dmThreadMatch = url.pathname.match(/^\/api\/forum\/dm\/(\d+)$/);
    if (dmThreadMatch && req.method === 'GET') {
      const user = requireUser(req, res); if (!user) return;
      const peerId = Number(dmThreadMatch[1]);
      if (peerId === user.id) { fail(res, 400, 'Kendine mesaj gönderemezsin.'); return; }
      const peer = db.prepare('SELECT id, name, role, status FROM users WHERE id = ?').get(peerId);
      if (!peer) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      db.prepare('UPDATE forum_dms SET read_at = CURRENT_TIMESTAMP WHERE recipient_id = ? AND sender_id = ? AND read_at IS NULL').run(user.id, peerId);
      const thread = db.prepare(`SELECT id, sender_id AS senderId, recipient_id AS recipientId, body,
        read_at AS readAt, created_at AS createdAt FROM forum_dms
        WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
        ORDER BY created_at ASC, id ASC LIMIT 200`).all(user.id, peerId, peerId, user.id);
      send(res, 200, { peer, thread });
      return;
    }

    if (dmThreadMatch && req.method === 'POST') {
      const user = requireUser(req, res); if (!user) return;
      const peerId = Number(dmThreadMatch[1]);
      if (peerId === user.id) { fail(res, 400, 'Kendine mesaj gönderemezsin.'); return; }
      const peer = db.prepare('SELECT id, status FROM users WHERE id = ?').get(peerId);
      if (!peer || peer.status !== 'active') { fail(res, 404, 'Alıcı bulunamadı veya hesabı kısıtlı.'); return; }
      // RÜTBE KAPISI: yeni üye DM atamaz (crack-forum anti-spam klasiği). Kadro istisnası yok — rütbe kapısı sadece 'user' rolündeki yeni üyeleri etkiler.
      if (FORUM_LINK_BLOCK_RANKS.has(forumRankFor(user).key)) {
        fail(res, 403, 'YENİ ÜYE rütbesi DM atamaz. ÜYE rütbesine ulaşınca açılır (3 katkı puanı: konu×3, yanıt×1, teşekkür×2).'); return;
      }
      const body = await readJson(req);
      const text = String(body.body || '').trim();
      if (text.length < 1) { fail(res, 400, 'Mesaj boş olamaz.'); return; }
      if (text.length > 2000) { fail(res, 400, 'Mesaj 2.000 karakteri aşamaz.'); return; }
      if (!rateLimit(`dm:${user.id}`, 20, 3_600_000)) { fail(res, 429, 'Saatte en fazla 20 direkt mesaj gönderebilirsin.'); return; }
      const inserted = db.prepare('INSERT INTO forum_dms (sender_id, recipient_id, body) VALUES (?, ?, ?)').run(user.id, peerId, text);
      const message = db.prepare(`SELECT id, sender_id AS senderId, recipient_id AS recipientId, body,
        read_at AS readAt, created_at AS createdAt FROM forum_dms WHERE id = ?`).get(Number(inserted.lastInsertRowid));
      send(res, 201, { message });
      return;
    }

    if (url.pathname === '/api/admin/users' && req.method === 'GET') {
      const admin = requireStaff(req, res); if (!admin) return;
      const query = String(url.searchParams.get('q') || '').trim().slice(0, 120);
      const users = db.prepare(`SELECT users.id, users.email, users.name, users.role, users.plan, users.credits, users.status,
        users.email_verified, users.email_verified_at, users.signup_ip AS signupIp, users.created_at AS createdAt,
        users.last_seen_at AS lastSeenAt, users.last_seen_ip AS lastSeenIp, users.ban_reason AS banReason, users.suspended_until AS suspendedUntil,
        (SELECT COUNT(*) FROM prompts WHERE prompts.user_id = users.id) AS promptCount,
        (SELECT COUNT(*) FROM generation_runs WHERE generation_runs.user_id = users.id) AS runCount
        FROM users WHERE instr(lower(users.email), lower(?)) > 0 OR instr(lower(users.name), lower(?)) > 0
        ORDER BY users.id DESC LIMIT 250`).all(query, query);
      send(res, 200, { users }); return;
    }

    const adminUserMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)$/);
    if (adminUserMatch && req.method === 'PATCH') {
      const admin = requireStaff(req, res); if (!admin) return;
      // YETKİ SINIRI: 'mod' yalnızca durumu (ban/kaldır) değiştirebilir;
      const targetId = Number(adminUserMatch[1]);
      const body = await readJson(req);
      // YETKİ SINIRI: 'mod' yalnızca durumu (ban/kaldır) değiştirebilir;
      // rol/plan/kredi/doğrulama gibi hassas alanlar yalnızca admin'in elinde.
      if (admin.role === 'mod') {
        const forbidden = ['role', 'plan', 'credits', 'emailVerified'].filter((key) => body && body[key] !== undefined);
        if (forbidden.length) { fail(res, 403, 'Yetkili rolü yalnızca hesabı kısıtlayabilir/kaldırabilir; rol, plan, kredi değiştiremez.'); return; }
      }
      const target = db.prepare('SELECT id, email, role, plan, credits, status, email_verified, ban_reason FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      if (body.role !== undefined && !['user', 'admin', 'mod', 'supermod', 'trainee'].includes(body.role)) { fail(res, 400, 'Rol user, admin, mod, supermod veya trainee olmalı.'); return; }
      if (body.plan !== undefined && !['free', 'pro'].includes(body.plan)) { fail(res, 400, 'Plan free veya pro olmalı.'); return; }
      if (body.status !== undefined && !['active', 'suspended'].includes(body.status)) { fail(res, 400, 'Durum active veya suspended olmalı.'); return; }
      if (body.emailVerified !== undefined && typeof body.emailVerified !== 'boolean') { fail(res, 400, 'E-posta doğrulaması true veya false olmalı.'); return; }
      if (body.credits !== undefined && (!Number.isSafeInteger(body.credits) || body.credits < 0 || body.credits > 1_000_000)) { fail(res, 400, 'Kredi bakiyesi 0 ile 1.000.000 arasında tam sayı olmalı.'); return; }
      if (target.role === 'admin' && body.role === 'user' && !keepLastAdmin(targetId, res)) return;
      if (targetId === admin.id && body.role === 'user') { fail(res, 400, 'Kendi yönetici rolünü kaldıramazsın.'); return; }
      let planGrant = 0;
      db.exec('BEGIN IMMEDIATE');
      try {
        const nextRole = body.role ?? target.role;
        const nextPlan = body.plan ?? target.plan;
        const planChanged = body.plan !== undefined && body.plan !== target.plan;
        const requestedCredits = body.credits ?? target.credits;
        // Assigning Pro also grants the Pro credit allotment, once per upgrade.
        planGrant = planChanged && nextPlan === 'pro'
          ? Math.min(PRO_PLAN_CREDITS, Math.max(0, 1_000_000 - requestedCredits))
          : 0;
        const nextCredits = requestedCredits + planGrant;
        const nextStatus = body.status ?? target.status;
        const nextVerified = body.emailVerified === undefined ? target.email_verified : (body.emailVerified ? 1 : 0);
        const banReason = nextStatus === 'suspended'
          ? (body.banReason !== undefined ? String(body.banReason).trim().slice(0, 200) : (target.ban_reason || ''))
          : null;
        const tillSql = nextStatus === 'suspended' && Number(body.banDays) > 0
          ? new Date(Date.now() + Number(body.banDays) * 86400_000).toISOString()
          : null;
        db.prepare(`UPDATE users SET role = ?, plan = ?, credits = ?, status = ?, ban_reason = ?, suspended_until = ?,
          email_verified = ?, email_verified_at = CASE WHEN ? = 1 THEN COALESCE(email_verified_at, CURRENT_TIMESTAMP) ELSE NULL END,
          updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
          .run(nextRole, nextPlan, nextCredits, nextStatus, banReason, tillSql, nextVerified, nextVerified, targetId);
        const manualDifference = requestedCredits - target.credits;
        if (manualDifference !== 0) db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(targetId, manualDifference, `Yönetici bakiye düzenlemesi · ${admin.email}`);
        if (planGrant > 0) db.prepare('INSERT INTO credit_ledger (user_id, delta, reason) VALUES (?, ?, ?)').run(targetId, planGrant, `Pro plan ataması · ${planGrant} kredi`);
        // Askı/yasak oturumları KAPATMAZ: kullanıcı duvara yapışır (ban wall).
        // Oturum kapatma sadece yöneticinin iradesiyle ayrı uçtan olur.
        if (target.role === 'admin' && nextRole !== 'admin') db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetId);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        if (String(error.message).includes('LAST_ADMIN')) { fail(res, 409, 'Sistemde en az bir yönetici hesabı kalmalı.'); return; }
        throw error;
      }
      audit(admin.id, 'user.update', `user:${targetId}`, JSON.stringify({ role: body.role, plan: body.plan, credits: body.credits, status: body.status, emailVerified: body.emailVerified, planGrant }), clientIp(req));
      const updated = db.prepare(`SELECT id, email, name, role, plan, credits, status, email_verified, email_verified_at,
        created_at AS createdAt FROM users WHERE id = ?`).get(targetId);
      send(res, 200, { user: { ...userView(updated), createdAt: updated.createdAt }, planGrant }); return;
    }

    const adminVerifyMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/verification-link$/);
    if (adminVerifyMatch && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const target = db.prepare('SELECT id, email, name, email_verified FROM users WHERE id = ?').get(Number(adminVerifyMatch[1]));
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      const sent = await sendVerification(req, target);
      audit(admin.id, 'auth.email.link', `user:${target.id}`, sent.ok ? `Doğrulama bağlantısı gönderildi · ${sent.mode}` : `Gönderilemedi · ${sent.error}`, clientIp(req));
      send(res, 200, { ok: true, sent: sent.ok, mode: sent.mode, error: sent.ok ? '' : sent.error, url: sent.url }); return;
    }

    if (adminUserMatch && req.method === 'DELETE') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const targetId = Number(adminUserMatch[1]);
      if (targetId === admin.id) { fail(res, 400, 'Kendi hesabını bu panelden silemezsin.'); return; }
      const target = db.prepare('SELECT id, email, role FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      if (target.role === 'admin' && !keepLastAdmin(targetId, res)) return;
      try { db.prepare('DELETE FROM users WHERE id = ?').run(targetId); }
      catch (error) {
        if (String(error.message).includes('LAST_ADMIN')) { fail(res, 409, 'Sistemde en az bir yönetici hesabı kalmalı.'); return; }
        throw error;
      }
      audit(admin.id, 'user.delete', `user:${targetId}`, target.email, clientIp(req));
      send(res, 200, { deleted: true, id: targetId }); return;
    }

    const adminUserIpMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/ban-ip$/);
    if (adminUserIpMatch && req.method === 'POST') {
      const admin = requireStaff(req, res); if (!admin) return;
      const target = db.prepare('SELECT id, email, signup_ip FROM users WHERE id = ?').get(Number(adminUserIpMatch[1]));
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      if (!target.signup_ip) { fail(res, 400, 'Bu hesabın kayıt IP bilgisi yok (eski kayıt). Güvenlik sekmesinden IP girip banlayabilirsin.'); return; }
      if (!validBanIp(target.signup_ip)) { fail(res, 400, 'Bu hesabın kayıt IP bilgisi geçersiz.'); return; }
      const ban = upsertBan(target.signup_ip, `Hesap banı: ${target.email}`, null, admin.id);
      audit(admin.id, 'security.ip.ban', `ip:${target.signup_ip}`, `${target.email} hesabının kayıt IP'si kalıcı banlandı.`, clientIp(req));
      send(res, 200, { ban, user: { id: target.id, email: target.email } }); return;
    }

    const adminUserBlockMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/block$/);
    if (adminUserBlockMatch && req.method === 'POST') {
      const admin = requireStaff(req, res); if (!admin) return;
      const targetId = Number(adminUserBlockMatch[1]);
      const body = await readJson(req);
      const target = db.prepare('SELECT id, email, role, status, signup_ip FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      if (targetId === admin.id) { fail(res, 400, 'Kendi hesabını yasaklayamazsın.'); return; }
      if (target.role === 'admin') { fail(res, 403, 'Yönetici hesabı bu panelden yasaklanamaz.'); return; }
      const reason = String(body.reason || '').trim().slice(0, 200);
      const banDays = Number.isSafeInteger(Number(body.banDays)) && Number(body.banDays) > 0 ? Number(body.banDays) : null;
      const tillSql = banDays ? new Date(Date.now() + banDays * 86400_000).toISOString() : null;
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare("UPDATE users SET status = 'suspended', ban_reason = ?, suspended_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(reason, tillSql, targetId);
        // Oturumlar AÇIK kalır: kullanıcı siteyi "kullanabilir" gibi görünür ama
        // her sayı /api/me duvarına çarpar; çıkış yapamaz, çeriz silse de duvar yeniden gelir.
        let ban = null;
        if (target.signup_ip && validBanIp(target.signup_ip)) ban = upsertBan(target.signup_ip, `Hesap yasak: ${target.email}`, null, admin.id);
        db.exec('COMMIT');
        audit(admin.id, 'security.user.block', `user:${targetId}`, `${target.email} · duvar modu: hesap yasağı${reason ? ` ("${reason.slice(0, 60)}")` : ''}${banDays ? ` · ${banDays} gün` : ' · süresiz'}${ban ? `, IP ${target.signup_ip} kalıcı banlandı` : ''}`, clientIp(req));
        send(res, 200, { blocked: true, ban });
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return;
    }

    const adminBanHistoryMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/bans$/);
    if (adminBanHistoryMatch && req.method === 'GET') {
      const admin = requireStaff(req, res); if (!admin) return;
      const targetId = Number(adminBanHistoryMatch[1]);
      const target = db.prepare('SELECT id, email, status, ban_reason, suspended_until FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      const history = db.prepare(`SELECT action, detail, created_at AS createdAt FROM audit_log
        WHERE (target = ? AND (action LIKE 'security.user%' OR action LIKE 'security.suspend%' OR action = 'user.update'))
        ORDER BY id DESC LIMIT 40`).all(`user:${targetId}`);
      send(res, 200, { user: { id: target.id, email: target.email, status: target.status, banReason: target.ban_reason, suspendedUntil: target.suspended_until }, history });
      return;
    }

    if (url.pathname === '/api/appeal' && req.method === 'POST') {
      if (!rateLimit(`appeal:${clientIp(req)}`, 3, 60 * 60_000)) { fail(res, 429, 'İtiraz gönderme limiti aşıldı. Biraz sonra tekrar dene.'); return; }
      const body = await readJson(req);
      const message = String(body.message || '').trim().slice(0, 1000);
      if (message.length < 10) { fail(res, 400, 'İtiraz en az 10 karakter olmalı.'); return; }
      const me = sessionFor(req);
      // Oturum yoksa e-posta zorunlu: anonim "kimliği belirsiz" itiraz kalmasın.
      const appealEmail = String(me?.email || body.email || '').trim().slice(0, 200);
      if (!me && !appealEmail) { fail(res, 400, 'İtirazın kimden geldiğini bilelim: e-posta adresini yaz.'); return; }
      db.prepare('INSERT INTO appeals (user_id, email, message, ip) VALUES (?, ?, ?, ?)')
        .run(me?.id ?? null, appealEmail, message, clientIp(req));
      send(res, 200, { ok: true });
      return;
    }

    if (url.pathname === '/api/admin/appeals' && req.method === 'GET') {
      const admin = requireStaff(req, res); if (!admin) return;
      const open = db.prepare(`SELECT a.id, a.user_id, a.email, a.message, a.created_at AS createdAt, a.resolved,
        users.status AS userStatus FROM appeals a LEFT JOIN users ON users.id = a.user_id
        ORDER BY a.resolved ASC, a.id DESC LIMIT 80`).all();
      send(res, 200, { appeals: open });
      return;
    }

    const appealResolveMatch = url.pathname.match(/^\/api\/admin\/appeals\/(\d+)\/resolve$/);
    if (appealResolveMatch && req.method === 'POST') {
      const admin = requireStaff(req, res); if (!admin) return;
      const id = Number(appealResolveMatch[1]);
      const r = db.prepare('UPDATE appeals SET resolved = 1 WHERE id = ?').run(id);
      audit(admin.id, 'mod.appeal.resolve', `appeal:${id}`, r.changes ? 'İtiraz çözüldü.' : 'İtiraz bulunamadı.', clientIp(req));
      send(res, 200, { ok: r.changes > 0 });
      return;
    }

    if (url.pathname === '/api/admin/security' && req.method === 'GET') {
      const admin = requireStaff(req, res); if (!admin) return;
      const settings = getSettings();
      const bans = db.prepare(`SELECT ip_bans.*, users.email AS createdByEmail FROM ip_bans
        LEFT JOIN users ON users.id = ip_bans.created_by ORDER BY ip_bans.id DESC LIMIT 100`).all();
      const recentSignups = db.prepare(`SELECT id, email, name, signup_ip AS ip, status, created_at AS createdAt
        FROM users WHERE signup_ip != '' ORDER BY users.id DESC LIMIT 60`).all();
      const ipGroups = db.prepare(`SELECT signup_ip AS ip, COUNT(*) AS accounts FROM users
        WHERE signup_ip != '' GROUP BY signup_ip ORDER BY accounts DESC, ip LIMIT 60`).all();
      const blockedAttempts = db.prepare(`SELECT id, admin_id, action, target, detail, ip, created_at AS createdAt FROM audit_log
        WHERE action LIKE 'security.%' OR action LIKE 'auth.login.%'
        ORDER BY id DESC LIMIT 60`).all();
      send(res, 200, {
        bans, recentSignups, ipGroups, blockedAttempts,
        maxAccountsPerIp: Number(settings.max_accounts_per_ip) || 3,
        inviteRequired: Boolean(String(settings.signup_invite_code || '').trim()),
        inviteCode: String(settings.signup_invite_code || '').trim() ? 'ayarli' : '',
      }); return;
    }

    if (url.pathname === '/api/admin/security/bans' && req.method === 'POST') {
      const admin = requireStaff(req, res); if (!admin) return;
      const body = await readJson(req);
      const ip = String(body.ip || '').trim();
      const reason = String(body.reason || '').trim().slice(0, 300);
      const days = body.days === undefined || body.days === null || body.days === '' ? null : Number(body.days);
      if (!validBanIp(ip)) { fail(res, 400, 'Geçerli bir IP adresi gir.'); return; }
      if (days !== null && (!Number.isSafeInteger(days) || days < 1 || days > 3650)) { fail(res, 400, 'Süre 1 ile 3650 gün arasında olmalı ya da boş bırakılmalı (kalıcı).'); return; }
      const expires = days ? new Date(Date.now() + days * 86400_000).toISOString().slice(0, 19).replace('T', ' ') : null;
      const ban = upsertBan(ip, reason, expires, admin.id);
      audit(admin.id, 'security.ip.ban', `ip:${ip}`, `${reason || 'Sebep belirtilmedi'} · ${days ? `${days} gün` : 'kalıcı'}`, clientIp(req));
      send(res, 200, { ban }); return;
    }

    const adminUnbanMatch = url.pathname.match(/^\/api\/admin\/security\/bans\/([^/]+)$/);
    if (adminUnbanMatch && req.method === 'DELETE') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const ip = decodeURIComponent(adminUnbanMatch[1]);
      const existing = db.prepare('SELECT * FROM ip_bans WHERE ip = ?').get(ip);
      if (!existing) { fail(res, 404, 'Bu IP için aktif ban bulunamadı.'); return; }
      db.prepare('DELETE FROM ip_bans WHERE ip = ?').run(ip);
      audit(admin.id, 'security.ip.unban', `ip:${ip}`, existing.reason || '', clientIp(req));
      send(res, 200, { unbanned: true, ip }); return;
    }

    if (url.pathname === '/api/admin/security/limit' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const max = Number(body.max);
      if (!Number.isSafeInteger(max) || max < 1 || max > 50) { fail(res, 400, 'Limit 1 ile 50 arasında tam sayı olmalı.'); return; }
      setSetting('max_accounts_per_ip', max);
      audit(admin.id, 'security.signup.limit', `setting:max_accounts_per_ip`, String(max), clientIp(req));
      send(res, 200, { maxAccountsPerIp: max }); return;
    }

    if (url.pathname === '/api/admin/security/invite' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const code = String(body.code || '').trim().slice(0, 64);
      setSetting('signup_invite_code', code);
      audit(admin.id, 'security.signup.invite', `setting:signup_invite_code`, code ? 'Davet kodu açık' : 'Davet kodu kapalı', clientIp(req));
      send(res, 200, { inviteRequired: Boolean(code) }); return;
    }

    if (url.pathname === '/api/admin/sessions/flush' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const result = db.prepare('DELETE FROM sessions').run();
      audit(admin.id, 'security.sessions.flush', 'all', `${result.changes} oturum kapatıldı; tüm kullanıcılar yeniden girecek.`, clientIp(req));
      send(res, 200, { closed: result.changes }); return;
    }

    const adminActivityMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/activity$/);
    if (adminActivityMatch && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const targetId = Number(adminActivityMatch[1]);
      const target = db.prepare('SELECT id, email, name, last_seen_at, last_seen_ip FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      const activity = db.prepare(`SELECT ip, method, path, created_at AS createdAt FROM user_activity
        WHERE user_id = ? ORDER BY id DESC LIMIT 60`).all(targetId);
      send(res, 200, { user: target, activity }); return;
    }

    const adminSessionFlushMatch = url.pathname.match(/^\/api\/admin\/users\/(\d+)\/sessions\/flush$/);
    if (adminSessionFlushMatch && req.method === 'POST') {
      const admin = requireStaff(req, res); if (!admin) return;
      const targetId = Number(adminSessionFlushMatch[1]);
      const target = db.prepare('SELECT id, email FROM users WHERE id = ?').get(targetId);
      if (!target) { fail(res, 404, 'Kullanıcı bulunamadı.'); return; }
      const result = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetId);
      audit(admin.id, 'security.sessions.user', `user:${targetId}`, `${target.email} · ${result.changes} oturum kapatıldı.`, clientIp(req));
      send(res, 200, { closed: result.changes }); return;
    }

    if (url.pathname === '/api/admin/prompts' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const query = String(url.searchParams.get('q') || '').trim().slice(0, 120);
      const prompts = db.prepare(`SELECT prompts.id, prompts.user_id AS userId, users.email, prompts.title, prompts.task,
        prompts.goal, prompts.model, prompts.category, prompts.language, prompts.created_at AS createdAt
        FROM prompts JOIN users ON users.id = prompts.user_id
        WHERE prompts.title LIKE ? OR prompts.task LIKE ? OR prompts.goal LIKE ? OR users.email LIKE ?
        ORDER BY prompts.id DESC LIMIT 250`).all(`%${query}%`, `%${query}%`, `%${query}%`, `%${query}%`);
      send(res, 200, { prompts }); return;
    }

    const adminPromptMatch = url.pathname.match(/^\/api\/admin\/prompts\/(\d+)$/);
    if (adminPromptMatch && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const prompt = db.prepare(`SELECT prompts.*, users.email FROM prompts JOIN users ON users.id = prompts.user_id WHERE prompts.id = ?`).get(Number(adminPromptMatch[1]));
      if (!prompt) { fail(res, 404, 'Prompt bulunamadı.'); return; }
      send(res, 200, {
        prompt: {
          ...prompt,
          createdAt: prompt.created_at,
          updatedAt: prompt.updated_at,
          meta: safeJson(prompt.meta, {}),
        },
      }); return;
    }

    if (adminPromptMatch && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const promptId = Number(adminPromptMatch[1]);
      const body = await readJson(req);
      const current = db.prepare('SELECT * FROM prompts WHERE id = ?').get(promptId);
      if (!current) { fail(res, 404, 'Prompt bulunamadı.'); return; }
      const next = {
        title: body.title ?? current.title,
        task: body.task ?? current.task,
        goal: body.goal ?? current.goal,
        model: body.model ?? current.model,
        language: body.language ?? current.language,
        result: body.result ?? current.result,
      };
      if (Object.entries(next).some(([key, value]) => typeof value !== 'string' || value.trim().length < 1 || value.length > (key === 'result' ? 40_000 : 1_600))) {
        fail(res, 400, 'Prompt alanları boş olamaz veya izin verilen uzunluğu aşamaz.'); return;
      }
      const nextCategory = body.category === undefined ? current.category : categoryBySlug(String(body.category))?.slug;
      if (!nextCategory) { fail(res, 400, 'Kategori bulunamadı.'); return; }
      db.prepare(`UPDATE prompts SET title = ?, task = ?, goal = ?, model = ?, category = ?, language = ?, result = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
        .run(next.title.trim(), next.task.trim(), next.goal.trim(), next.model.trim(), nextCategory, next.language.trim(), next.result.trim(), promptId);
      audit(admin.id, 'prompt.update', `prompt:${promptId}`, next.title.slice(0, 120), clientIp(req));
      send(res, 200, { prompt: { id: promptId, ...next, category: nextCategory } }); return;
    }

    if (adminPromptMatch && req.method === 'DELETE') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const promptId = Number(adminPromptMatch[1]);
      const deleted = db.prepare('DELETE FROM prompts WHERE id = ?').run(promptId);
      if (!deleted.changes) { fail(res, 404, 'Prompt bulunamadı.'); return; }
      audit(admin.id, 'prompt.delete', `prompt:${promptId}`, '', clientIp(req));
      send(res, 200, { deleted: true, id: promptId }); return;
    }

    if (url.pathname === '/api/admin/runs' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const query = String(url.searchParams.get('q') || '').trim().slice(0, 120);
      const status = String(url.searchParams.get('status') || '').trim();
      const runs = db.prepare(`SELECT generation_runs.id, generation_runs.status, generation_runs.task, generation_runs.depth,
        generation_runs.category, generation_runs.mode, generation_runs.synthesizer, generation_runs.provider_total AS providerTotal,
        generation_runs.provider_ok AS providerOk, generation_runs.provider_failed AS providerFailed,
        generation_runs.duration_ms AS durationMs, generation_runs.credits_used AS creditsUsed,
        generation_runs.error, generation_runs.created_at AS createdAt, users.email
        FROM generation_runs JOIN users ON users.id = generation_runs.user_id
        WHERE (generation_runs.task LIKE ? OR users.email LIKE ?) AND (? = '' OR generation_runs.status = ?)
        ORDER BY generation_runs.id DESC LIMIT 200`).all(`%${query}%`, `%${query}%`, status, status);
      send(res, 200, { runs }); return;
    }

    const adminRunMatch = url.pathname.match(/^\/api\/admin\/runs\/(\d+)$/);
    if (adminRunMatch && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const run = runView(Number(adminRunMatch[1]), admin.id, { admin: true });
      if (!run) { fail(res, 404, 'Çalıştırma bulunamadı.'); return; }
      send(res, 200, { run }); return;
    }

    if (url.pathname === '/api/admin/ledger' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const ledger = db.prepare(`SELECT credit_ledger.id, credit_ledger.user_id AS userId, users.email,
        credit_ledger.delta, credit_ledger.reason, credit_ledger.created_at AS createdAt
        FROM credit_ledger JOIN users ON users.id = credit_ledger.user_id
        ORDER BY credit_ledger.id DESC LIMIT 200`).all();
      send(res, 200, { ledger }); return;
    }

    if (url.pathname === '/api/admin/settings' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      send(res, 200, {
        settings: adminSettingsView(),
        mail: mailStatus(),
        mailConfig: mailAdminView(),
        providers: listProviders().map((provider) => {
          const view = providerView(provider);
          return { id: provider.id, label: provider.label, model: provider.model, enabled: Boolean(provider.enabled), free: isFreeProvider(view) };
        }),
      }); return;
    }

    if (url.pathname === '/api/admin/settings' && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const settings = getSettings();
      const updates = {};
      const stringLimits = { site_name: 60, site_tagline: 120, default_language: 40, default_depth: 20, public_url: 200, default_category: 60, system_instructions: 4000, custom_instructions: 4000 };
      for (const [key, limit] of Object.entries(stringLimits)) {
        if (body[key] !== undefined) updates[key] = String(body[key]).slice(0, limit).trim();
      }
      if (updates.default_depth && !['fast', 'balanced', 'max'].includes(updates.default_depth)) { fail(res, 400, 'Varsayılan derinlik geçersiz.'); return; }
      if (updates.default_category !== undefined) {
        const category = categoryBySlug(updates.default_category);
        if (!category) { fail(res, 400, 'Varsayılan kategori bulunamadı.'); return; }
        if (!category.enabled) { fail(res, 400, 'Varsayılan kategori etkin olmalı.'); return; }
      }
      if (updates.public_url && !/^https?:\/\/[^\s]+$/i.test(updates.public_url)) { fail(res, 400, 'Genel adres http:// veya https:// ile başlamalı.'); return; }
      const numericLimits = {
        credits_per_run: [0, 100], signup_credits: [0, 10000], max_providers: [1, 60],
        fast_count: [1, 60], balanced_count: [1, 60], provider_timeout_ms: [10000, 180000],
        synthesis_timeout_ms: [10000, 240000], parallel_limit: [1, 30], pro_price: [0, 100000],
        min_quality_score: [40, 100],
      };
      for (const [key, [min, max]] of Object.entries(numericLimits)) {
        if (body[key] !== undefined) {
          const value = Number(body[key]);
          if (!Number.isFinite(value) || value < min || value > max) { fail(res, 400, `${key} ${min} ile ${max} arasında olmalı.`); return; }
          updates[key] = Math.round(value);
        }
      }
      for (const key of ['synthesis_enabled', 'critique_enabled', 'allow_signups', 'demo_pro', 'maintenance', 'require_email_verification', 'free_mode']) {
        if (body[key] !== undefined) updates[key] = body[key] ? 1 : 0;
      }
      if (body.synthesis_provider_id !== undefined) {
        const id = Number(body.synthesis_provider_id) || 0;
        if (id && !providerById(id)) { fail(res, 400, 'Sentez sağlayıcısı bulunamadı.'); return; }
        updates.synthesis_provider_id = id;
      }
      if (body.critique_provider_id !== undefined) {
        const id = Number(body.critique_provider_id) || 0;
        if (id && !providerById(id)) { fail(res, 400, 'Eleştiri sağlayıcısı bulunamadı.'); return; }
        updates.critique_provider_id = id;
      }
      for (const [key, value] of Object.entries(updates)) setSetting(key, value);
      audit(admin.id, 'settings.update', 'settings', JSON.stringify(updates).slice(0, 900), clientIp(req));
      send(res, 200, { settings: adminSettingsView() }); return;
    }

    if (url.pathname === '/api/admin/mail' && req.method === 'PATCH') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const body = await readJson(req);
      const updates = {};
      const provider = String(body.provider ?? '').trim().toLowerCase();
      if (!['', 'preview', 'smtp', 'resend', 'brevo'].includes(provider)) { fail(res, 400, 'Geçersiz gönderim yöntemi.'); return; }
      updates.mail_provider = provider;

      const host = String(body.smtpHost ?? '').trim().slice(0, 200);
      if (host && !/^[a-z0-9.-]+$/i.test(host)) { fail(res, 400, 'SMTP sunucusu geçersiz.'); return; }
      updates.smtp_host = host;

      const portRaw = String(body.smtpPort ?? '').trim();
      const port = portRaw ? Number(portRaw) : 0;
      if (portRaw && (!Number.isInteger(port) || port < 1 || port > 65535)) { fail(res, 400, 'SMTP portu 1 ile 65535 arasında olmalı.'); return; }
      updates.smtp_port = port ? String(port) : '';
      updates.smtp_secure = body.smtpSecure ? 1 : 0;
      updates.smtp_user = String(body.smtpUser ?? '').trim().slice(0, 200);
      updates.mail_from = String(body.mailFrom ?? '').trim().slice(0, 200);
      if (updates.mail_from && !/^([^<>]*<)?[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+>?$/.test(updates.mail_from)) { fail(res, 400, 'Gönderen adresi geçersiz.'); return; }

      const secretFields = [
        ['smtpPass', 'smtp_pass', 400],
        ['resendApiKey', 'resend_api_key', 200],
        ['brevoApiKey', 'brevo_api_key', 200],
      ];
      for (const [bodyKey, settingKey, limit] of secretFields) {
        const value = String(body[bodyKey] ?? '').trim();
        if (!value) continue;
        if (value.length > limit) { fail(res, 400, 'Gizli anahtar çok uzun.'); return; }
        updates[settingKey] = encryptSecret(value);
      }
      if (body.clearSecrets) {
        for (const key of MAIL_SECRET_SETTINGS) updates[key] = '';
      }
      for (const [key, value] of Object.entries(updates)) setSetting(key, value);
      applyMailConfig();
      audit(admin.id, 'settings.mail', 'settings', `provider=${provider || 'auto'} host=${updates.smtp_host || '-'} user=${updates.smtp_user || '-'} secrets=${MAIL_SECRET_SETTINGS.filter((key) => updates[key]).join(',') || 'unchanged'}`, clientIp(req));
      send(res, 200, { ok: true, mail: mailStatus(), mailConfig: mailAdminView() }); return;
    }

    if (url.pathname === '/api/admin/mail/test' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      if (!rateLimit(`mail-test:${admin.id}`, 5, 10 * 60_000)) { fail(res, 429, 'Çok fazla test isteği. Biraz sonra tekrar dene.'); return; }
      const status = mailStatus();
      if (!status.ready) { fail(res, 400, 'Önce bir gönderim yöntemi yapılandır ve kaydet.'); return; }
      const body = await readJson(req).catch(() => ({}));
      const target = String(admin.email || '').trim().toLowerCase();
      const requested = String(body.to || '').trim().toLowerCase();
      if (requested && requested !== target) { fail(res, 400, 'Test e-postası yalnızca kendi yönetici adresine gönderilebilir.'); return; }
      const startedAt = Date.now();
      const settings = getSettings();
      const result = await sendMail({
        to: target,
        ...testEmail({ siteName: settings.site_name || 'Vinovix', url: publicBase(req), mode: status.label }),
      });
      if (!result.ok) { send(res, 502, { ok: false, mode: result.mode, error: result.error }); return; }
      audit(admin.id, 'settings.mail.test', `user:${admin.id}`, `Test e-postası ${result.mode} ile gönderildi.`, clientIp(req));
      send(res, 200, { ok: true, mode: result.mode, latencyMs: Date.now() - startedAt, to: target }); return;
    }

    if (url.pathname === '/api/admin/free-mode' && req.method === 'POST') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const changes = applyFreeMode();
      audit(admin.id, 'settings.free_mode', 'settings', JSON.stringify(changes).slice(0, 900), clientIp(req));
      send(res, 200, { ok: true, settings: getSettings(), changes }); return;
    }

    if (url.pathname === '/api/admin/audit' && req.method === 'GET') {
      const admin = requireAdmin(req, res); if (!admin) return;
      const entries = db.prepare(`SELECT audit_log.*, users.email AS adminEmail FROM audit_log
        LEFT JOIN users ON users.id = audit_log.admin_id ORDER BY audit_log.id DESC LIMIT 120`).all();
      send(res, 200, { entries }); return;
    }

    fail(res, 404, 'API adresi bulunamadı.'); return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD', ...SECURITY_HEADERS }).end(); return; }
  let requestPath;
  try { requestPath = decodeURIComponent(url.pathname).replace(/^\/+/, ''); }
  catch { res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS }).end('Bad request'); return; }
  const requested = !requestPath || requestPath === 'public' || requestPath === 'public/'
    ? 'index.html'
    : requestPath.startsWith('public/') ? requestPath.slice('public/'.length) : requestPath;
  let target;
  try { target = resolve(publicDir, requested); }
  catch { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS }).end('Not found'); return; }
  // Dizin istekleri index.html'e düşer: /yeni/ → /yeni/index.html (SPA subpath)
  try {
    if (!extname(target) && existsSync(target) && statSync(target).isDirectory()) target = join(target, 'index.html');
  } catch { /* existsSync kontrolü aşağıda 404 verir */ }
  const pathFromPublic = relative(publicDir, target);
  if (!pathFromPublic || pathFromPublic.startsWith('..') || isAbsolute(pathFromPublic) || !existsSync(target) || !extname(target)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS }).end('Not found'); return;
  }
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': MIME[extname(target)] || 'application/octet-stream',
    'Cache-Control': 'no-store',
  });
  if (req.method === 'HEAD') { res.end(); return; }
  res.end(readFileSync(target));
}

const server = createServer((req, res) => {
  handle(req, res).catch((error) => {
    if (res.headersSent) { res.destroy(error); return; }
    if (error.status) fail(res, error.status, error.message);
    else { console.error(error); fail(res, 500, 'Beklenmeyen bir sunucu hatası oluştu.'); }
  });
});

// Hosting panels (alwaysdata, Docker, systemd) often hand over the exact IP to
// bind. Default stays open so local and container runs keep working.
server.listen(port, process.env.HOST || '0.0.0.0', () => console.log(`Vinovix Ensemble hazır: http://localhost:${port}`));
