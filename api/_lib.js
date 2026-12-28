import crypto from "node:crypto";
import { neon } from "@neondatabase/serverless";

export const SESSION_COOKIE = "ycn_session";
export const SESSION_MAX_AGE = 60 * 60 * 24 * 30; // 30 jours
export const CODE_TTL_MS = 15 * 60 * 1000;
export const CODE_MAX_ATTEMPTS = 5;
export const RESEND_COOLDOWN_MS = 60 * 1000;
export const REVIEW_COMMENT_MAX_LENGTH = 500;

let sqlClient;
let schemaPromise;

export function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Variable d'environnement manquante : ${name}`);
  return value;
}

function getSql() {
  if (!sqlClient) sqlClient = neon(requiredEnv("DATABASE_URL"));
  return sqlClient;
}

export async function query(text, params = []) {
  return getSql().query(text, params);
}

export async function ensureSchema() {
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await query(`
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          quartier TEXT,
          verified BOOLEAN NOT NULL DEFAULT FALSE,
          is_admin BOOLEAN NOT NULL DEFAULT FALSE,
          code_hash TEXT,
          code_expires_at TIMESTAMPTZ,
          code_attempts INTEGER NOT NULL DEFAULT 0,
          last_code_sent_at TIMESTAMPTZ,
          login_attempts INTEGER NOT NULL DEFAULT 0,
          locked_until TIMESTAMPTZ,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await query("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE");
      await query("CREATE INDEX IF NOT EXISTS users_email_idx ON users (email)");
      await query(`
        CREATE TABLE IF NOT EXISTS reviews (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
          rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
          comment TEXT NOT NULL DEFAULT '',
          is_visible BOOLEAN NOT NULL DEFAULT TRUE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await query("ALTER TABLE reviews ADD COLUMN IF NOT EXISTS is_visible BOOLEAN NOT NULL DEFAULT TRUE");
      await query("ALTER TABLE reviews ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()");
      await query("CREATE UNIQUE INDEX IF NOT EXISTS reviews_user_id_idx ON reviews (user_id)");
      await query("CREATE INDEX IF NOT EXISTS reviews_visible_created_idx ON reviews (is_visible, created_at DESC)");
      await query("ALTER TABLE users ADD COLUMN IF NOT EXISTS points_balance INTEGER NOT NULL DEFAULT 0");
      await query(`
        CREATE TABLE IF NOT EXISTS orders (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          items JSONB NOT NULL,
          total INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'en_attente',
          name TEXT NOT NULL,
          quartier TEXT NOT NULL,
          phone TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          points_credited BOOLEAN NOT NULL DEFAULT FALSE,
          points_earned INTEGER NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await query("ALTER TABLE orders ADD COLUMN IF NOT EXISTS points_credited BOOLEAN NOT NULL DEFAULT FALSE");
      await query("ALTER TABLE orders ADD COLUMN IF NOT EXISTS points_earned INTEGER NOT NULL DEFAULT 0");
      await query("CREATE INDEX IF NOT EXISTS orders_user_created_idx ON orders (user_id, created_at DESC)");
      await query("CREATE INDEX IF NOT EXISTS orders_status_created_idx ON orders (status, created_at DESC)");
      await query(`
        CREATE TABLE IF NOT EXISTS news (
          id TEXT PRIMARY KEY,
          title TEXT NOT NULL,
          body TEXT NOT NULL DEFAULT '',
          is_visible BOOLEAN NOT NULL DEFAULT TRUE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await query(`
        CREATE TABLE IF NOT EXISTS points_ledger (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          delta INTEGER NOT NULL,
          reason TEXT NOT NULL DEFAULT '',
          order_id TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await query("CREATE INDEX IF NOT EXISTS points_ledger_user_created_idx ON points_ledger (user_id, created_at DESC)");
    })().catch((error) => {
      schemaPromise = undefined;
      throw error;
    });
  }
  return schemaPromise;
}

export function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

export function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

export function parseAdminEmails(value = process.env.ADMIN_EMAILS) {
  return String(value || "")
    .split(",")
    .map((email) => normalizeEmail(email))
    .filter((email) => isValidEmail(email));
}

export function isAdminEmail(email, value = process.env.ADMIN_EMAILS) {
  return parseAdminEmails(value).includes(normalizeEmail(email));
}

export function userIsAdmin(user, value = process.env.ADMIN_EMAILS) {
  if (!user) return false;
  return user.is_admin === true || isAdminEmail(user.email, value);
}

export async function syncAdminFlag(user, runQuery = query) {
  if (!user || user.is_admin === true || !isAdminEmail(user.email)) return user;
  await runQuery("UPDATE users SET is_admin = TRUE, updated_at = NOW() WHERE id = $1", [user.id]);
  return { ...user, is_admin: true };
}

export function cleanText(value, maxLength) {
  return String(value || "").trim().replace(/\s+/g, " ").slice(0, maxLength);
}

function scryptAsync(password, salt, keyLength, options) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keyLength, options, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const options = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
  const derived = await scryptAsync(password, salt, 64, options);
  return ["scrypt", options.N, options.r, options.p, salt.toString("base64url"), derived.toString("base64url")].join("$");
}

export async function verifyPassword(password, stored) {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = String(stored || "").split("$");
    if (scheme !== "scrypt" || !saltB64 || !hashB64) return false;
    const expected = Buffer.from(hashB64, "base64url");
    const derived = await scryptAsync(password, Buffer.from(saltB64, "base64url"), expected.length, {
      N: Number(n),
      r: Number(r),
      p: Number(p),
      maxmem: 64 * 1024 * 1024,
    });
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function authSecret() {
  const secret = requiredEnv("AUTH_SECRET");
  if (secret.length < 32) throw new Error("AUTH_SECRET doit contenir au moins 32 caractères");
  return secret;
}

export function hashCode(email, code) {
  return crypto
    .createHmac("sha256", authSecret())
    .update(`${normalizeEmail(email)}:${String(code)}`)
    .digest("base64url");
}

export function generateCode() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
}

export function codeMatches(email, code, storedHash) {
  if (!storedHash) return false;
  const actual = Buffer.from(hashCode(email, code));
  const expected = Buffer.from(String(storedHash));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function base64urlJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export function createSessionToken(user, now = Date.now()) {
  const payload = {
    sub: user.id,
    email: user.email,
    name: user.name,
    quartier: user.quartier || "",
    iat: Math.floor(now / 1000),
    exp: Math.floor(now / 1000) + SESSION_MAX_AGE,
  };
  const body = base64urlJson(payload);
  const signature = crypto.createHmac("sha256", authSecret()).update(body).digest("base64url");
  return `${body}.${signature}`;
}

export function verifySessionToken(token, now = Date.now()) {
  try {
    const [body, signature] = String(token || "").split(".");
    if (!body || !signature) return null;
    const expected = crypto.createHmac("sha256", authSecret()).update(body).digest("base64url");
    const actualBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);
    if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
      return null;
    }
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.sub || !payload.exp || payload.exp <= Math.floor(now / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export function parseCookies(req) {
  const header = req.headers?.cookie || "";
  const cookies = {};
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      cookies[name] = value;
    }
  }
  return cookies;
}

function isSecureRequest(req) {
  return req.headers?.["x-forwarded-proto"] === "https" || process.env.NODE_ENV === "production";
}

export function sessionCookie(req, token) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${SESSION_MAX_AGE}`,
  ];
  if (isSecureRequest(req)) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(req) {
  const parts = [`${SESSION_COOKIE}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (isSecureRequest(req)) parts.push("Secure");
  return parts.join("; ");
}

export function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    quartier: user.quartier || "",
    points: Number(user.points_balance || 0),
    isAdmin: userIsAdmin(user),
  };
}

export function sendJson(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

export async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body) return JSON.parse(req.body);
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 16_384) throw new Error("Corps de requête trop volumineux");
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : {};
}

export function checkSameOrigin(req) {
  const origin = req.headers?.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

export function methodGuard(req, res, method) {
  if (req.method === method) return true;
  res.setHeader("Allow", method);
  sendJson(res, 405, { error: "Méthode non autorisée." });
  return false;
}

export async function getSessionUser(req, deps = {}) {
  const token = parseCookies(req)[SESSION_COOKIE];
  const payload = token ? verifySessionToken(token) : null;
  if (!payload) return null;

  const runQuery = deps.runQuery || query;
  if (!deps.runQuery) await ensureSchema();
  const rows = await runQuery(
    "SELECT id, name, email, quartier, verified, is_admin, points_balance FROM users WHERE id = $1 LIMIT 1",
    [payload.sub],
  );
  return rows[0] || null;
}

export async function requireAdmin(req, res, deps = {}) {
  const loadUser = deps.loadUser || ((request) => getSessionUser(request, deps));
  const syncAdmin = deps.syncAdmin || ((user) => syncAdminFlag(user, deps.runQuery || query));
  let user = await loadUser(req);
  if (!user || !user.verified) {
    sendJson(res, 401, { error: "Connectez-vous pour accéder à l'administration." });
    return null;
  }
  user = await syncAdmin(user);
  if (!userIsAdmin(user)) {
    sendJson(res, 403, { error: "Accès réservé aux administrateurs." });
    return null;
  }
  return user;
}


export function validateReviewInput(body = {}) {
  const rating = Number(body.rating);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return { error: "Choisissez une note entre 1 et 5 étoiles." };
  }
  const rawComment = String(body.comment || "");
  if (rawComment.trim().length > REVIEW_COMMENT_MAX_LENGTH) {
    return { error: `Votre commentaire ne doit pas dépasser ${REVIEW_COMMENT_MAX_LENGTH} caractères.` };
  }
  return { rating, comment: cleanText(rawComment, REVIEW_COMMENT_MAX_LENGTH) };
}

export function publicReview(row, { includeVisibility = false } = {}) {
  const review = {
    id: row.id,
    name: row.name || "Client",
    rating: Number(row.rating),
    comment: row.comment || "",
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
  };
  if (includeVisibility) review.isVisible = row.is_visible !== false;
  return review;
}

export async function requireVerifiedUser(req, res, deps = {}) {
  const loadUser = deps.loadUser || ((request) => getSessionUser(request, deps));
  const user = await loadUser(req);
  if (!user || !user.verified) {
    sendJson(res, 401, { error: "Connectez-vous avec un compte confirmé pour donner votre avis." });
    return null;
  }
  return user;
}


// --- Catalogue officiel, commandes, nouveautés, points bonus ---
export const CATALOG = [
  { id: "yaourt-petit", name: "Yaourt Coco — Petit pot", price: 100 },
  { id: "yaourt-moyen", name: "Yaourt Coco — Pot moyen", price: 200 },
  { id: "yaourt-grand", name: "Yaourt Coco — Grand pot", price: 300 },
  { id: "chips-petit", name: "Chips de Banane au Lait — Petit format", price: 200 },
  { id: "chips-grand", name: "Chips de Banane au Lait — Grand format", price: 500 },
];

export const ORDER_STATUSES = ["en_attente", "confirmee", "livree", "annulee"];
export const ORDER_STATUS_LABELS = {
  en_attente: "En attente",
  confirmee: "Confirmée",
  livree: "Livrée",
  annulee: "Annulée",
};

// Paliers de lots proposés (modifiables ici) : points -> lot offert.
export const REWARD_TIERS = [
  { points: 50, label: "Petit pot de yaourt coco offert" },
  { points: 100, label: "Grand pot de yaourt coco offert" },
  { points: 200, label: "Grand format de chips de banane au lait offert" },
];

// Règle points : 1 point par tranche de 100 F de commande livrée.
export function pointsForTotal(total) {
  return Math.floor(Math.max(0, Number(total) || 0) / 100);
}

export function validateOrderInput(body = {}) {
  const rawItems = Array.isArray(body.items) ? body.items : [];
  const quantities = new Map();
  for (const item of rawItems) {
    const product = CATALOG.find((entry) => entry.id === item?.id);
    const qty = Number(item?.qty);
    if (!product || !Number.isInteger(qty) || qty < 1 || qty > 99) {
      return { error: "Votre panier contient un produit ou une quantité invalide." };
    }
    quantities.set(product.id, Math.min(99, (quantities.get(product.id) || 0) + qty));
  }
  if (!quantities.size) return { error: "Votre panier est vide. Choisissez au moins un produit." };
  const items = CATALOG.filter((product) => quantities.has(product.id)).map((product) => ({
    id: product.id,
    name: product.name,
    price: product.price,
    qty: quantities.get(product.id),
    lineTotal: product.price * quantities.get(product.id),
  }));
  const total = items.reduce((sum, item) => sum + item.lineTotal, 0);
  const name = cleanText(body.name, 80);
  const quartier = cleanText(body.quartier, 120);
  const phone = cleanText(body.phone, 30);
  const note = cleanText(body.note, 300);
  if (name.length < 2) return { error: "Indiquez votre nom pour la commande." };
  if (quartier.length < 2) return { error: "Indiquez votre quartier ou lieu de livraison à Parakou." };
  if (phone.replace(/\D/g, "").length < 8) {
    return { error: "Indiquez un numéro de téléphone valide pour vous joindre." };
  }
  return { items, total, name, quartier, phone, note };
}

export function publicOrder(row, { includeCustomer = false } = {}) {
  const order = {
    id: row.id,
    items: Array.isArray(row.items) ? row.items : JSON.parse(row.items || "[]"),
    total: Number(row.total),
    status: row.status,
    statusLabel: ORDER_STATUS_LABELS[row.status] || row.status,
    name: row.name,
    quartier: row.quartier,
    phone: row.phone,
    note: row.note || "",
    pointsEarned: Number(row.points_earned || 0),
    pointsCredited: row.points_credited === true,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
  };
  if (includeCustomer) {
    order.customerName = row.customer_name || row.name;
    order.customerEmail = row.customer_email || "";
  }
  return order;
}

export function validateNewsInput(body = {}) {
  const title = cleanText(body.title, 140);
  const text = String(body.body || "").trim().slice(0, 2000);
  if (title.length < 3) return { error: "Donnez un titre à la nouveauté (3 caractères minimum)." };
  if (String(body.body || "").trim().length > 2000) {
    return { error: "Le texte de la nouveauté ne doit pas dépasser 2000 caractères." };
  }
  return { title, body: text, visible: body.visible !== false };
}

export function publicNews(row, { includeVisibility = false } = {}) {
  const item = {
    id: row.id,
    title: row.title,
    body: row.body || "",
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
  };
  if (includeVisibility) item.isVisible = row.is_visible !== false;
  return item;
}

export async function sendOrderNotificationEmail(order, customer) {
  const adminEmail = parseAdminEmails()[0];
  if (!adminEmail) return false;
  const apiKey = requiredEnv("BREVO_API_KEY");
  const senderEmail = requiredEnv("BREVO_SENDER_EMAIL");
  const senderName = process.env.BREVO_SENDER_NAME || "Yaourt Coco Nounangnon";
  const lines = order.items
    .map((item) => `• ${item.qty} × ${item.name} (${item.price} F) = ${item.lineTotal} F`)
    .join("\n");
  const text = `Nouvelle commande sur le site Yaourt Coco Nounangnon !\n\n${lines}\nTotal : ${order.total} F\n\nClient : ${order.name}${customer?.email ? ` (${customer.email})` : ""}\nQuartier : ${order.quartier}\nTéléphone : ${order.phone}${order.note ? `\nPrécision : ${order.note}` : ""}\n\nConnectez-vous au site avec votre compte administrateur pour confirmer la commande.`;
  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": apiKey, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      sender: { name: senderName, email: senderEmail },
      to: [{ email: adminEmail }],
      subject: `Nouvelle commande — ${order.total} F — Yaourt Coco Nounangnon`,
      textContent: text,
      htmlContent: `<div style="font-family:Arial,sans-serif;color:#0b2a52"><h2>Nouvelle commande — ${order.total} F</h2><pre style="font-family:Arial,sans-serif;white-space:pre-wrap">${escapeHtml(text)}</pre></div>`,
    }),
  });
  if (!response.ok) throw new Error(`Brevo a refusé la notification (${response.status})`);
  return true;
}

export function handleError(res, error, context) {
  console.error(context, error);
  sendJson(res, 500, {
    error: "Le service de comptes est momentanément indisponible. Vous pouvez commander sur WhatsApp sans compte.",
  });
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export async function sendConfirmationCode({ name, email, code }) {
  const apiKey = requiredEnv("BREVO_API_KEY");
  const senderEmail = requiredEnv("BREVO_SENDER_EMAIL");
  const senderName = process.env.BREVO_SENDER_NAME || "Yaourt Coco Nounangnon";
  const safeName = escapeHtml(name || "client");
  const safeCode = escapeHtml(code);

  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": apiKey,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      sender: { name: senderName, email: senderEmail },
      to: [{ email, name: name || undefined }],
      subject: "Votre code de confirmation — Yaourt Coco Nounangnon",
      htmlContent: `
        <div style="margin:0;padding:32px 16px;background:#f2f8ff;font-family:Arial,sans-serif;color:#0b2a52">
          <div style="max-width:560px;margin:0 auto;background:#ffffff;border:2px solid #c9ddf5;border-radius:22px;overflow:hidden">
            <div style="background:#002f7a;color:#ffffff;padding:26px 28px">
              <div style="display:inline-block;background:#ffd400;color:#002f7a;font-weight:bold;border-radius:999px;padding:6px 14px">Naturel et Délicieux !</div>
              <h1 style="margin:16px 0 4px;font-size:28px">Yaourt Coco Nounangnon</h1>
              <p style="margin:0">Le goût du naturel, à Parakou.</p>
            </div>
            <div style="padding:28px">
              <p>Bonjour ${safeName},</p>
              <p>Voici votre code de confirmation pour activer votre compte client :</p>
              <p style="text-align:center;margin:26px 0">
                <span style="display:inline-block;background:#e3f0ff;border:2px dashed #0047b3;border-radius:16px;padding:16px 28px;font-size:34px;font-weight:bold;letter-spacing:8px;color:#002f7a">${safeCode}</span>
              </p>
              <p>Ce code est valable <strong>15 minutes</strong>. Ne le partagez avec personne.</p>
              <p style="color:#46618a">Si vous n'avez pas créé de compte sur notre site, ignorez simplement cet e-mail.</p>
              <p style="margin-top:26px">Consommez Malin, Consommez Nounangnon !</p>
            </div>
          </div>
        </div>`,
      textContent: `Bonjour ${name || "client"},\n\nVotre code de confirmation Yaourt Coco Nounangnon est : ${code}\nIl est valable 15 minutes. Ne le partagez avec personne.\n\nSi vous n'avez pas créé de compte, ignorez cet e-mail.\n\nConsommez Malin, Consommez Nounangnon !`,
    }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`Brevo a refusé l'envoi (${response.status}) : ${detail.slice(0, 300)}`);
  }
}

export async function issueConfirmationCode(user) {
  const code = generateCode();
  const expiresAt = new Date(Date.now() + CODE_TTL_MS).toISOString();
  await query(
    `UPDATE users
     SET code_hash = $1, code_expires_at = $2, code_attempts = 0,
         last_code_sent_at = NOW(), updated_at = NOW()
     WHERE id = $3`,
    [hashCode(user.email, code), expiresAt, user.id],
  );
  await sendConfirmationCode({ name: user.name, email: user.email, code });
}
