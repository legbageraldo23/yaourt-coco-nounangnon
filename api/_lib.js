import crypto from "node:crypto";
import { neon } from "@neondatabase/serverless";

export const SESSION_COOKIE = "ycn_session";
export const SESSION_MAX_AGE = 60 * 60 * 24 * 30; // 30 jours
export const CODE_TTL_MS = 15 * 60 * 1000;
export const CODE_MAX_ATTEMPTS = 5;
export const RESEND_COOLDOWN_MS = 60 * 1000;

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
    "SELECT id, name, email, quartier, verified, is_admin FROM users WHERE id = $1 LIMIT 1",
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
