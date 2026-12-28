import assert from "node:assert/strict";
import test from "node:test";

process.env.AUTH_SECRET = "secret-de-test-local-uniquement-0123456789";
process.env.DATABASE_URL = "postgresql://test:test@ep-test.aws.neon.tech/test?sslmode=require";

const lib = await import("../api/_lib.js");

test("mot de passe : hachage scrypt et vérification", async () => {
  const hash = await lib.hashPassword("motdepasse-test");
  assert.match(hash, /^scrypt\$16384\$8\$1\$/);
  assert.equal(await lib.verifyPassword("motdepasse-test", hash), true);
  assert.equal(await lib.verifyPassword("mauvais-mot-de-passe", hash), false);
  assert.equal(await lib.verifyPassword("motdepasse-test", "nimporte-quoi"), false);
});

test("code de confirmation : format, hachage et correspondance", () => {
  for (let i = 0; i < 50; i += 1) assert.match(lib.generateCode(), /^\d{6}$/);
  const hash = lib.hashCode("Client@Exemple.com", "123456");
  assert.equal(lib.codeMatches("client@exemple.com", "123456", hash), true);
  assert.equal(lib.codeMatches("client@exemple.com", "654321", hash), false);
  assert.equal(lib.codeMatches("autre@exemple.com", "123456", hash), false);
  assert.equal(lib.codeMatches("client@exemple.com", "123456", ""), false);
});

test("session : jeton signé, expiration et falsification", () => {
  const user = { id: "u1", email: "client@exemple.com", name: "Awa", quartier: "Banikanni" };
  const token = lib.createSessionToken(user);
  const payload = lib.verifySessionToken(token);
  assert.equal(payload.sub, "u1");
  assert.equal(payload.name, "Awa");
  assert.equal(payload.quartier, "Banikanni");

  const expired = lib.createSessionToken(user, Date.now() - (lib.SESSION_MAX_AGE + 60) * 1000);
  assert.equal(lib.verifySessionToken(expired), null);

  const [body, signature] = token.split(".");
  const tamperedBody = Buffer.from(JSON.stringify({ ...payload, name: "Pirate" })).toString("base64url");
  assert.equal(lib.verifySessionToken(`${tamperedBody}.${signature}`), null);
  assert.equal(lib.verifySessionToken(`${body}.signature-fausse`), null);
  assert.equal(lib.verifySessionToken(""), null);
  assert.equal(lib.verifySessionToken(undefined), null);
});

test("cookie de session : httpOnly, SameSite et effacement", () => {
  const req = { headers: { "x-forwarded-proto": "https" } };
  const cookie = lib.sessionCookie(req, "jeton-test");
  assert.match(cookie, /^ycn_session=jeton-test;/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Secure/);
  assert.match(lib.clearSessionCookie(req), /Max-Age=0/);
  assert.deepEqual(lib.parseCookies({ headers: { cookie: "a=1; ycn_session=abc%20def" } }), {
    a: "1",
    ycn_session: "abc def",
  });
});

test("validation e-mail et nettoyage de texte", () => {
  assert.equal(lib.isValidEmail("awa@exemple.com"), true);
  assert.equal(lib.isValidEmail("pas-un-email"), false);
  assert.equal(lib.isValidEmail("a@b"), false);
  assert.equal(lib.normalizeEmail("  Awa@Exemple.COM "), "awa@exemple.com");
  assert.equal(lib.cleanText("  Awa   Bello  ", 80), "Awa Bello");
});

test("constantes de sécurité attendues", () => {
  assert.equal(lib.CODE_TTL_MS, 15 * 60 * 1000);
  assert.equal(lib.CODE_MAX_ATTEMPTS, 5);
  assert.equal(lib.RESEND_COOLDOWN_MS, 60 * 1000);
});
