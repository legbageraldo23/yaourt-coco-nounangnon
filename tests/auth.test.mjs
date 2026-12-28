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

const { createClientsHandler } = await import("../api/admin/clients.js");
const { createStatsHandler } = await import("../api/admin/stats.js");

function mockResponse() {
  return {
    statusCode: null,
    headers: {},
    body: "",
    setHeader(name, value) {
      this.headers[name.toLowerCase()] = value;
    },
    end(body = "") {
      this.body = body;
    },
    json() {
      return JSON.parse(this.body);
    },
  };
}

test("admin : détection via ADMIN_EMAILS et colonne is_admin", () => {
  const value = " Patron@Exemple.com, autre@exemple.com, pas-un-email, ";
  assert.deepEqual(lib.parseAdminEmails(value), ["patron@exemple.com", "autre@exemple.com"]);
  assert.equal(lib.isAdminEmail("PATRON@exemple.com", value), true);
  assert.equal(lib.isAdminEmail("client@exemple.com", value), false);
  assert.equal(lib.userIsAdmin({ email: "client@exemple.com", is_admin: true }, value), true);
  assert.equal(lib.userIsAdmin({ email: "patron@exemple.com", is_admin: false }, value), true);
  assert.equal(lib.userIsAdmin({ email: "client@exemple.com", is_admin: false }, value), false);
  assert.equal(lib.userIsAdmin(null, value), false);
  assert.deepEqual(lib.parseAdminEmails(""), []);
  assert.deepEqual(lib.parseAdminEmails(undefined), []);
});

test("admin : publicUser expose isAdmin sans données sensibles", () => {
  process.env.ADMIN_EMAILS = "patron@exemple.com";
  try {
    const user = lib.publicUser({
      id: "u-admin",
      name: "Patron",
      email: "patron@exemple.com",
      quartier: "Banikanni",
      is_admin: false,
      password_hash: "ne-doit-pas-sortir",
      code_hash: "ne-doit-pas-sortir",
    });
    assert.equal(user.isAdmin, true);
    assert.equal("password_hash" in user, false);
    assert.equal("code_hash" in user, false);
  } finally {
    delete process.env.ADMIN_EMAILS;
  }
});

test("admin : syncAdminFlag persiste le rôle pour un e-mail ADMIN_EMAILS", async () => {
  process.env.ADMIN_EMAILS = "patron@exemple.com";
  try {
    const calls = [];
    const synced = await lib.syncAdminFlag(
      { id: "u1", email: "Patron@Exemple.com", is_admin: false },
      async (text, params) => calls.push({ text, params }),
    );
    assert.equal(synced.is_admin, true);
    assert.equal(calls.length, 1);
    assert.match(calls[0].text, /UPDATE users SET is_admin = TRUE/);
    assert.deepEqual(calls[0].params, ["u1"]);

    const untouched = await lib.syncAdminFlag(
      { id: "u2", email: "client@exemple.com", is_admin: false },
      async () => { throw new Error("ne doit pas être appelé"); },
    );
    assert.equal(untouched.is_admin, false);
  } finally {
    delete process.env.ADMIN_EMAILS;
  }
});

test("admin : requireAdmin refuse les non-connectés et les non-admins", async () => {
  let res = mockResponse();
  let result = await lib.requireAdmin({ headers: {} }, res, { loadUser: async () => null });
  assert.equal(result, null);
  assert.equal(res.statusCode, 401);
  assert.match(res.json().error, /Connectez-vous/);

  res = mockResponse();
  result = await lib.requireAdmin({ headers: {} }, res, {
    loadUser: async () => ({ id: "u2", email: "client@exemple.com", verified: true, is_admin: false }),
    syncAdmin: async (user) => user,
  });
  assert.equal(result, null);
  assert.equal(res.statusCode, 403);
  assert.match(res.json().error, /administrateurs/);

  res = mockResponse();
  result = await lib.requireAdmin({ headers: {} }, res, {
    loadUser: async () => ({ id: "u3", email: "client@exemple.com", verified: false, is_admin: true }),
    syncAdmin: async (user) => user,
  });
  assert.equal(result, null);
  assert.equal(res.statusCode, 401);
});

test("admin : requireAdmin accepte is_admin et ADMIN_EMAILS après synchronisation", async () => {
  process.env.ADMIN_EMAILS = "patron@exemple.com";
  try {
    let res = mockResponse();
    let result = await lib.requireAdmin({ headers: {} }, res, {
      loadUser: async () => ({ id: "u1", email: "patron@exemple.com", verified: true, is_admin: false }),
      syncAdmin: async (user) => ({ ...user, is_admin: true }),
    });
    assert.equal(result.is_admin, true);
    assert.equal(res.statusCode, null);

    res = mockResponse();
    result = await lib.requireAdmin({ headers: {} }, res, {
      loadUser: async () => ({ id: "u4", email: "autre@exemple.com", verified: true, is_admin: true }),
      syncAdmin: async (user) => user,
    });
    assert.equal(result.id, "u4");
    assert.equal(res.statusCode, null);
  } finally {
    delete process.env.ADMIN_EMAILS;
  }
});

test("admin : endpoints clients et stats refusent sans session", async () => {
  for (const handler of [createClientsHandler(), createStatsHandler()]) {
    const res = mockResponse();
    await handler({ method: "GET", headers: {} }, res);
    assert.equal(res.statusCode, 401);
  }
});

test("admin : liste clients sans hash ni code, stats converties en nombres", async () => {
  process.env.ADMIN_EMAILS = "patron@exemple.com";
  try {
    const admin = { id: "u1", email: "patron@exemple.com", verified: true, is_admin: true };
    const clientsHandler = createClientsHandler({
      requireAdmin: async () => admin,
      runQuery: async () => [
        {
          id: "u1",
          name: "Patron",
          email: "patron@exemple.com",
          quartier: "Banikanni",
          verified: true,
          is_admin: false,
          created_at: "2026-12-28T15:34:38.000Z",
          password_hash: "secret",
          code_hash: "secret",
        },
        {
          id: "u2",
          name: "Awa",
          email: "awa@exemple.com",
          quartier: null,
          verified: false,
          is_admin: false,
          created_at: new Date("2026-12-27T10:00:00.000Z"),
        },
      ],
    });
    let res = mockResponse();
    await clientsHandler({ method: "GET", headers: {} }, res);
    assert.equal(res.statusCode, 200);
    const { clients } = res.json();
    assert.equal(clients.length, 2);
    assert.equal(clients[0].isAdmin, true);
    assert.equal(clients[0].verified, true);
    assert.equal(clients[1].quartier, "");
    assert.equal(clients[1].verified, false);
    assert.equal(JSON.stringify(clients).includes("secret"), false);
    assert.equal(JSON.stringify(clients).includes("password_hash"), false);
    assert.equal(JSON.stringify(clients).includes("code_hash"), false);

    const statsHandler = createStatsHandler({
      requireAdmin: async () => admin,
      runQuery: async () => [{ total_clients: "12", verified_clients: 9, new_clients_7_days: "3" }],
    });
    res = mockResponse();
    await statsHandler({ method: "GET", headers: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.json().stats, { totalClients: 12, verifiedClients: 9, newClients7Days: 3 });
  } finally {
    delete process.env.ADMIN_EMAILS;
  }
});
