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

const { createClientsHandler } = await import("../api/admin.js");
const { createStatsHandler } = await import("../api/admin.js");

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

const { createReviewsHandler } = await import("../api/reviews.js");
const { createAdminReviewsHandler } = await import("../api/admin.js");

test("avis : validation note et commentaire", () => {
  assert.deepEqual(lib.validateReviewInput({ rating: 5, comment: "  Très   bon ! " }), {
    rating: 5,
    comment: "Très bon !",
  });
  assert.equal(lib.validateReviewInput({ rating: 4 }).comment, "");
  assert.match(lib.validateReviewInput({ rating: 0 }).error, /1 et 5/);
  assert.match(lib.validateReviewInput({ rating: 6 }).error, /1 et 5/);
  assert.match(lib.validateReviewInput({ rating: 3.5 }).error, /1 et 5/);
  assert.match(lib.validateReviewInput({}).error, /1 et 5/);
  assert.match(
    lib.validateReviewInput({ rating: 5, comment: "x".repeat(501) }).error,
    /500 caractères/,
  );
  assert.equal(lib.REVIEW_COMMENT_MAX_LENGTH, 500);
});

test("avis : publicReview sans e-mail, visibilité optionnelle", () => {
  const row = {
    id: "r1",
    name: "Awa",
    email: "awa@exemple.com",
    rating: "5",
    comment: "Délicieux",
    is_visible: false,
    created_at: "2026-12-28T10:00:00.000Z",
    updated_at: "2026-12-28T11:00:00.000Z",
  };
  const pub = lib.publicReview(row);
  assert.equal(pub.rating, 5);
  assert.equal("email" in pub, false);
  assert.equal("isVisible" in pub, false);
  assert.equal(lib.publicReview(row, { includeVisibility: true }).isVisible, false);
});

test("avis : GET public, moyenne et aucun e-mail exposé", async () => {
  const handler = createReviewsHandler({
    loadUser: async () => null,
    runQuery: async () => [
      { id: "r1", name: "Awa", email: "awa@exemple.com", rating: 5, comment: "Top", created_at: "2026-12-28T10:00:00.000Z", updated_at: "2026-12-28T10:00:00.000Z" },
      { id: "r2", name: "Bio", email: "bio@exemple.com", rating: 4, comment: "", created_at: "2026-12-27T10:00:00.000Z", updated_at: "2026-12-27T10:00:00.000Z" },
    ],
  });
  const res = mockResponse();
  await handler({ method: "GET", headers: {} }, res);
  assert.equal(res.statusCode, 200);
  const data = res.json();
  assert.equal(data.count, 2);
  assert.equal(data.average, 4.5);
  assert.equal(data.myReview, null);
  assert.equal(JSON.stringify(data).includes("@exemple.com"), false);
});

test("avis : POST exige un compte vérifié et fait un upsert", async () => {
  let res = mockResponse();
  await createReviewsHandler({
    requireVerifiedUser: async (req, response) => {
      lib.sendJson(response, 401, { error: "Connectez-vous avec un compte confirmé pour donner votre avis." });
      return null;
    },
    runQuery: async () => { throw new Error("ne doit pas être appelé"); },
  })({ method: "POST", headers: {}, body: { rating: 5 } }, res);
  assert.equal(res.statusCode, 401);

  const calls = [];
  const handler = createReviewsHandler({
    requireVerifiedUser: async () => ({ id: "u1", name: "Awa", verified: true }),
    runQuery: async (text, params) => {
      calls.push({ text, params });
      return [{ id: "r1", rating: params[2], comment: params[3], is_visible: true, created_at: "2026-12-28T10:00:00.000Z", updated_at: "2026-12-28T10:00:00.000Z" }];
    },
  });
  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { rating: 5, comment: "Excellent !" } }, res);
  assert.equal(res.statusCode, 200);
  assert.match(calls[0].text, /ON CONFLICT \(user_id\) DO UPDATE/);
  assert.equal(res.json().review.name, "Awa");
  assert.match(res.json().message, /publié/);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { rating: 9 } }, res);
  assert.equal(res.statusCode, 400);
});

test("avis admin : liste avec e-mail et masquer/réafficher", async () => {
  const admin = { id: "u-admin", email: "patron@exemple.com", verified: true, is_admin: true };
  const handler = createAdminReviewsHandler({
    requireAdmin: async () => admin,
    runQuery: async (text, params) => {
      if (/^SELECT/.test(text.trim())) {
        return [{ id: "r1", name: "Awa", email: "awa@exemple.com", rating: 2, comment: "Moyen", is_visible: true, created_at: "2026-12-28T10:00:00.000Z", updated_at: "2026-12-28T10:00:00.000Z" }];
      }
      return [{ id: params[1], rating: 2, comment: "Moyen", is_visible: params[0], created_at: "2026-12-28T10:00:00.000Z", updated_at: "2026-12-28T12:00:00.000Z" }];
    },
  });
  let res = mockResponse();
  await handler({ method: "GET", headers: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().reviews[0].email, "awa@exemple.com");
  assert.equal(res.json().reviews[0].isVisible, true);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { id: "r1", visible: false } }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().review.isVisible, false);
  assert.match(res.json().message, /masqué/);

  res = mockResponse();
  await handler({ method: "PATCH", headers: {}, body: { id: "r1", visible: true } }, res);
  assert.equal(res.json().review.isVisible, true);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { id: "r1" } }, res);
  assert.equal(res.statusCode, 400);
});

test("avis admin : refus sans session admin", async () => {
  const res = mockResponse();
  await createAdminReviewsHandler()({ method: "GET", headers: {} }, res);
  assert.equal(res.statusCode, 401);
});

const { createOrdersHandler } = await import("../api/orders.js");
const { createNewsHandler } = await import("../api/news.js");
const { createPointsHandler } = await import("../api/points.js");
const { createAdminOrdersHandler } = await import("../api/admin.js");
const { createAdminNewsHandler } = await import("../api/admin.js");
const { createAdminPointsHandler } = await import("../api/admin.js");

test("commandes : prix recalculés serveur et points par tranche de 100 F", () => {
  const validated = lib.validateOrderInput({
    items: [
      { id: "yaourt-grand", qty: 2, price: 1 },
      { id: "chips-grand", qty: 1, price: 1 },
      { id: "yaourt-grand", qty: 1 },
    ],
    name: "Awa",
    quartier: "Banikanni",
    phone: "01 61 22 07 49",
  });
  assert.equal(validated.total, 1400);
  assert.equal(validated.items[0].qty, 3);
  assert.equal(lib.pointsForTotal(1100), 11);
  assert.equal(lib.pointsForTotal(99), 0);
  assert.equal(lib.pointsForTotal(100), 1);
  assert.match(lib.validateOrderInput({ items: [], name: "Awa", quartier: "X", phone: "0161220749" }).error, /vide/);
  assert.match(
    lib.validateOrderInput({ items: [{ id: "inconnu", qty: 1 }], name: "Awa", quartier: "X", phone: "0161220749" }).error,
    /invalide/,
  );
  assert.match(
    lib.validateOrderInput({ items: [{ id: "yaourt-petit", qty: 1 }], name: "Awa", quartier: "Banikanni", phone: "123" }).error,
    /téléphone/,
  );
});

test("commandes : création connectée, notification sans blocage", async () => {
  let notified = false;
  const handler = createOrdersHandler({
    requireVerifiedUser: async () => ({ id: "u1", name: "Awa", email: "awa@exemple.com", verified: true }),
    sendOrderNotificationEmail: async () => { notified = true; throw new Error("Brevo en panne"); },
    runQuery: async (text, params) => [{
      id: "o1",
      items: JSON.parse(params[2]),
      total: params[3],
      status: "en_attente",
      name: params[4],
      quartier: params[5],
      phone: params[6],
      note: params[7],
      points_credited: false,
      points_earned: 0,
      created_at: "2026-12-28T17:00:00.000Z",
      updated_at: "2026-12-28T17:00:00.000Z",
    }],
  });
  const res = mockResponse();
  await handler({
    method: "POST",
    headers: {},
    body: {
      items: [{ id: "yaourt-grand", qty: 2 }, { id: "chips-grand", qty: 1 }],
      name: "Awa",
      quartier: "Banikanni",
      phone: "0161220749",
    },
  }, res);
  assert.equal(res.statusCode, 201);
  assert.equal(res.json().order.total, 1100);
  assert.equal(res.json().pointsToEarn, 11);
  assert.equal(notified, true);
});

test("commandes admin : points crédités une seule fois à la livraison", async () => {
  const admin = { id: "u-admin", email: "patron@exemple.com", verified: true, is_admin: true };
  let credited = false;
  const calls = [];
  const handler = createAdminOrdersHandler({
    requireAdmin: async () => admin,
    runQuery: async (text, params) => {
      calls.push(text);
      if (/SELECT id, user_id/.test(text)) {
        return [{ id: "o1", user_id: "u1", total: 1100, status: "confirmee", points_credited: credited }];
      }
      if (/points_credited = TRUE/.test(text)) {
        if (credited) return [];
        credited = true;
        return [{ id: "o1" }];
      }
      if (/UPDATE users SET points_balance/.test(text)) return [{ id: "u1" }];
      if (/INSERT INTO points_ledger/.test(text)) return [{ id: "p1" }];
      if (/UPDATE orders SET status/.test(text)) return [{ id: "o1" }];
      return [{
        id: "o1", items: [], total: 1100, status: "livree", name: "Awa", quartier: "Banikanni",
        phone: "0161220749", note: "", points_credited: credited, points_earned: 11,
        created_at: "2026-12-28T17:00:00.000Z", updated_at: "2026-12-28T18:00:00.000Z",
        customer_name: "Awa", customer_email: "awa@exemple.com",
      }];
    },
  });
  let res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { id: "o1", status: "livree" } }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().pointsCreditedNow, 11);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { id: "o1", status: "livree" } }, res);
  assert.equal(res.json().pointsCreditedNow, 0);
  assert.equal(calls.filter((text) => /INSERT INTO points_ledger/.test(text)).length, 1);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { id: "o1", status: "nimporte" } }, res);
  assert.equal(res.statusCode, 400);
});

test("nouveautés : public visible seulement, admin CRUD", async () => {
  assert.match(lib.validateNewsInput({ title: "ab" }).error, /titre/);
  assert.equal(lib.validateNewsInput({ title: "Nouveau !", body: "Texte" }).visible, true);

  let res = mockResponse();
  await createNewsHandler({
    runQuery: async (text) => {
      assert.match(text, /is_visible = TRUE/);
      return [{ id: "n1", title: "Nouveau format", body: "Disponible", created_at: "2026-12-28T17:00:00.000Z", updated_at: "2026-12-28T17:00:00.000Z" }];
    },
  })({ method: "GET", headers: {} }, res);
  assert.equal(res.json().news[0].title, "Nouveau format");

  const admin = { id: "u-admin", email: "patron@exemple.com", verified: true, is_admin: true };
  const handler = createAdminNewsHandler({
    requireAdmin: async () => admin,
    runQuery: async (text, params) => {
      if (/DELETE/.test(text)) return [{ id: params[0] }];
      return [{ id: "n1", title: params[0] || params[1], body: "Texte", is_visible: true, created_at: "2026-12-28T17:00:00.000Z", updated_at: "2026-12-28T17:00:00.000Z" }];
    },
  });
  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { title: "Offre du week-end", body: "Détails" } }, res);
  assert.equal(res.statusCode, 201);
  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { action: "delete", id: "n1" } }, res);
  assert.match(res.json().message, /supprimée/);
});

test("points : solde client, paliers, ajustement admin et lot remis", async () => {
  assert.deepEqual(lib.REWARD_TIERS.map((tier) => tier.points), [50, 100, 200]);

  let res = mockResponse();
  await createPointsHandler({
    requireVerifiedUser: async () => ({ id: "u1", verified: true }),
    runQuery: async (text) => /points_balance FROM users/.test(text)
      ? [{ points_balance: 63 }]
      : [{ id: "p1", delta: 11, reason: "Commande livrée de 1100 F", order_id: "o1", created_at: "2026-12-28T18:00:00.000Z" }],
  })({ method: "GET", headers: {} }, res);
  assert.equal(res.json().balance, 63);
  assert.equal(res.json().tiers.length, 3);
  assert.equal(res.json().history[0].delta, 11);

  const admin = { id: "u-admin", email: "patron@exemple.com", verified: true, is_admin: true };
  let balance = 63;
  const handler = createAdminPointsHandler({
    requireAdmin: async () => admin,
    runQuery: async (text, params) => {
      if (/SELECT id, name, points_balance/.test(text)) return [{ id: "u1", name: "Awa", points_balance: balance }];
      if (/UPDATE users/.test(text)) { balance += params[0]; return [{ id: "u1", name: "Awa", points_balance: balance }]; }
      return [{ id: "p2" }];
    },
  });
  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { userId: "u1", redeemPoints: 50 } }, res);
  assert.equal(res.json().balance, 13);
  assert.match(res.json().message, /déduits/);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { userId: "u1", redeemPoints: 100 } }, res);
  assert.equal(res.statusCode, 400);
  assert.match(res.json().error, /insuffisant/);

  res = mockResponse();
  await handler({ method: "POST", headers: {}, body: { userId: "u1", delta: 20, reason: "Bonus boutique" } }, res);
  assert.equal(res.json().balance, 33);
});

test("admin consolidé : dispatch ?resource= et 404 ressource inconnue", async () => {
  const { createAdminHandler } = await import("../api/admin.js");
  const admin = { id: "u-admin", email: "patron@exemple.com", verified: true, is_admin: true };
  const handler = createAdminHandler({
    requireAdmin: async () => admin,
    runQuery: async (text) => {
      if (/FROM users/.test(text) && /COUNT/.test(text)) return [{ total_clients: 2, verified_clients: 1, new_clients_7_days: 1 }];
      if (/FROM users/.test(text)) return [{ id: "u1", name: "Awa", email: "awa@exemple.com", quartier: "", verified: true, is_admin: false, points_balance: 5, created_at: "2026-12-28T10:00:00.000Z" }];
      return [];
    },
  });
  let res = mockResponse();
  await handler({ method: "GET", url: "/api/admin?resource=stats", headers: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().stats.totalClients, 2);
  res = mockResponse();
  await handler({ method: "GET", url: "/api/admin?resource=clients", headers: {} }, res);
  assert.equal(res.json().clients[0].points, 5);
  res = mockResponse();
  await handler({ method: "GET", url: "/api/admin?resource=nimporte", headers: {} }, res);
  assert.equal(res.statusCode, 404);
  res = mockResponse();
  await handler({ method: "GET", url: "/api/admin", headers: {} }, res);
  assert.equal(res.statusCode, 404);
});
