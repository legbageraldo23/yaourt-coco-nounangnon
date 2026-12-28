import crypto from "node:crypto";
import {
  checkSameOrigin,
  cleanText,
  ensureSchema,
  handleError,
  methodGuard,
  ORDER_STATUSES,
  pointsForTotal,
  publicNews,
  publicOrder,
  publicReview,
  query,
  readJsonBody,
  requireAdmin,
  REWARD_TIERS,
  sendJson,
  userIsAdmin,
  validateNewsInput,
} from "./_lib.js";

// Administration consolidée en UNE seule Serverless Function (limite
// Vercel Hobby : 12 fonctions). Dispatch par query :
//   /api/admin?resource=clients|stats|reviews|orders|news|points
// Toutes les ressources restent protégées par requireAdmin.

export function createClientsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;

  return async function handler(req, res) {
    if (!methodGuard(req, res, "GET")) return;

    try {
      const admin = await checkAdmin(req, res, deps);
      if (!admin) return;

      if (!deps.runQuery) await prepareSchema();
      const rows = await runQuery(
        `SELECT id, name, email, quartier, verified, is_admin, points_balance, created_at
         FROM users
         ORDER BY created_at DESC`,
      );
      const clients = rows.map((client) => ({
        id: client.id,
        name: client.name,
        email: client.email,
        quartier: client.quartier || "",
        verified: client.verified === true,
        isAdmin: userIsAdmin(client),
        points: Number(client.points_balance || 0),
        createdAt: client.created_at ? new Date(client.created_at).toISOString() : null,
      }));
      return sendJson(res, 200, { ok: true, clients });
    } catch (error) {
      return handleError(res, error, "Liste des clients impossible");
    }
  };
}

export function createStatsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;

  return async function handler(req, res) {
    if (!methodGuard(req, res, "GET")) return;

    try {
      const admin = await checkAdmin(req, res, deps);
      if (!admin) return;

      if (!deps.runQuery) await prepareSchema();
      const rows = await runQuery(
        `SELECT
           COUNT(*)::int AS total_clients,
           COUNT(*) FILTER (WHERE verified)::int AS verified_clients,
           COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days')::int AS new_clients_7_days
         FROM users`,
      );
      const row = rows[0] || {};
      return sendJson(res, 200, {
        ok: true,
        stats: {
          totalClients: Number(row.total_clients || 0),
          verifiedClients: Number(row.verified_clients || 0),
          newClients7Days: Number(row.new_clients_7_days || 0),
        },
      });
    } catch (error) {
      return handleError(res, error, "Statistiques administrateur impossibles");
    }
  };
}

// Administration des avis : liste complète (visibles et masqués) et
// masquer / réafficher un avis via POST ou PATCH { id, visible }.
export function createAdminReviewsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT r.id, r.rating, r.comment, r.is_visible, r.created_at, r.updated_at, u.name, u.email
           FROM reviews r
           JOIN users u ON u.id = r.user_id
           ORDER BY r.updated_at DESC, r.created_at DESC
           LIMIT 200`,
        );
        const reviews = rows.map((row) => ({
          ...publicReview(row, { includeVisibility: true }),
          email: row.email || "",
        }));
        return sendJson(res, 200, { ok: true, reviews });
      }

      if (req.method === "POST" || req.method === "PATCH") {
        if (!checkSameOrigin(req)) {
          return sendJson(res, 403, { error: "Requête refusée." });
        }
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;

        const body = await readBody(req);
        const id = String(body.id || "").trim();
        if (!id || typeof body.visible !== "boolean") {
          return sendJson(res, 400, { error: "Précisez l'avis et sa visibilité." });
        }

        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `UPDATE reviews
           SET is_visible = $1, updated_at = NOW()
           WHERE id = $2
           RETURNING id, rating, comment, is_visible, created_at, updated_at`,
          [body.visible, id],
        );
        if (!rows[0]) return sendJson(res, 404, { error: "Avis introuvable." });
        return sendJson(res, 200, {
          ok: true,
          review: publicReview(rows[0], { includeVisibility: true }),
          message: body.visible ? "Avis réaffiché sur le site." : "Avis masqué du site.",
        });
      }

      res.setHeader("Allow", "GET, POST, PATCH");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Administration des avis impossible");
    }
  };
}

// Administration des commandes : liste complète et changement de statut.
// Au passage en « livrée », les points bonus sont crédités une seule fois
// (garde points_credited, même si le statut repasse par « livrée »).
export function createAdminOrdersHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT o.id, o.items, o.total, o.status, o.name, o.quartier, o.phone, o.note,
                  o.points_credited, o.points_earned, o.created_at, o.updated_at,
                  u.name AS customer_name, u.email AS customer_email
           FROM orders o
           JOIN users u ON u.id = o.user_id
           ORDER BY o.created_at DESC
           LIMIT 200`,
        );
        return sendJson(res, 200, {
          ok: true,
          orders: rows.map((row) => publicOrder(row, { includeCustomer: true })),
        });
      }

      if (req.method === "POST" || req.method === "PATCH") {
        if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;

        const body = await readBody(req);
        const id = String(body.id || "").trim();
        const status = String(body.status || "").trim();
        if (!id || !ORDER_STATUSES.includes(status)) {
          return sendJson(res, 400, { error: "Précisez la commande et un statut valide." });
        }

        if (!deps.runQuery) await prepareSchema();
        const existing = await runQuery(
          "SELECT id, user_id, total, status, points_credited FROM orders WHERE id = $1 LIMIT 1",
          [id],
        );
        if (!existing[0]) return sendJson(res, 404, { error: "Commande introuvable." });
        const order = existing[0];

        let pointsCreditedNow = 0;
        if (status === "livree" && order.points_credited !== true) {
          pointsCreditedNow = pointsForTotal(order.total);
          const updated = await runQuery(
            `UPDATE orders
             SET status = $1, points_credited = TRUE, points_earned = $2, updated_at = NOW()
             WHERE id = $3 AND points_credited = FALSE
             RETURNING id`,
            [status, pointsCreditedNow, id],
          );
          if (updated[0] && pointsCreditedNow > 0) {
            await runQuery(
              "UPDATE users SET points_balance = points_balance + $1, updated_at = NOW() WHERE id = $2",
              [pointsCreditedNow, order.user_id],
            );
            await runQuery(
              `INSERT INTO points_ledger (id, user_id, delta, reason, order_id)
               VALUES ($1, $2, $3, $4, $5)`,
              [
                crypto.randomUUID(),
                order.user_id,
                pointsCreditedNow,
                `Commande livrée de ${order.total} F`,
                id,
              ],
            );
          } else if (!updated[0]) {
            pointsCreditedNow = 0;
          }
        } else {
          await runQuery(
            "UPDATE orders SET status = $1, updated_at = NOW() WHERE id = $2",
            [status, id],
          );
        }

        const rows = await runQuery(
          `SELECT o.id, o.items, o.total, o.status, o.name, o.quartier, o.phone, o.note,
                  o.points_credited, o.points_earned, o.created_at, o.updated_at,
                  u.name AS customer_name, u.email AS customer_email
           FROM orders o
           JOIN users u ON u.id = o.user_id
           WHERE o.id = $1
           LIMIT 1`,
          [id],
        );
        return sendJson(res, 200, {
          ok: true,
          order: publicOrder(rows[0], { includeCustomer: true }),
          pointsCreditedNow,
          message:
            pointsCreditedNow > 0
              ? `Commande livrée : ${pointsCreditedNow} point(s) bonus crédités au client.`
              : "Statut de la commande mis à jour.",
        });
      }

      res.setHeader("Allow", "GET, POST, PATCH");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Administration des commandes impossible");
    }
  };
}

// Administration des nouveautés : liste complète, créer/modifier,
// masquer/réafficher (visible) et supprimer (action: "delete").
export function createAdminNewsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method === "GET") {
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        if (!deps.runQuery) await prepareSchema();
        const rows = await runQuery(
          `SELECT id, title, body, is_visible, created_at, updated_at
           FROM news
           ORDER BY created_at DESC
           LIMIT 100`,
        );
        return sendJson(res, 200, {
          ok: true,
          news: rows.map((row) => publicNews(row, { includeVisibility: true })),
        });
      }

      if (req.method === "POST" || req.method === "PATCH" || req.method === "DELETE") {
        if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
        const admin = await checkAdmin(req, res, deps);
        if (!admin) return;
        const body = await readBody(req);
        if (!deps.runQuery) await prepareSchema();

        if (req.method === "DELETE" || body.action === "delete") {
          const id = String(body.id || "").trim();
          if (!id) return sendJson(res, 400, { error: "Précisez la nouveauté à supprimer." });
          const rows = await runQuery("DELETE FROM news WHERE id = $1 RETURNING id", [id]);
          if (!rows[0]) return sendJson(res, 404, { error: "Nouveauté introuvable." });
          return sendJson(res, 200, { ok: true, message: "Nouveauté supprimée." });
        }

        const validated = validateNewsInput(body);
        if (validated.error) return sendJson(res, 400, { error: validated.error });

        if (body.id) {
          const rows = await runQuery(
            `UPDATE news
             SET title = $1, body = $2, is_visible = $3, updated_at = NOW()
             WHERE id = $4
             RETURNING id, title, body, is_visible, created_at, updated_at`,
            [validated.title, validated.body, validated.visible, String(body.id)],
          );
          if (!rows[0]) return sendJson(res, 404, { error: "Nouveauté introuvable." });
          return sendJson(res, 200, {
            ok: true,
            item: publicNews(rows[0], { includeVisibility: true }),
            message: "Nouveauté mise à jour.",
          });
        }

        const rows = await runQuery(
          `INSERT INTO news (id, title, body, is_visible)
           VALUES ($1, $2, $3, $4)
           RETURNING id, title, body, is_visible, created_at, updated_at`,
          [crypto.randomUUID(), validated.title, validated.body, validated.visible],
        );
        return sendJson(res, 201, {
          ok: true,
          item: publicNews(rows[0], { includeVisibility: true }),
          message: validated.visible
            ? "Nouveauté publiée sur le site."
            : "Nouveauté enregistrée en masqué.",
        });
      }

      res.setHeader("Allow", "GET, POST, PATCH, DELETE");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    } catch (error) {
      return handleError(res, error, "Administration des nouveautés impossible");
    }
  };
}

// Administration des points bonus :
// - ajustement manuel : { userId, delta, reason }
// - lot remis : { userId, redeemPoints, reason? } déduit les points du palier.
export function createAdminPointsHandler(deps = {}) {
  const checkAdmin = deps.requireAdmin || requireAdmin;
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const readBody = deps.readJsonBody || readJsonBody;

  return async function handler(req, res) {
    try {
      if (req.method !== "POST" && req.method !== "PATCH") {
        res.setHeader("Allow", "POST, PATCH");
        return sendJson(res, 405, { error: "Méthode non autorisée." });
      }
      if (!checkSameOrigin(req)) return sendJson(res, 403, { error: "Requête refusée." });
      const admin = await checkAdmin(req, res, deps);
      if (!admin) return;

      const body = await readBody(req);
      const userId = String(body.userId || "").trim();
      if (!userId) return sendJson(res, 400, { error: "Précisez le client." });

      let delta;
      let reason = cleanText(body.reason, 160);
      if (body.redeemPoints != null) {
        const redeem = Number(body.redeemPoints);
        const tier = REWARD_TIERS.find((entry) => entry.points === redeem);
        if (!tier) return sendJson(res, 400, { error: "Palier de lot invalide." });
        delta = -tier.points;
        if (!reason) reason = `Lot remis : ${tier.label} (${tier.points} points)`;
      } else {
        delta = Number(body.delta);
        if (!Number.isInteger(delta) || delta === 0 || Math.abs(delta) > 10000) {
          return sendJson(res, 400, { error: "Indiquez un ajustement de points valide (non nul)." });
        }
        if (!reason) reason = delta > 0 ? "Points offerts par la boutique" : "Ajustement de points par la boutique";
      }

      if (!deps.runQuery) await prepareSchema();
      const users = await runQuery(
        "SELECT id, name, points_balance FROM users WHERE id = $1 LIMIT 1",
        [userId],
      );
      if (!users[0]) return sendJson(res, 404, { error: "Client introuvable." });
      const balance = Number(users[0].points_balance || 0);
      if (balance + delta < 0) {
        return sendJson(res, 400, {
          error: `Solde insuffisant : ce client a ${balance} point(s).`,
        });
      }

      const updated = await runQuery(
        `UPDATE users
         SET points_balance = points_balance + $1, updated_at = NOW()
         WHERE id = $2 AND points_balance + $1 >= 0
         RETURNING id, name, points_balance`,
        [delta, userId],
      );
      if (!updated[0]) {
        return sendJson(res, 400, { error: "Solde insuffisant pour cette opération." });
      }
      await runQuery(
        `INSERT INTO points_ledger (id, user_id, delta, reason, order_id)
         VALUES ($1, $2, $3, $4, NULL)`,
        [crypto.randomUUID(), userId, delta, reason],
      );

      return sendJson(res, 200, {
        ok: true,
        userId,
        name: updated[0].name,
        balance: Number(updated[0].points_balance),
        delta,
        message:
          delta < 0
            ? `Lot/ajustement enregistré : ${-delta} point(s) déduits. Nouveau solde : ${updated[0].points_balance} point(s).`
            : `${delta} point(s) crédités. Nouveau solde : ${updated[0].points_balance} point(s).`,
      });
    } catch (error) {
      return handleError(res, error, "Administration des points impossible");
    }
  };
}

// --- Dispatch ---
export function createAdminHandler(deps = {}) {
  const handlers = {
    clients: createClientsHandler(deps),
    stats: createStatsHandler(deps),
    reviews: createAdminReviewsHandler(deps),
    orders: createAdminOrdersHandler(deps),
    news: createAdminNewsHandler(deps),
    points: createAdminPointsHandler(deps),
  };
  return async function handler(req, res) {
    let resource = "";
    try {
      const url = new URL(req.url || "", "http://localhost");
      resource = url.searchParams.get("resource") || "";
      if (!resource) {
        const parts = url.pathname.split("/").filter(Boolean);
        const last = parts[parts.length - 1] || "";
        if (handlers[last]) resource = last;
      }
    } catch { resource = ""; }
    const target = handlers[resource];
    if (!target) {
      return sendJson(res, 404, { error: "Ressource d'administration introuvable." });
    }
    return target(req, res);
  };
}

export default createAdminHandler();
