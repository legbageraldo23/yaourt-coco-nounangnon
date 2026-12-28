import crypto from "node:crypto";
import {
  checkSameOrigin,
  ensureSchema,
  handleError,
  ORDER_STATUSES,
  pointsForTotal,
  publicOrder,
  query,
  readJsonBody,
  requireAdmin,
  sendJson,
} from "../_lib.js";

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

export default createAdminOrdersHandler();
