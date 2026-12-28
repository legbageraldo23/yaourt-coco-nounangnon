import crypto from "node:crypto";
import {
  checkSameOrigin,
  cleanText,
  ensureSchema,
  handleError,
  query,
  readJsonBody,
  requireAdmin,
  REWARD_TIERS,
  sendJson,
} from "../_lib.js";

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

export default createAdminPointsHandler();
