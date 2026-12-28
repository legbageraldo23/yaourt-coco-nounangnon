import {
  ensureSchema,
  handleError,
  query,
  requireVerifiedUser,
  REWARD_TIERS,
  sendJson,
} from "./_lib.js";

// Points bonus du client connecté : solde, paliers de lots et historique.
export function createPointsHandler(deps = {}) {
  const runQuery = deps.runQuery || query;
  const prepareSchema = deps.ensureSchema || ensureSchema;
  const checkUser = deps.requireVerifiedUser || requireVerifiedUser;

  return async function handler(req, res) {
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      return sendJson(res, 405, { error: "Méthode non autorisée." });
    }
    try {
      const user = await checkUser(req, res, deps);
      if (!user) return;
      if (!deps.runQuery) await prepareSchema();
      const balanceRows = await runQuery(
        "SELECT points_balance FROM users WHERE id = $1 LIMIT 1",
        [user.id],
      );
      const historyRows = await runQuery(
        `SELECT id, delta, reason, order_id, created_at
         FROM points_ledger
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT 50`,
        [user.id],
      );
      return sendJson(res, 200, {
        ok: true,
        balance: Number(balanceRows[0]?.points_balance || 0),
        tiers: REWARD_TIERS,
        rule: "1 point par tranche de 100 F de commande livrée.",
        history: historyRows.map((row) => ({
          id: row.id,
          delta: Number(row.delta),
          reason: row.reason || "",
          orderId: row.order_id || null,
          createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        })),
      });
    } catch (error) {
      return handleError(res, error, "Points bonus impossibles");
    }
  };
}

export default createPointsHandler();
