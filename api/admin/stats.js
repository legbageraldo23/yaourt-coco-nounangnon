import {
  ensureSchema,
  handleError,
  methodGuard,
  query,
  requireAdmin,
  sendJson,
} from "../_lib.js";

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

export default createStatsHandler();
