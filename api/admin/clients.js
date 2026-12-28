import {
  ensureSchema,
  handleError,
  methodGuard,
  query,
  requireAdmin,
  sendJson,
  userIsAdmin,
} from "../_lib.js";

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

export default createClientsHandler();
